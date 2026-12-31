//! Local SSH agent for explicitly selected PIV identities.
mod cache;
mod manage;
mod policy;
mod prompt;
mod protocol;
mod service;
mod session;
mod socket;

use super::{piv, single_target, CardAbsent, CliResult, Selection, Target};
use cache::Enrollment;
use ckman_core::ssh::{Identity, IdentityError, IdentitySlots};
use ckman_transport::pcsc::Pcsc;
use clap::Subcommand;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::ffi::OsString;
use std::fs::Permissions;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub struct Source {
    /// One PIV slot or a composite pair, e.g. 82 or 9a+9c. Repeat for distinct identities.
    #[arg(long, required_unless_present = "cache", conflicts_with="cache", value_name = "SLOT[+SLOT]", value_parser = parse_identity)]
    identity: Vec<IdentitySlots>,
    /// Start offline with public identities and reader settings from an agent cache.
    #[arg(long, value_name = "FILE")]
    cache: Option<PathBuf>,
    #[command(flatten)]
    options: policy::Options,
    /// Seconds to wait for the card after approval. Zero disables waiting.
    #[arg(long, default_value_t=30, value_parser=clap::value_parser!(u64).range(0..=3600))]
    wait: u64,
}

impl Source {
    fn enroll(&self, selection: Selection<'_>) -> CliResult<Enrollment> {
        let mut enrollment = match &self.cache {
            Some(path) => {
                // Enforce this here as global options may precede the subcommand.
                selection.ensure_unset()?;
                Enrollment::load(path)
            }
            None => Enrollment::read_card(selection, &self.identity),
        }?;
        enrollment
            .rules
            .apply(&self.options, &enrollment.identities, false)?;
        Ok(enrollment)
    }
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// Save public PIV identities and device selection for offline startup.
    Cache {
        #[arg(long, required = true, value_name = "SLOT[+SLOT]", value_parser = parse_identity)]
        identity: Vec<IdentitySlots>,
        #[command(flatten)]
        options: policy::Options,
        /// New private file. Existing files are never overwritten.
        #[arg(long, short, value_name = "FILE")]
        output: PathBuf,
    },
    /// Serve a foreground OpenSSH agent.
    Serve {
        #[command(flatten)]
        source: Source,
        /// New socket path in a private directory owned by you (mode 0700).
        #[arg(
            long,
            value_name = "PATH",
            required_unless_present = "activated",
            conflicts_with = "activated"
        )]
        socket: Option<PathBuf>,
        /// Use a listener supplied by launchd or systemd.
        #[arg(long, requires = "cache", conflicts_with = "identity")]
        activated: bool,
        /// Exit after this many seconds without clients. Zero keeps serving.
        #[arg(long, default_value_t = 0)]
        idle_timeout: u64,
    },
    /// Run a command with a temporary SSH_AUTH_SOCK and return its exit status.
    Run {
        #[command(flatten)]
        source: Source,
        /// Command and arguments, after --.
        #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Install a socket-activated agent for the current user.
    Install {
        #[command(flatten)]
        source: Source,
        /// Absolute path to a trusted SSH_ASKPASS helper.
        #[arg(long, value_name = "PATH")]
        askpass: Option<PathBuf>,
        /// Exit after this many seconds without clients. Zero keeps serving.
        #[arg(long, default_value_t = 300)]
        idle_timeout: u64,
    },
    /// List slots, fingerprints, certificates and destination paths offline.
    List {
        /// Use a standalone enrollment instead of the installed service.
        #[arg(long, value_name = "FILE")]
        cache: Option<PathBuf>,
    },
    /// Print one enrolled public key or certificate in OpenSSH format.
    Export {
        #[arg(long, value_name = "FILE")]
        cache: Option<PathBuf>,
        #[arg(long,value_name="SLOT[+SLOT]",value_parser=parse_identity)]
        identity: IdentitySlots,
        /// Export the current user certificate instead of the plain key.
        #[arg(long)]
        certificate: bool,
    },
    /// Enroll additional identities on the same card and reload the service.
    Add {
        #[arg(long, value_name = "FILE")]
        cache: Option<PathBuf>,
        #[arg(long,required=true,value_name="SLOT[+SLOT]",value_parser=parse_identity)]
        identity: Vec<IdentitySlots>,
        #[arg(long, value_name = "FILE")]
        certificate: Vec<PathBuf>,
    },
    /// Forget identities and their certificates locally. Card keys stay intact.
    Remove {
        #[arg(long, value_name = "FILE")]
        cache: Option<PathBuf>,
        #[arg(long,required=true,value_name="SLOT[+SLOT]",value_parser=parse_identity)]
        identity: Vec<IdentitySlots>,
    },
    /// Refresh service paths, replace policies or re-read selected slots.
    Update {
        #[arg(long, value_name = "FILE")]
        cache: Option<PathBuf>,
        /// Refresh this existing identity from the enrolled card. Repeat as needed.
        #[arg(long,value_name="SLOT[+SLOT]",value_parser=parse_identity)]
        identity: Vec<IdentitySlots>,
        #[command(flatten)]
        options: policy::Options,
        /// Remove all user certificates.
        #[arg(long, conflicts_with = "certificate")]
        clear_certificates: bool,
        /// Remove all destination restrictions and permit unbound local signing.
        #[arg(long, conflicts_with = "destination")]
        clear_destinations: bool,
        #[command(flatten)]
        settings: service::Changes,
    },
    /// Show the managed agent's socket and enrollment without starting it.
    Status,
    /// Stop and remove the managed agent and its public cache.
    Uninstall,
}

fn parse_identity(value: &str) -> Result<IdentitySlots, String> {
    match value.split_once('+') {
        Some((a, b)) => Ok(IdentitySlots::Pair([
            piv::parse_slot(a)?,
            piv::parse_slot(b)?,
        ])),
        None => Ok(IdentitySlots::Single(piv::parse_slot(value)?)),
    }
}

fn check_slots(identities: &[IdentitySlots]) -> CliResult<()> {
    let mut used = std::collections::HashSet::new();
    for slot in identities.iter().flat_map(IdentitySlots::slots) {
        if !used.insert(slot.reference()) {
            return Err(format!("PIV slot {:02x} is used more than once", slot.reference()).into());
        }
    }
    Ok(())
}

fn describe(error: IdentityError<io::Error>) -> String {
    match error {
        IdentityError::Piv(e) => piv::describe_piv(&e),
        other => other.to_string(),
    }
}

struct Agent {
    enrollment: Enrollment,
    wait: Duration,
    signing: Mutex<()>,
    stop: Arc<AtomicUsize>,
}

fn wait_for_card<T>(
    timeout: Duration,
    mut prompt: prompt::CardWait,
    active: impl Fn() -> bool,
    mut select: impl FnMut() -> CliResult<T>,
) -> CliResult<T> {
    let start = Instant::now();
    let mut waiting = false;
    loop {
        if !active() {
            return Err("signature request cancelled".into());
        }
        if waiting && start.elapsed() >= timeout {
            return Err("timed out waiting for CanoKey".into());
        }
        match select() {
            Err(error) if error.is::<CardAbsent>() && !timeout.is_zero() => {
                if !waiting {
                    eprintln!(
                        "Insert or tap the enrolled CanoKey (waiting up to {}s).",
                        timeout.as_secs()
                    );
                    waiting = true;
                }
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return Err(format!("timed out waiting for CanoKey: {error}").into());
                }
                prompt.pause(left)?;
            }
            result => return result,
        }
    }
}

impl Agent {
    fn sign(
        &self,
        stream: &UnixStream,
        identity: &Identity,
        data: &[u8],
        flags: u32,
        authorization: &session::Authorization<'_>,
    ) -> CliResult<Vec<u8>> {
        // No backlog of prompts. List requests remain available during a touch.
        let _guard = self
            .signing
            .try_lock()
            .map_err(|_| "another signature is pending")?;
        let active = || {
            self.stop.load(Ordering::Relaxed) == 0
                && socket::connected(stream)
                && authorization.current()
        };
        let selection = self.enrollment.selection();
        let (pin, prompt) =
            prompt::authorize(identity, &active, selection.medium, &authorization.request)?;
        let pcsc = Pcsc::establish()?;
        let mut target = wait_for_card(self.wait, prompt, active, || {
            single_target(&pcsc, selection)
        })?;
        if !active() {
            return Err("request cancelled".into());
        }
        if target.profile.medium() == canokey::ConnectionMedium::Nfc
            || target.profile.kind() == canokey::DeviceKind::Air
        {
            eprintln!("Keep the CanoKey on the reader. NFC touch on 4.0 requires a live tap within 15 seconds of power-on.");
        } else {
            eprintln!("Signing with CanoKey. Touch the key when requested.");
        }
        identity
            .sign(&target.profile, data, flags, pin, &mut |cmd| {
                target.connection.exchange(cmd)
            })
            .map_err(|e| describe(e).into())
    }

    fn handle(&self, stream: UnixStream) {
        let result = protocol::handle(
            &stream,
            &self.enrollment.identities,
            &self.enrollment.rules,
            |identity, data, flags, context| match self
                .sign(&stream, identity, data, flags, context)
            {
                Ok(blob) => Some(blob),
                Err(error) => {
                    eprintln!("ckman agent: {error}");
                    None
                }
            },
        );
        if let Err(error) = result {
            tracing::debug!(%error, "agent connection closed");
        }
    }
}

fn snapshot(target: &mut Target, slots: &[IdentitySlots]) -> CliResult<Vec<Identity>> {
    let mut identities = Vec::new();
    for &selection in slots {
        let key = Identity::read(&target.profile, selection, &mut |cmd| {
            target.connection.exchange(cmd)
        })
        .map_err(describe)?;
        if identities.iter().any(|previous| key.shares_key(previous)) {
            return Err(format!(
                "{} shares a public key with another identity",
                key.comment()
            )
            .into());
        }
        identities.push(key);
    }
    Ok(identities)
}

pub fn run(selection: super::Selection<'_>, command: &AgentCommand) -> CliResult<ExitCode> {
    if std::env::var_os("CKMAN_LOG_TRAFFIC").is_some_and(|val| val == "1") {
        return Err("unset CKMAN_LOG_TRAFFIC before running the agent".into());
    }
    let temp;
    let (source, path, command, idle) = match command {
        AgentCommand::Cache {
            identity,
            output,
            options,
        } => {
            let mut enrollment = Enrollment::read_card(selection, identity)?;
            enrollment
                .rules
                .apply(options, &enrollment.identities, false)?;
            enrollment.save(output)?;
            enrollment.report();
            return Ok(ExitCode::SUCCESS);
        }
        AgentCommand::Install {
            source,
            askpass,
            idle_timeout,
        } => {
            service::install(
                source.enroll(selection)?,
                source.wait,
                *idle_timeout,
                askpass.as_deref(),
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        AgentCommand::List { cache }
        | AgentCommand::Export { cache, .. }
        | AgentCommand::Add { cache, .. }
        | AgentCommand::Remove { cache, .. }
        | AgentCommand::Update { cache, .. } => {
            selection.ensure_unset()?;
            manage::execute(command, cache.as_deref())?;
            return Ok(ExitCode::SUCCESS);
        }
        AgentCommand::Status => {
            service::status()?;
            return Ok(ExitCode::SUCCESS);
        }
        AgentCommand::Uninstall => {
            service::uninstall()?;
            return Ok(ExitCode::SUCCESS);
        }
        AgentCommand::Serve {
            source,
            socket,
            idle_timeout,
            ..
        } => (source, socket.clone(), None, *idle_timeout),
        AgentCommand::Run { source, command } => {
            temp = tempfile::Builder::new()
                .prefix("ckman-")
                .permissions(Permissions::from_mode(0o700))
                .tempdir_in("/tmp")?;
            (
                source,
                Some(temp.path().join("agent.sock")),
                Some(command),
                0,
            )
        }
    };
    let stop = Arc::new(AtomicUsize::new(0));
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register_usize(signal, stop.clone(), signal as usize)?;
    }
    let enrollment = source.enroll(selection)?;
    let socket = match &path {
        Some(path) => socket::BoundSocket::bind(path)?,
        None => socket::BoundSocket::activated()?,
    };
    enrollment.report();
    let agent = Arc::new(Agent {
        enrollment,
        wait: Duration::from_secs(source.wait),
        signing: Mutex::new(()),
        stop,
    });
    if agent.stop.load(Ordering::Relaxed) != 0 {
        return Err("interrupted during agent startup".into());
    }
    let mut child = if let Some(args) = command {
        Some(
            Command::new(&args[0])
                .args(&args[1..])
                .env("SSH_AUTH_SOCK", path.as_ref().expect("temporary socket"))
                .spawn()?,
        )
    } else {
        if let Some(path) = path {
            eprintln!("SSH_AUTH_SOCK={}", path.display());
        }
        None
    };
    let result = socket::serve(
        &socket.listener,
        &agent,
        child.as_mut(),
        Duration::from_secs(idle),
    );
    let signal = agent.stop.swap(SIGTERM as usize, Ordering::Relaxed);
    drop(socket);
    if let Some(mut child) = child {
        if child.try_wait()?.is_none() {
            // Let the wrapped command perform its own graceful cleanup.
            let signal = Signal::try_from(signal as i32).unwrap_or(Signal::SIGTERM);
            let _ = kill(Pid::from_raw(child.id() as i32), signal);
            child.wait()?;
        }
    }
    // Allow a cancelled prompt to restore the terminal, or an in-flight
    // signing batch to finish and log out, before exiting.
    drop(agent.signing.lock());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_retries_absence_but_stops_on_disconnect_or_selection_errors() {
        let timeout = Duration::from_secs(2);
        let mut calls = 0;
        let outcome = wait_for_card(
            timeout,
            Default::default(),
            || true,
            || {
                calls += 1;
                if calls == 1 {
                    return Err(CardAbsent("no reader".into()).into());
                }
                Ok(42)
            },
        );
        assert_eq!(outcome.unwrap(), 42);
        let active = std::cell::Cell::new(true);
        let result = wait_for_card::<()>(
            timeout,
            Default::default(),
            || active.get(),
            || {
                assert!(active.replace(false));
                Err(CardAbsent("no card".into()).into())
            },
        );
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        let mut attempts = 0;
        let result = wait_for_card::<()>(
            timeout,
            Default::default(),
            || true,
            || {
                attempts += 1;
                Err("ambiguous reader".into())
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn single_and_composite_identities_must_not_share_slots() {
        for selections in [
            ["9a+9c", "9A"],
            ["82", "83+82"],
            ["9a+9c", "82+9c"],
            ["82", "9a+9a"],
        ] {
            assert!(check_slots(&selections.map(|s| parse_identity(s).unwrap())).is_err());
        }
    }
}
