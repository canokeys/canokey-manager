//! Local authorization via terminal, native dialog or SSH_ASKPASS.
//! Never read the wrapped command's standard input.
#[cfg(target_os = "macos")]
mod macos;
use super::{session::Request, CliResult, Identity};
use canokey::ConnectionMedium;
use ckman_core::piv::Pin;
use nix::fcntl::{fcntl, FcntlArg, OFlag};
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::termios::{self, LocalFlags, SetArg};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

struct Approval {
    title: &'static str,
    message: String,
    pin: bool,
}

impl Approval {
    fn new(request: &Request<'_>, pin: bool) -> Self {
        let (title, mut message) = match request {
            Request::Login { user, route: Some(route), .. } => {
                let (host, jumps) = route.hops.split_last().expect("validated destination");
                let mut message = format!("Allow SSH to sign in to {user}@{} using your CanoKey?", host.name);
                if !jumps.is_empty() {
                    let via = jumps.iter().map(|hop| hop.name.as_str()).collect::<Vec<_>>().join(" → ");
                    message.push_str(&format!("\nVia {via}"));
                }
                ("SSH Login", message)
            }
            Request::Login { user, route: None, fingerprint } => (
                "SSH Login",
                format!("Allow SSH to sign in as {user} using your CanoKey?\n\nThe server name could not be verified.\nHost fingerprint: {fingerprint}"),
            ),
            Request::Unbound => (
                "Signature Request",
                "An application wants to sign data using your CanoKey.\n\nOnly allow this if you initiated the request.".to_owned(),
            ),
        };
        if pin {
            message.push_str("\n\nEnter your CanoKey PIV PIN to continue.");
        }
        Self {
            title,
            message,
            pin,
        }
    }

    fn helper_prompt(&self) -> String {
        let mut text = format!(
            "{} — {}",
            self.title,
            self.message
                .lines()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        );
        if !self.pin {
            text.push_str(" Type yes to allow.");
        }
        text
    }
}

pub(super) fn authorize(
    identity: &Identity,
    active: &dyn Fn() -> bool,
    medium: ConnectionMedium,
    context: &Request<'_>,
) -> CliResult<(Option<Pin>, CardWait)> {
    let deadline = Instant::now() + Duration::from_secs(90);
    let check = || -> CliResult<()> {
        if !active() || Instant::now() >= deadline {
            return Err("signature request cancelled or timed out".into());
        }
        Ok(())
    };
    check()?;
    let approval = Approval::new(context, identity.needs_pin());
    let mode = env::var("SSH_ASKPASS_REQUIRE").unwrap_or_default();
    let tty = if mode == "force" {
        None
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()
    };
    let mut answer = Zeroizing::new([0u8; 12]);
    let n = match tty {
        #[cfg(target_os = "macos")]
        None if mode != "never" && env::var_os("SSH_ASKPASS").is_none() => {
            let pin = macos::approve(&approval, &mut *answer, &check)?;
            check()?;
            return Ok((
                pin,
                CardWait {
                    medium: Some(medium),
                    dialog: None,
                },
            ));
        }
        Some(tty) => {
            let action = if approval.pin {
                "PIV PIN"
            } else {
                "Type yes to allow"
            };
            let card = match medium {
                ConnectionMedium::Nfc => "Keep your CanoKey on the NFC reader.",
                ConnectionMedium::Usb => "Connect your CanoKey.",
                _ => "Connect or tap your CanoKey.",
            };
            let host = match context {
                Request::Login {
                    route: Some(_),
                    fingerprint,
                    ..
                } => format!("Host fingerprint: {fingerprint}\n"),
                _ => String::new(),
            };
            let message = format!(
                "ckman: {}\n{}\n{host}{} {}\n{card}\n{action}: ",
                approval.title,
                approval.message,
                identity.comment(),
                identity.fingerprint()
            );
            terminal(tty, &message, &mut *answer, &check)?
        }
        None if mode != "never" => askpass(&approval.helper_prompt(), &mut *answer, &check)?,
        None => return Err("no controlling terminal and SSH_ASKPASS is disabled".into()),
    };
    check()?;
    let bytes = &answer[..n];
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    let pin = if approval.pin {
        Some(Pin::from_bytes(bytes).map_err(|_| "invalid PIV PIN length")?)
    } else if bytes == b"yes" {
        None
    } else {
        return Err("signature declined".into());
    };
    Ok((pin, CardWait::default()))
}

fn terminal(
    mut tty: File,
    message: &str,
    answer: &mut [u8],
    check: &dyn Fn() -> CliResult<()>,
) -> CliResult<usize> {
    let saved = termios::tcgetattr(&tty)?;
    let mut settings = saved.clone();
    settings.local_flags.remove(LocalFlags::ECHO);
    settings.local_flags.insert(LocalFlags::ICANON);
    termios::tcsetattr(&tty, SetArg::TCSAFLUSH, &settings)?;
    let result = (|| {
        tty.write_all(message.as_bytes())?;
        loop {
            check()?;
            let mut fds = [PollFd::new(tty.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, 150u16) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => return Ok(tty.read(answer)?),
            }
        }
    })();
    termios::tcsetattr(&tty, SetArg::TCSAFLUSH, &saved)?;
    writeln!(tty)?;
    result
}

fn askpass(
    message: &str,
    answer: &mut [u8],
    check: &dyn Fn() -> CliResult<()>,
) -> CliResult<usize> {
    let path = env::var_os("SSH_ASKPASS")
        .ok_or("no controlling terminal. Set SSH_ASKPASS to a trusted local helper")?;
    let mut child = Command::new(path)
        .arg(message)
        .env_remove("SSH_ASKPASS_PROMPT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    loop {
        if let Err(error) = check() {
            let _ = child.kill();
            child.wait()?;
            return Err(error);
        }
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err("SSH_ASKPASS declined the signature".into());
            }
            // A helper may leave a descendant holding the write end.
            let mut stdout = child.stdout.take().expect("piped stdout");
            fcntl(&stdout, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
            return Ok(stdout.read(answer)?);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[derive(Default)]
pub(super) struct CardWait {
    #[cfg(target_os = "macos")]
    medium: Option<ConnectionMedium>,
    #[cfg(target_os = "macos")]
    dialog: Option<macos::Dialog>,
}

impl CardWait {
    pub fn pause(&mut self, left: Duration) -> CliResult<()> {
        let delay = left.min(Duration::from_millis(200));
        #[cfg(target_os = "macos")]
        if let Some(medium) = self.medium {
            if self.dialog.is_none() {
                self.dialog = Some(macos::Dialog::waiting(left, medium)?);
            }
            return self.dialog.as_ref().expect("initialized above").wait(delay);
        }
        std::thread::sleep(delay);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::agent::policy::{Host, Route};

    #[test]
    fn forwarded_approval_shows_the_actual_account_and_separates_jump_hosts() {
        // A route without a user restriction must still identify the account
        // from the verified login, even when the key requires no PIN.
        let route = Route {
            user: None,
            hops: ["first.example", "second.example", "target.example"]
                .map(|name| Host {
                    name: name.into(),
                    keys: vec!["SHA256:test".into()],
                    cas: vec![],
                })
                .into(),
        };
        let request = Request::Login {
            user: "deploy",
            route: Some(&route),
            fingerprint: "SHA256:test",
        };
        let approval = Approval::new(&request, false);
        let mut lines = approval.message.lines();
        assert!(lines.next().unwrap().contains("deploy@target.example"));
        assert!(lines
            .next()
            .unwrap()
            .contains("first.example → second.example"));
        assert!(!approval.message.contains("PIN"));
        assert!(!approval.message.contains("yes"));
        assert!(approval.helper_prompt().contains("yes"));
    }
}
