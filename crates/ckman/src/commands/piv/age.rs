//! age-plugin-canokey. Only export and identity-v1 need a PC/SC connection.

mod format;
mod hybrid;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use age_core::{
    format::{FileKey, Stanza},
    secrecy::ExposeSecret,
};
use age_plugin::{
    identity::{self, IdentityPluginV1},
    recipient::{self, RecipientPluginV1},
    Callbacks, PluginHandler,
};
use canokey::{DeviceProfile, SecretBytes, Support};
use ckman_core::piv::{self, Access, Algorithm, KnownOrUnknown, PublicKey, Slot, TouchPolicy};
use ckman_core::Exchange;
use clap::Parser;

use super::{
    algorithm_name, checked_pin, describe_piv, key_location, missing_key, needs_pin, parse_slot,
    read_key_fields, CliResult, PivSession,
};
use crate::commands::Selection;
use format::{Identity, Recipient};

#[derive(Parser)]
#[command(
    name = "age-plugin-canokey",
    version,
    after_long_help = "Examples with existing keys:
  ckman piv info
  age-plugin-canokey --slot 9d -o identity.txt
  age-plugin-canokey --slot 9d --mlkem-slot 83 -o hybrid.txt
  age-plugin-canokey --slot 9d --mlkem-slot 83 --recipient -o recipient.txt
  age -R recipient.txt -o notes.age notes.txt
  age -d -i hybrid.txt -o restored.txt notes.age"
)]
/// Export an age identity or public recipient from existing CanoKey PIV keys.
///
/// Run `ckman piv info` to find keys. The plugin reads slot 9d by default
/// and never generates keys. Keep the identity for decryption with the
/// original CanoKey. Share only the recipient.
///
/// For NFC, set CKMAN_AGE_NFC_READER to the full reader name or a unique
/// substring before export and decryption. Use `ckman --diagnose` to list readers.
pub struct Plugin {
    /// X25519 or P-256 slot (9a, 9c, 9d, 9e or 82-95).
    #[arg(short, long, value_parser = parse_slot, default_value = "9d")]
    slot: Slot,
    /// Add post-quantum protection using a separate ML-KEM-768 slot on the same CanoKey.
    #[arg(long, value_parser = parse_slot, value_name = "SLOT")]
    mlkem_slot: Option<Slot>,
    /// CanoKey serial number from ckman list.
    #[arg(short, long, value_name = "SERIAL")]
    device: Option<u32>,
    /// Export the public recipient instead of the identity.
    #[arg(long, short_alias = 'r')]
    recipient: bool,
    /// Write to a new file. Defaults to standard output. Existing files are never overwritten.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    #[arg(long, hide = true, exclusive = true)]
    age_plugin: Option<String>,
}

impl Plugin {
    pub fn run(self) -> CliResult<()> {
        if let Some(protocol) = self.age_plugin {
            age_plugin::run_state_machine(&protocol, Handler)?;
            return Ok(());
        }
        if self.mlkem_slot == Some(self.slot) {
            return Err(format!(
                "--slot and --mlkem-slot both select PIV slot {:02x}. Choose two different slots.",
                self.slot.reference()
            )
            .into());
        }
        let mut session = connect_card(self.device)?;
        let serial = session
            .target
            .serial()
            .ok_or("CanoKey serial number unavailable")?;
        let target = &mut session.target;
        let (recipient, _) = read_recipient(
            &target.profile,
            &mut |cmd| target.connection.exchange(cmd),
            self.slot,
            self.mlkem_slot,
            None,
        )?;
        let mut output = Vec::new();
        if self.recipient {
            writeln!(output, "{}", recipient.encode())?;
        } else {
            let identity = Identity {
                serial,
                slot: self.slot,
                mlkem_slot: self.mlkem_slot,
                recipient,
            };
            writeln!(
                output,
                "# CanoKey {serial}, PIV slot {:02x}",
                self.slot.reference()
            )?;
            if let Some(slot) = self.mlkem_slot {
                writeln!(output, "# ML-KEM-768 slot {:02x}", slot.reference())?;
            }
            writeln!(output, "# recipient: {}", identity.recipient.encode())?;
            writeln!(output, "{}", identity.encode())?;
        }
        match &self.output {
            None => crate::commands::output::write_stdout(&output),
            Some(path) => write_new(path, &output),
        }
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> CliResult<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => format!(
            "{} already exists. Choose a new output file.",
            path.display()
        ),
        _ => format!("cannot create {}: {error}", path.display()),
    })?;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    Ok(())
}

// age starts the plugin without user arguments. Keep the choice of NFC
// reader local to this host, independent of the portable identity file.
fn connect_card(device: Option<u32>) -> CliResult<PivSession> {
    let reader = match std::env::var("CKMAN_AGE_NFC_READER") {
        Ok(name) if !name.trim().is_empty() => name,
        Err(std::env::VarError::NotPresent) => {
            return PivSession::connect(Selection {
                device,
                ..Selection::default()
            });
        }
        _ => return Err("CKMAN_AGE_NFC_READER must be a non-empty reader name".into()),
    };
    let session = PivSession::connect(Selection {
        reader: Some(&reader),
        medium: canokey::ConnectionMedium::Nfc,
        device: None,
    })
    .map_err(|error| format!("CKMAN_AGE_NFC_READER: {error}"))?;
    // Explicit reader selection bypasses the serial filter in single_target.
    if let Some(serial) = device {
        let actual = session
            .target
            .serial()
            .ok_or("CanoKey serial number unavailable")?;
        if actual != serial {
            return Err(format!(
                "expected CanoKey {serial} in reader {reader}, found CanoKey {actual}"
            )
            .into());
        }
    }
    Ok(session)
}

fn check_algorithm(profile: &DeviceProfile, slot: Slot, algorithm: Algorithm) -> CliResult<()> {
    let status = profile.key_algorithm_support(algorithm);
    let name = algorithm_name(algorithm);
    let reason = match status.support {
        Support::Supported => return Ok(()),
        Support::Unknown => format!("cannot determine whether {name} is available"),
        Support::Unsupported
            if status.evidence == canokey::compatibility::Evidence::Observed
                && profile.algorithm_config().is_some_and(|cfg| !cfg.enabled()) =>
        {
            format!("{name} is disabled in the PIV configuration")
        }
        Support::Unsupported => format!("{name} is unsupported on this CanoKey"),
    };
    Err(format!("{}: {reason}", key_location(profile, slot.into())).into())
}

fn read_recipient(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, io::Error>,
    slot: Slot,
    mlkem_slot: Option<Slot>,
    expected: Option<&Recipient>,
) -> CliResult<(Recipient, Vec<Slot>)> {
    // During decryption, choosing another key cannot recover the file.
    let hint = |slot: Slot, error: String| {
        if expected.is_some() {
            return format!("{error}. Decryption requires the original key.");
        }
        let inspect = if profile.medium() == canokey::ConnectionMedium::Nfc {
            r#"ckman --reader "$CKMAN_AGE_NFC_READER" --medium nfc piv info"#.to_string()
        } else if let Some(serial) = crate::commands::profile_serial(profile) {
            format!("ckman --device {serial} piv info")
        } else {
            "ckman piv info".to_string()
        };
        let usage = if Some(slot) == mlkem_slot {
            "Use --mlkem-slot to select an existing ML-KEM-768 key."
        } else {
            "Use --slot to select an existing X25519 or P-256 key."
        };
        format!("{error}.\nRun `{inspect}` to inspect PIV slots.\n{usage}")
    };
    let mut touch = Vec::new();
    let mut read_slot = |slot: Slot| -> CliResult<PublicKey> {
        let fields = read_key_fields(profile, slot.into(), exchange)?
            .ok_or_else(|| hint(slot, missing_key(profile, slot.into())))?;
        let public = fields.public_key.ok_or_else(|| {
            let location = key_location(profile, slot.into());
            let error = match fields.algorithm_id {
                Some(id) if profile.algorithm_from_wire_id(id).is_none() => {
                    format!("{location} reports an unknown key algorithm (ID 0x{id:02x})")
                }
                _ => format!("cannot read the public key from {location}"),
            };
            hint(slot, error)
        })?;
        check_algorithm(profile, slot, public.algorithm())?;
        if matches!(
            fields.touch_policy,
            Some(KnownOrUnknown::Known(
                TouchPolicy::Always | TouchPolicy::Cached
            ))
        ) {
            touch.push(slot);
        }
        Ok(public)
    };
    let invalid = |slot: Slot, reason: String| {
        let location = key_location(profile, slot.into());
        hint(slot, format!("{location}: {reason}"))
    };
    let mismatch = |slot: Slot| invalid(slot, "public key does not match the identity".into());
    let mut recipient = Recipient::from_curve(&read_slot(slot)?).map_err(|e| invalid(slot, e))?;
    if expected.is_some_and(|key| !key.same_curve_key(&recipient)) {
        return Err(mismatch(slot).into());
    }
    if let Some(kem) = mlkem_slot {
        recipient = recipient
            .with_mlkem(&read_slot(kem)?)
            .map_err(|e| invalid(kem, e))?;
        if expected.is_some_and(|key| *key != recipient) {
            return Err(mismatch(kem).into());
        }
    }
    Ok((recipient, touch))
}

struct Handler;

impl PluginHandler for Handler {
    type RecipientV1 = Recipients;
    type IdentityV1 = Identities;

    fn recipient_v1(self) -> io::Result<Recipients> {
        Ok(Recipients(Vec::new()))
    }

    fn identity_v1(self) -> io::Result<Identities> {
        Ok(Identities(Vec::new()))
    }
}

struct Recipients(Vec<Recipient>);

impl RecipientPluginV1 for Recipients {
    fn add_recipient(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        let recipient =
            Recipient::parse(name, bytes).ok_or_else(|| recipient::Error::Recipient {
                index,
                message: "invalid CanoKey recipient".into(),
            })?;
        self.0.push(recipient);
        Ok(())
    }

    fn add_identity(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        let identity = Identity::parse(name, bytes).ok_or_else(|| recipient::Error::Identity {
            index,
            message: "invalid CanoKey identity".into(),
        })?;
        self.0.push(identity.recipient);
        Ok(())
    }

    fn labels(&mut self) -> HashSet<String> {
        if self.0.iter().any(Recipient::is_hybrid) {
            HashSet::from(["postquantum".to_owned()])
        } else {
            HashSet::new()
        }
    }

    fn wrap_file_keys(
        &mut self,
        keys: Vec<FileKey>,
        _: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        // One plugin invocation can bundle multiple recipients. Enforce
        // the same label constraint within the plugin as across plugins.
        if self.0.iter().any(Recipient::is_hybrid) && self.0.iter().any(|r| !r.is_hybrid()) {
            return Ok(Err(vec![recipient::Error::Internal {
                message: "cannot mix post-quantum and classic recipients".into(),
            }]));
        }
        let wrapped: Result<Vec<Vec<_>>, _> = keys
            .iter()
            .map(|key| self.0.iter().map(|r| r.wrap(key)).collect())
            .collect();
        Ok(wrapped.map_err(|message| {
            vec![recipient::Error::Internal {
                message: message.into(),
            }]
        }))
    }
}

struct Identities(Vec<Identity>);

struct CardInput<'a> {
    slot: Slot,
    algorithm: Algorithm,
    data: &'a [u8],
}

impl IdentityPluginV1 for Identities {
    fn add_identity(
        &mut self,
        index: usize,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        let identity = Identity::parse(name, bytes).ok_or_else(|| identity::Error::Identity {
            index,
            message: "invalid CanoKey identity".into(),
        })?;
        self.0.push(identity);
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        mut callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut results = HashMap::new();
        for (index, identity) in self.0.iter().enumerate() {
            // Open one lease per matching identity. Remember failures across
            // files so a bad PIN or a lost connection cannot trigger retries.
            let mut card = None;
            let mut derive = |input: CardInput<'_>| {
                let result = card.get_or_insert_with(|| identity.connect());
                let (session, touch) = result.as_mut().map_err(|e| e.to_string())?;
                if touch.contains(&input.slot) {
                    let _ = callbacks
                        .message(&format!("Touch CanoKey {} when it blinks", identity.serial))?;
                }
                let target = &mut session.target;
                let location = key_location(&target.profile, input.slot.into());
                let shared = input.derive(
                    &target.profile,
                    &mut |cmd| target.connection.exchange(cmd),
                    || {
                        let prompt = format!(
                            "PIV PIN for CanoKey {} (slot {:02x})",
                            identity.serial,
                            input.slot.reference()
                        );
                        callbacks
                            .request_secret(&prompt)?
                            .map_err(|_| "PIV PIN request cancelled or unavailable".into())
                    },
                );
                shared.map_err(|error| {
                    let message = format!("{location}: {error}");
                    *result = Err(message.clone().into());
                    message.into()
                })
            };
            for (file_index, file) in files.iter().enumerate() {
                if matches!(results.get(&file_index), Some(Ok(_))) {
                    continue;
                }
                match identity.unwrap_file(index, file_index, file, &mut derive) {
                    Ok(Some(key)) => {
                        results.insert(file_index, Ok(key));
                    }
                    Ok(None) => (),
                    Err(error) => {
                        results.insert(file_index, Err(vec![error]));
                    }
                }
            }
        }
        Ok(results)
    }
}

impl Identity {
    fn unwrap_file(
        &self,
        index: usize,
        file_index: usize,
        file: &[Stanza],
        mut derive: impl FnMut(CardInput<'_>) -> CliResult<SecretBytes>,
    ) -> Result<Option<FileKey>, identity::Error> {
        for (stanza_index, stanza) in file.iter().enumerate() {
            let Some(peer) =
                self.recipient
                    .candidate(stanza)
                    .map_err(|message| identity::Error::Stanza {
                        file_index,
                        stanza_index,
                        message: message.into(),
                    })?
            else {
                continue;
            };
            let failure = |error: Box<dyn std::error::Error>| identity::Error::Identity {
                index,
                message: error.to_string(),
            };
            let shared = derive(CardInput {
                slot: self.slot,
                algorithm: self.recipient.algorithm(),
                data: &peer.card_input,
            })
            .map_err(failure)?;
            let pq = match (&peer.kem, self.mlkem_slot) {
                (Some((_, ciphertext)), Some(slot)) => Some(
                    derive(CardInput {
                        slot,
                        algorithm: Algorithm::MlKem768,
                        data: ciphertext,
                    })
                    .map_err(failure)?,
                ),
                (None, None) => None,
                _ => return Err(failure("inconsistent hybrid identity".into())),
            };
            // X25519 is anonymous and P-256 tags can collide. Only a valid
            // authentication tag identifies the right recipient.
            if let Some(key) = self.recipient.unwrap(
                &peer,
                shared.as_bytes(),
                pq.as_ref().map(SecretBytes::as_bytes),
                &stanza.body,
            ) {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    fn connect(&self) -> CliResult<(PivSession, Vec<Slot>)> {
        let mut session = connect_card(Some(self.serial))?;
        let target = &mut session.target;
        let (_, touch) = read_recipient(
            &target.profile,
            &mut |cmd| target.connection.exchange(cmd),
            self.slot,
            self.mlkem_slot,
            Some(&self.recipient),
        )?;
        Ok((session, touch))
    }
}

impl CardInput<'_> {
    fn derive(
        &self,
        profile: &DeviceProfile,
        exchange: &mut Exchange<'_, io::Error>,
        request_pin: impl FnOnce() -> CliResult<age_core::secrecy::SecretString>,
    ) -> CliResult<SecretBytes> {
        // Metadata selected PIV on this lease. Keep the authorization for
        // subsequent anonymous X25519 stanzas if the card permits it.
        let mut derive = |access| {
            if self.algorithm == Algorithm::MlKem768 {
                piv::decapsulate(
                    profile,
                    self.slot,
                    SecretBytes::new(self.data.to_vec()),
                    access,
                    exchange,
                )
            } else {
                piv::derive(
                    profile,
                    self.slot,
                    self.algorithm,
                    self.data.to_vec(),
                    access,
                    exchange,
                )
            }
        };
        match derive(Access::Existing) {
            Ok(shared) => Ok(shared),
            Err(error) if needs_pin(&error) => {
                let pin = checked_pin(profile, request_pin()?.expose_secret().as_bytes())?;
                derive(Access::Pin(pin)).map_err(|error| describe_piv(&error).into())
            }
            Err(error) => Err(describe_piv(&error).into()),
        }
    }
}
