//! age-plugin-canokey. Only export and identity-v1 need a PC/SC connection.

mod format;
mod hybrid;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::io;

use age_core::{
    format::{FileKey, Stanza},
    secrecy::ExposeSecret,
};
use age_plugin::{
    identity::{self, IdentityPluginV1},
    recipient::{self, RecipientPluginV1},
    Callbacks, PluginHandler,
};
use canokey::{DeviceProfile, SecretBytes};
use ckman_core::piv::{
    self, Access, Algorithm, KnownOrUnknown, MetadataReference, PublicKey, Slot, TouchPolicy,
};
use ckman_core::Exchange;
use clap::Parser;

use super::{checked_pin, describe_piv, needs_pin, parse_slot, CliResult, PivSession};
use crate::commands::Selection;
use format::{Identity, Recipient};

#[derive(Parser)]
#[command(name = "age-plugin-canokey", version)]
/// Export an age identity or recipient for CanoKey PIV keys.
///
/// Use an existing X25519 or P-256 key. Pair it with an ML-KEM-768
/// key for a native post-quantum age recipient.
///
/// For NFC, set CKMAN_AGE_NFC_READER to the reader name or a unique
/// substring in the environment of both this command and age.
pub struct Plugin {
    /// PIV slot (9a, 9c, 9d, 9e or 82-95).
    #[arg(short, long, value_parser = parse_slot, default_value = "9d")]
    slot: Slot,
    /// Pair with an ML-KEM-768 key in a separate slot on this CanoKey.
    #[arg(long, value_parser = parse_slot, value_name = "SLOT")]
    mlkem_slot: Option<Slot>,
    /// CanoKey serial number from ckman list.
    #[arg(short, long, value_name = "SERIAL")]
    device: Option<u32>,
    /// Print only the public age recipient.
    #[arg(short, long)]
    recipient: bool,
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
            return Err("--slot and --mlkem-slot must be different".into());
        }
        let mut session = connect_card(self.device)?;
        let serial = session
            .target
            .serial()
            .ok_or("CanoKey serial number unavailable")?;
        let (recipient, _) = read_recipient(&mut session, self.slot, self.mlkem_slot)?;
        if self.recipient {
            println!("{}", recipient.encode());
        } else {
            let identity = Identity {
                serial,
                slot: self.slot,
                mlkem_slot: self.mlkem_slot,
                recipient,
            };
            println!("# CanoKey {serial}, PIV slot {:02x}", self.slot.reference());
            if let Some(slot) = self.mlkem_slot {
                println!("# ML-KEM-768 slot {:02x}", slot.reference());
            }
            println!("# recipient: {}", identity.recipient.encode());
            println!("{}", identity.encode());
        }
        Ok(())
    }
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
    })?;
    // Explicit reader selection bypasses the serial filter in single_target.
    if let Some(serial) = device {
        if session.target.serial() != Some(serial) {
            return Err(format!("expected CanoKey {serial} in the selected NFC reader").into());
        }
    }
    Ok(session)
}

fn read_recipient(
    session: &mut PivSession,
    slot: Slot,
    mlkem_slot: Option<Slot>,
) -> CliResult<(Recipient, Vec<Slot>)> {
    let mut touch = Vec::new();
    let mut read_slot = |slot: Slot| -> CliResult<PublicKey> {
        let metadata = session.run(|profile, exchange| {
            piv::metadata(
                profile,
                MetadataReference::Key(slot),
                Access::None,
                exchange,
            )
        })?;
        let fields = super::into_metadata_fields(metadata);
        let public = fields
            .public_key
            .ok_or_else(|| format!("no public key metadata in slot {:02x}", slot.reference()))?;
        if session
            .profile()
            .key_algorithm_support(public.algorithm())
            .require()
            .is_err()
        {
            return Err("key algorithm is disabled or unavailable on this CanoKey".into());
        }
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
    let curve = read_slot(slot)?;
    let kem = mlkem_slot.map(read_slot).transpose()?;
    let recipient = Recipient::from_card(&curve, kem.as_ref())?;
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
                if let Err(error) = &shared {
                    *result = Err(error.to_string().into());
                }
                shared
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
        let (recipient, touch) = read_recipient(&mut session, self.slot, self.mlkem_slot)?;
        if self.recipient != recipient {
            return Err(format!("PIV public key changed on CanoKey {}", self.serial).into());
        }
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
