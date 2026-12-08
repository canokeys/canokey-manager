use super::{confirm, single_target, CliResult, Target};
use ckman_core::admin::{self, Applet};
use ckman_core::openpgp::{self, Password, PasswordReference, Slot};
use ckman_core::{DriveError, Exchange};
use ckman_transport::pcsc::Pcsc;

use canokey::{DeviceProfile, ErrorKind, SecretBytes, SecretReference};
use clap::{Subcommand, ValueEnum};
use std::io;

#[derive(Subcommand)]
pub enum OpenPgpCommand {
    /// Display general status of the OpenPGP application.
    Info,
    /// Reset the OpenPGP application, deleting all keys and data.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
        /// CanoKey Admin PIN (prompted when omitted).
        #[arg(long, value_name = "PIN", value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Manage PIN, Reset Code and Admin PIN.
    Access {
        #[command(subcommand)]
        command: AccessCommand,
    },
    /// Manage cardholder data (name, login, language, sex, URL).
    Cardholder {
        #[command(subcommand)]
        command: CardholderCommand,
    },
    /// Manage private keys.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Manage certificates.
    Certificates {
        #[command(subcommand)]
        command: CertificatesCommand,
    },
}

#[derive(Subcommand)]
pub enum AccessCommand {
    /// Set retry counters for PIN, Reset Code and Admin PIN.
    ///
    /// Note: this resets the PIN and Admin PIN to their factory defaults.
    SetRetries {
        /// PIN retry count (1-15).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=15))]
        pin_retries: u8,
        /// Reset Code retry count (1-15).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=15))]
        reset_code_retries: u8,
        /// Admin PIN retry count (1-15).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=15))]
        admin_pin_retries: u8,
        /// Admin PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Change the User PIN.
    ChangePin {
        /// Current PIN (prompted when omitted).
        #[arg(short = 'P', long, value_parser = crate::commands::secret_arg)]
        pin: Option<crate::commands::SecretString>,
        /// New PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        new_pin: Option<crate::commands::SecretString>,
    },
    /// Change the Admin PIN.
    ChangeAdminPin {
        /// Current Admin PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
        /// New Admin PIN (prompted when omitted).
        #[arg(short = 'n', long, value_parser = crate::commands::secret_arg)]
        new_admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set (or, with --clear, remove) the Reset Code.
    ChangeResetCode {
        /// Admin PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
        /// New Reset Code (prompted when omitted; long-only: the global
        /// -r/--reader owns the short flag).
        #[arg(long, value_parser = crate::commands::secret_arg)]
        reset_code: Option<crate::commands::SecretString>,
        /// Remove the Reset Code instead of setting one.
        #[arg(short, long)]
        clear: bool,
    },
    /// Unblock and set a new PIN using the Reset Code or the Admin PIN.
    UnblockPin {
        /// Admin PIN (use "-" to prompt).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
        /// Reset Code (long-only: the global -r/--reader owns the short flag).
        #[arg(long, value_parser = crate::commands::secret_arg)]
        reset_code: Option<crate::commands::SecretString>,
        /// New PIN (prompted when omitted).
        #[arg(short = 'n', long, value_parser = crate::commands::secret_arg)]
        new_pin: Option<crate::commands::SecretString>,
    },
    /// Set the signature PIN policy.
    SetSignaturePolicy {
        /// Whether the PIN is required for every signature or once per session.
        #[arg(value_enum)]
        policy: SignaturePolicyArg,
        /// Admin PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set the card-wide touch cache duration in seconds (0 disables caching).
    SetTouchCache {
        /// Cache duration in seconds.
        seconds: u8,
        /// Admin PIN (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
}

#[derive(Subcommand)]
pub enum CardholderCommand {
    /// Set the cardholder name (at most 39 bytes; empty clears it).
    SetName {
        /// The cardholder name.
        name: String,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set the login data (at most 63 bytes; empty clears it).
    SetLogin {
        /// The login (typically a user name).
        login: String,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set the language preferences (ISO 639-1 codes, at most 8 bytes; empty
    /// clears them).
    SetLanguage {
        /// Language code(s), e.g. "en" or "de en".
        language: String,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set the sex marker (ISO/IEC 5218).
    SetSex {
        /// Sex marker.
        #[arg(value_enum)]
        sex: SexArg,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Set the public-key URL (at most 255 bytes; empty clears it).
    SetUrl {
        /// The URL pointing at the public key.
        url: String,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum SexArg {
    Male,
    Female,
    Unspecified,
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Show metadata about a private key.
    Info {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
    },
    /// Generate a key pair on the device (replacing any key in the slot).
    Generate {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// Set the slot's algorithm attributes first (discards any existing key).
        #[arg(long, value_enum)]
        algorithm: Option<KeyAlgorithmArg>,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Import a private key (PEM/DER/PKCS#12: PKCS#8, PKCS#1, SEC1; a bundle
    /// contributes its first private key).
    Import {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// File containing the private key ('-' for stdin).
        private_key: String,
        /// Set the slot's algorithm attributes first (discards any existing key).
        #[arg(long, value_enum)]
        algorithm: Option<KeyAlgorithmArg>,
        /// Password used to decrypt the private key.
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        password: Option<crate::commands::SecretString>,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Export the public key of a slot.
    Export {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// File to write the public key to ('-' for stdout).
        public_key_output: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
    },
    /// Set the touch policy for a key slot.
    SetTouch {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// Touch policy to set. Caching is card-wide; configure it with
        /// `openpgp access set-touch-cache`.
        #[arg(value_enum)]
        policy: TouchPolicyArg,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum CertificatesCommand {
    /// Import a certificate (PEM/DER) for a key slot.
    Import {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// File containing the certificate ('-' for stdin).
        certificate: String,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Export the certificate of a key slot.
    Export {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// File to write the certificate to ('-' for stdout).
        certificate: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
    },
    /// Delete the certificate of a key slot (the key is retained).
    Delete {
        /// Key slot.
        #[arg(value_enum)]
        key: KeySlotArg,
        /// Admin PIN (prompted when omitted).
        #[arg(short = 'a', long, value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeySlotArg {
    Sig,
    Dec,
    Aut,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyAlgorithmArg {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EccP256,
    EccP384,
    EccP521,
    Secp256k1,
    Ed25519,
    X25519,
    Ed448,
    X448,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum TouchPolicyArg {
    Off,
    On,
    Fixed,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SignaturePolicyArg {
    Always,
    Once,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum EncodingArg {
    Pem,
    Der,
}

pub fn run(device: Option<u32>, reader: Option<&str>, command: &OpenPgpCommand) -> CliResult<()> {
    match command {
        OpenPgpCommand::Info => info(device, reader),
        OpenPgpCommand::Reset { force, admin_pin } => {
            reset(device, reader, *force, super::secret_str(admin_pin))
        }
        OpenPgpCommand::Access { command } => access(device, reader, command),
        OpenPgpCommand::Cardholder { command } => cardholder(device, reader, command),
        OpenPgpCommand::Keys { command } => keys(device, reader, command),
        OpenPgpCommand::Certificates { command } => certificates(device, reader, command),
    }
}

fn slot_of(arg: KeySlotArg) -> Slot {
    match arg {
        KeySlotArg::Sig => Slot::Signature,
        KeySlotArg::Dec => Slot::Decryption,
        KeySlotArg::Aut => Slot::Authentication,
    }
}

fn slot_name(slot: Slot) -> &'static str {
    match slot {
        Slot::Signature => "Signature",
        Slot::Decryption => "Decryption",
        Slot::Authentication => "Authentication",
    }
}

fn algorithm_of(arg: KeyAlgorithmArg) -> openpgp::Algorithm {
    use openpgp::Algorithm;
    match arg {
        KeyAlgorithmArg::Rsa2048 => Algorithm::Rsa2048,
        KeyAlgorithmArg::Rsa3072 => Algorithm::Rsa3072,
        KeyAlgorithmArg::Rsa4096 => Algorithm::Rsa4096,
        KeyAlgorithmArg::EccP256 => Algorithm::EccP256,
        KeyAlgorithmArg::EccP384 => Algorithm::EccP384,
        KeyAlgorithmArg::EccP521 => Algorithm::EccP521,
        KeyAlgorithmArg::Secp256k1 => Algorithm::Secp256k1,
        KeyAlgorithmArg::Ed25519 => Algorithm::Ed25519,
        KeyAlgorithmArg::X25519 => Algorithm::X25519,
        KeyAlgorithmArg::Ed448 => Algorithm::Ed448,
        KeyAlgorithmArg::X448 => Algorithm::X448,
    }
}

fn describe(error: &DriveError<io::Error>) -> String {
    match error {
        DriveError::Transport(error) => format!("transport exchange failed: {error}"),
        DriveError::Protocol(error) => match error.kind {
            ErrorKind::AuthenticationFailed => match error.reference {
                Some(SecretReference::Pw3) => "incorrect Admin PIN".to_string(),
                Some(SecretReference::ResetCode) => "incorrect Reset Code".to_string(),
                _ => match error.retries_remaining {
                    Some(retries) => format!("incorrect PIN ({retries} attempts remaining)"),
                    None => "incorrect PIN".to_string(),
                },
            },
            ErrorKind::PinBlocked => match error.reference {
                Some(SecretReference::Pw3) => "the Admin PIN is blocked".to_string(),
                Some(SecretReference::ResetCode) => "the Reset Code is blocked".to_string(),
                _ => "the PIN is blocked".to_string(),
            },
            ErrorKind::NotFound => "not found on the device".to_string(),
            ErrorKind::UnsupportedAlgorithm => {
                "algorithm does not match the slot's configured attributes (use --algorithm \
                 to change them, which discards the existing key)"
                    .to_string()
            }
            ErrorKind::CapabilityUnknown => {
                "unrecognized firmware; refusing to attempt the operation".to_string()
            }
            ErrorKind::UnsupportedFeature => {
                "this firmware does not support the operation".to_string()
            }
            ErrorKind::SecurityStatusNotSatisfied => {
                "the operation requires authentication".to_string()
            }
            ErrorKind::ConditionsNotSatisfied => {
                "the card refused the operation (conditions not satisfied)".to_string()
            }
            _ => format!("protocol error: {error}"),
        },
    }
}

struct OpenPgpSession {
    target: Target,
}

impl OpenPgpSession {
    fn connect(device: Option<u32>, reader: Option<&str>) -> CliResult<Self> {
        let pcsc = Pcsc::establish()?;
        let target = single_target(&pcsc, device, reader)?;
        Ok(Self { target })
    }

    fn profile(&self) -> &DeviceProfile {
        &self.target.profile
    }

    fn run<T>(
        &mut self,
        operation: impl FnOnce(
            &DeviceProfile,
            &mut Exchange<'_, io::Error>,
        ) -> Result<T, DriveError<io::Error>>,
    ) -> CliResult<T> {
        operation(&self.target.profile, &mut |command| {
            self.target.connection.exchange(command)
        })
        .map_err(|error| describe(&error).into())
    }

    fn password(
        value: Option<&str>,
        prompt: &str,
        minimum: usize,
        name: &str,
    ) -> CliResult<super::SecretString> {
        let value = match value {
            Some(value) => super::SecretString::new(value.to_string()),
            None => super::prompt_password(&format!("{prompt}: "))?,
        };
        if value.len() < minimum || value.len() > 64 {
            return Err(format!("{name} must be {minimum}-64 characters").into());
        }
        Ok(value)
    }

    fn pin(value: Option<&str>, prompt: &str) -> CliResult<Password> {
        let pin = Self::password(value, prompt, 6, "PIN")?;
        Ok(Password::from_bytes(pin.as_bytes()).expect("length checked"))
    }

    fn admin_string(value: Option<&str>, prompt: &str) -> CliResult<super::SecretString> {
        Self::password(value, prompt, 8, "Admin PIN")
    }

    fn admin(value: Option<&str>, prompt: &str) -> CliResult<Password> {
        let pin = Self::admin_string(value, prompt)?;
        Ok(Password::from_bytes(pin.as_bytes()).expect("length checked"))
    }

    fn new_password(prompt: &str, minimum: usize, name: &str) -> CliResult<Password> {
        let entered = Self::password(None, prompt, minimum, name)?;
        let repeated = super::prompt_password(&format!("Repeat the {name}: "))?;
        if entered.as_str() != repeated.as_str() {
            return Err(format!("the {name}s do not match").into());
        }
        Ok(Password::from_bytes(entered.as_bytes()).expect("length checked"))
    }
}

fn fingerprint_hex(fingerprint: Option<[u8; 20]>) -> Option<String> {
    use std::fmt::Write as _;
    let fingerprint = fingerprint?;
    if fingerprint.iter().all(|b| *b == 0) {
        return None;
    }
    Some(fingerprint.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02X}");
        out
    }))
}

/// UIF's first byte is policy; the second describes the input mechanism
/// (0x20 means a button), not whether the card-wide cache is enabled.
fn touch_policy_name(uif: Option<[u8; 2]>) -> &'static str {
    match uif.map(|[policy, _]| policy) {
        Some(0) => "off",
        Some(1) => "on",
        Some(2) => "fixed",
        _ => "unknown",
    }
}

fn touch_cache_time(session: &mut OpenPgpSession) -> CliResult<Option<u8>> {
    use canokey::compatibility::{Capability, Support};
    if session.profile().capability(Capability::OpenPgpUif).support != Support::Supported {
        return Ok(None);
    }
    session.run(openpgp::read_touch_cache_time).map(Some)
}

fn key_is_present(data: &openpgp::ApplicationData, slot: Slot) -> CliResult<bool> {
    Ok(match openpgp::key_information(data, slot)? {
        Some(status) => status != 0,
        None => fingerprint_hex(data.fingerprint(slot)?).is_some(),
    })
}

fn key_origin(data: &openpgp::ApplicationData, slot: Slot) -> CliResult<&'static str> {
    Ok(match openpgp::key_information(data, slot)? {
        Some(1) => "generated on device",
        Some(2) => "imported",
        _ => "unknown",
    })
}

/// Algorithm attributes rendered as names (`RSA2048`, curve names).
/// Device-controlled bytes are never trusted: empty and short inputs render
/// as an `unknown (hex)` fallback.
fn attributes_name(attributes: Option<&[u8]>) -> String {
    let Some(attributes) = attributes else {
        return "unknown".to_string();
    };
    match attributes.first() {
        Some(1) if attributes.len() >= 3 => {
            format!("RSA{}", u16::from_be_bytes([attributes[1], attributes[2]]))
        }
        Some(0x12 | 0x13 | 0x16) => {
            // Match the known curve OID bytes.
            match &attributes[1..] {
                [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7] => "ECCP256".to_string(),
                [0x2b, 0x81, 4, 0, 0x22] => "ECCP384".to_string(),
                [0x2b, 0x81, 4, 0, 0x23] => "ECCP521".to_string(),
                [0x2b, 0x81, 4, 0, 10] => "SECP256K1".to_string(),
                [0x2b, 6, 1, 4, 1, 0xda, 0x47, 15, 1] => "ED25519".to_string(),
                [0x2b, 6, 1, 4, 1, 0x97, 0x55, 1, 5, 1] => "X25519".to_string(),
                [0x2b, 0x65, 0x71] => "ED448".to_string(),
                [0x2b, 0x65, 0x6f] => "X448".to_string(),
                other => format!("unknown ({})", super_hex(other)),
            }
        }
        _ => format!("unknown ({})", super_hex(attributes)),
    }
}

fn super_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

// Optional data objects may be absent, but a failed read is not absence.
fn optional_record<T, E>(result: Result<T, DriveError<E>>) -> Result<Option<T>, DriveError<E>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(DriveError::Protocol(error))
            if matches!(
                error.phase,
                canokey::Phase::Construction | canokey::Phase::Command
            ) && matches!(
                error.kind,
                ErrorKind::NotFound | ErrorKind::UnsupportedFeature
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn info(device: Option<u32>, reader: Option<&str>) -> CliResult<()> {
    let mut session = OpenPgpSession::connect(device, reader)?;
    let data =
        session.run(|profile, exchange| openpgp::read_application_data(profile, exchange))?;
    if let Some(aid) = data.aid()? {
        println!("OpenPGP version:          {:x}.{:x}", aid[6], aid[7]);
    }
    println!(
        "Firmware version:         {}",
        String::from_utf8_lossy(session.profile().info().firmware_text())
    );
    if let Some(status) = data.password_status()? {
        println!("PIN tries remaining:      {}", status.retries[0]);
        println!("Reset code tries remaining: {}", status.retries[1]);
        println!("Admin PIN tries remaining: {}", status.retries[2]);
        println!(
            "Require PIN for signature: {}",
            if status.signature_policy == 0 {
                "always"
            } else {
                "once"
            }
        );
    }
    // The pinned firmware evidence has no KDF data object; nothing is printed
    // rather than claiming a hardcoded "disabled" state.
    if let Some(cardholder) = session.run(|profile, exchange| {
        optional_record(openpgp::read_cardholder_data(profile, exchange))
    })? {
        if let Some(name) = cardholder.name()? {
            println!(
                "Cardholder name:          {}",
                String::from_utf8_lossy(name)
            );
        }
        if let Some(language) = cardholder.language()? {
            println!(
                "Language preferences:     {}",
                String::from_utf8_lossy(language)
            );
        }
        if let Some(sex) = cardholder.sex()? {
            println!("Sex:                      {}", String::from_utf8_lossy(sex));
        }
    }
    // Login and URL are standalone data objects outside DO 65.
    for (tag, label) in [(0x5e, "Login:"), (0x5f50, "URL:")] {
        if let Some(bytes) = session
            .run(|profile, exchange| optional_record(openpgp::read_data(profile, tag, exchange)))?
        {
            if !bytes.as_bytes().is_empty() {
                println!("{label:<26}{}", String::from_utf8_lossy(bytes.as_bytes()));
            }
        }
    }
    if let Some(seconds) = touch_cache_time(&mut session)? {
        println!("Touch cache time:         {seconds} second(s)");
    }
    for slot in [Slot::Signature, Slot::Decryption, Slot::Authentication] {
        if !key_is_present(&data, slot)? {
            continue;
        }
        let fingerprint =
            fingerprint_hex(data.fingerprint(slot)?).unwrap_or_else(|| "not set".to_string());
        println!("{} key:", slot_name(slot));
        println!("  Fingerprint:   {fingerprint}");
        println!("  Origin:        {}", key_origin(&data, slot)?);
        println!(
            "  Touch policy:  {}",
            touch_policy_name(data.touch_policy(slot)?)
        );
    }
    Ok(())
}

fn reset(
    device: Option<u32>,
    reader: Option<&str>,
    force: bool,
    admin_pin: Option<&str>,
) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, device, reader)?;
    if !force
        && !confirm(
            "This will delete all stored OpenPGP keys and data and restore factory settings. Proceed?",
        )?
    {
        return Err("OpenPGP reset aborted".into());
    }
    println!("Resetting OpenPGP data, don't remove the CanoKey...");
    let pin = admin_pin
        .map(|pin| admin::Pin::from_bytes(pin.as_bytes()).map_err(|error| format!("{error}")))
        .transpose()?;
    super::with_admin_pin_retry(pin, |pin| {
        admin::reset_applet(&target.profile, Applet::OpenPgp, pin, &mut |command| {
            target.connection.exchange(command)
        })
    })?;
    println!("Reset complete. OpenPGP data has been cleared and default PINs are set.");
    println!("PIN:         123456");
    println!("Reset code:  not set");
    println!("Admin PIN:   12345678");
    Ok(())
}

fn access(device: Option<u32>, reader: Option<&str>, command: &AccessCommand) -> CliResult<()> {
    match command {
        AccessCommand::SetRetries {
            pin_retries,
            reset_code_retries,
            admin_pin_retries,
            admin_pin,
            force,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            println!(
                "WARNING: This resets the PIN and Admin PIN to their factory defaults (the Reset Code is unchanged)."
            );
            if !force
                && !confirm(&format!(
                    "Set retry counters to: PIN={pin_retries}, Reset Code={reset_code_retries}, Admin PIN={admin_pin_retries}?"
                ))?
            {
                return Err("aborted".into());
            }
            session.run(|profile, exchange| {
                openpgp::reset_retries(
                    profile,
                    [*pin_retries, *reset_code_retries, *admin_pin_retries],
                    admin,
                    exchange,
                )
            })?;
            println!("Number of PIN/Reset Code/Admin PIN retries set.");
            println!("Default values have been restored:");
            println!("PIN:         123456");
            println!("Admin PIN:   12345678");
            Ok(())
        }
        AccessCommand::ChangePin { pin, new_pin } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let old = OpenPgpSession::pin(super::secret_str(pin), "Enter PIN")?;
            let new = match new_pin {
                Some(pin) => OpenPgpSession::pin(Some(pin.as_str()), "Enter PIN")?,
                None => OpenPgpSession::new_password("New PIN", 6, "PIN")?,
            };
            session.run(|profile, exchange| {
                openpgp::change_password(profile, PasswordReference::Pw1Sign, old, new, exchange)
            })?;
            println!("User PIN has been changed.");
            Ok(())
        }
        AccessCommand::ChangeAdminPin {
            admin_pin,
            new_admin_pin,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let old = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            let new = match new_admin_pin {
                Some(pin) => OpenPgpSession::admin(Some(pin.as_str()), "Enter Admin PIN")?,
                None => OpenPgpSession::new_password("New Admin PIN", 8, "Admin PIN")?,
            };
            session.run(|profile, exchange| {
                openpgp::change_password(profile, PasswordReference::Pw3, old, new, exchange)
            })?;
            println!("Admin PIN has been changed.");
            Ok(())
        }
        AccessCommand::ChangeResetCode {
            admin_pin,
            reset_code,
            clear,
        } => {
            if *clear && reset_code.is_some() {
                return Err("--clear cannot be combined with --reset-code".into());
            }
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            let code = if *clear {
                None
            } else {
                Some(match reset_code {
                    Some(code) => OpenPgpSession::admin(Some(code.as_str()), "Enter Reset Code")?,
                    None => OpenPgpSession::new_password("New Reset Code", 8, "Reset Code")?,
                })
            };
            session
                .run(|profile, exchange| openpgp::set_reset_code(profile, code, admin, exchange))?;
            if *clear {
                println!("Reset Code has been removed.");
            } else {
                println!("Reset Code has been changed.");
            }
            Ok(())
        }
        AccessCommand::UnblockPin {
            admin_pin,
            reset_code,
            new_pin,
        } => {
            if reset_code.is_some() && admin_pin.is_some() {
                return Err("only one of --reset-code and --admin-pin may be used".into());
            }
            let mut session = OpenPgpSession::connect(device, reader)?;
            let new = match new_pin {
                Some(pin) => OpenPgpSession::pin(Some(pin.as_str()), "Enter PIN")?,
                None => OpenPgpSession::new_password("New PIN", 6, "PIN")?,
            };
            match (admin_pin, reset_code) {
                (Some(admin), None) => {
                    let admin = if admin.as_str() == "-" {
                        OpenPgpSession::admin(None, "Enter Admin PIN")?
                    } else {
                        OpenPgpSession::admin(Some(admin.as_str()), "Enter Admin PIN")?
                    };
                    session.run(|profile, exchange| {
                        openpgp::unblock_with_admin(profile, new, admin, exchange)
                    })?;
                }
                (None, code) => {
                    let code = match code {
                        Some(code) => {
                            OpenPgpSession::admin(Some(code.as_str()), "Enter Reset Code")?
                        }
                        None => OpenPgpSession::admin(None, "Enter Reset Code")?,
                    };
                    session.run(|profile, exchange| {
                        openpgp::unblock_with_code(profile, code, new, exchange)
                    })?;
                }
                (Some(_), Some(_)) => unreachable!("rejected above"),
            }
            println!("User PIN has been changed.");
            Ok(())
        }
        AccessCommand::SetSignaturePolicy { policy, admin_pin } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            let reuse = *policy == SignaturePolicyArg::Once;
            session.run(|profile, exchange| {
                openpgp::set_signature_policy(profile, reuse, admin, exchange)
            })?;
            println!("Signature PIN policy has been set.");
            Ok(())
        }
        AccessCommand::SetTouchCache { seconds, admin_pin } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            session.run(|profile, exchange| {
                openpgp::set_touch_cache_time(profile, *seconds, admin, exchange)
            })?;
            println!("Touch cache time set to {seconds} second(s).");
            Ok(())
        }
    }
}

fn cardholder(
    device: Option<u32>,
    reader: Option<&str>,
    command: &CardholderCommand,
) -> CliResult<()> {
    let mut session = OpenPgpSession::connect(device, reader)?;
    let (label, value) = match command {
        CardholderCommand::SetName { name, .. } => {
            if name.len() > 39 {
                return Err("the cardholder name must be at most 39 bytes".into());
            }
            ("Name", openpgp::DataWrite::Name(name.clone().into_bytes()))
        }
        CardholderCommand::SetLogin { login, .. } => {
            if login.len() > 63 {
                return Err("the login must be at most 63 bytes".into());
            }
            (
                "Login",
                openpgp::DataWrite::Login(SecretBytes::new(login.clone().into_bytes())),
            )
        }
        CardholderCommand::SetLanguage { language, .. } => {
            if language.len() > 8 {
                return Err("the language preferences must be at most 8 bytes".into());
            }
            (
                "Language preferences",
                openpgp::DataWrite::Language(language.clone().into_bytes()),
            )
        }
        CardholderCommand::SetSex { sex, .. } => (
            "Sex marker",
            openpgp::DataWrite::Sex(match sex {
                SexArg::Male => b'1',
                SexArg::Female => b'2',
                SexArg::Unspecified => b'9',
            }),
        ),
        CardholderCommand::SetUrl { url, .. } => {
            if url.len() > 255 {
                return Err("the URL must be at most 255 bytes".into());
            }
            ("URL", openpgp::DataWrite::Url(url.clone().into_bytes()))
        }
    };
    let admin_pin = match command {
        CardholderCommand::SetName { admin_pin, .. }
        | CardholderCommand::SetLogin { admin_pin, .. }
        | CardholderCommand::SetLanguage { admin_pin, .. }
        | CardholderCommand::SetSex { admin_pin, .. }
        | CardholderCommand::SetUrl { admin_pin, .. } => admin_pin,
    };
    let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
    session.run(|profile, exchange| openpgp::write_data(profile, value, admin, exchange))?;
    println!("{label} has been set.");
    Ok(())
}

fn keys(device: Option<u32>, reader: Option<&str>, command: &KeysCommand) -> CliResult<()> {
    match command {
        KeysCommand::Info { key } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let slot = slot_of(*key);
            let data = session
                .run(|profile, exchange| openpgp::read_application_data(profile, exchange))?;
            if openpgp::key_information(&data, slot)? == Some(0) {
                return Err(format!("no key stored in slot {:?}", slot_name(slot)).into());
            }
            println!("Key slot:      {}", slot_name(slot));
            println!(
                "Fingerprint:   {}",
                fingerprint_hex(data.fingerprint(slot)?).unwrap_or_else(|| "not set".to_string())
            );
            println!(
                "Algorithm:     {}",
                attributes_name(data.algorithm_attributes(slot)?)
            );
            println!("Origin:        {}", key_origin(&data, slot)?);
            if let Some(time) = data.generation_time(slot)? {
                if time != 0 {
                    println!("Created:       {time}");
                }
            }
            println!(
                "Touch policy:  {}",
                touch_policy_name(data.touch_policy(slot)?)
            );
            if let Some(seconds) = touch_cache_time(&mut session)? {
                println!("Touch cache:   {seconds} second(s) (card-wide)");
            }
            Ok(())
        }
        KeysCommand::Generate {
            key,
            algorithm,
            admin_pin,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let slot = slot_of(*key);
            if let Some(algorithm) = algorithm {
                validate_generation_algorithm(session.profile(), slot, algorithm_of(*algorithm))?;
            }
            let admin =
                OpenPgpSession::admin_string(super::secret_str(admin_pin), "Enter Admin PIN")?;
            if let Some(algorithm) = algorithm {
                println!(
                    "Setting the slot algorithm discards any existing key in the slot; generating a new key."
                );
                let pw3 = Password::from_bytes(admin.as_bytes()).expect("length checked");
                session.run(|profile, exchange| {
                    openpgp::set_algorithm(profile, slot, algorithm_of(*algorithm), pw3, exchange)
                })?;
            }
            let pw3 = Password::from_bytes(admin.as_bytes()).expect("length checked");
            let public = session
                .run(|profile, exchange| openpgp::generate_key(profile, slot, pw3, exchange))?;
            let _ = public;
            println!("Key generated in slot {}.", slot_name(slot));
            Ok(())
        }
        KeysCommand::Import {
            key,
            private_key,
            algorithm,
            password,
            admin_pin,
        } => {
            let data = super::input::read_secret(private_key)?;
            let imported = super::parse_private_key_input(&data, password)?;
            validate_import_algorithm(imported.algorithm, *algorithm, slot_of(*key))?;
            let material = imported.openpgp_key().map_err(|error| format!("{error}"))?;
            let mut session = OpenPgpSession::connect(device, reader)?;
            let slot = slot_of(*key);
            let admin =
                OpenPgpSession::admin_string(super::secret_str(admin_pin), "Enter Admin PIN")?;
            if let Some(algorithm) = algorithm {
                println!(
                    "Setting the slot algorithm discards any existing key in the slot; importing over it."
                );
                let pw3 = Password::from_bytes(admin.as_bytes()).expect("length checked");
                session.run(|profile, exchange| {
                    openpgp::set_algorithm(profile, slot, algorithm_of(*algorithm), pw3, exchange)
                })?;
            }
            let pw3 = Password::from_bytes(admin.as_bytes()).expect("length checked");
            session.run(|profile, exchange| {
                openpgp::import_key(profile, slot, imported.algorithm, material, pw3, exchange)
            })?;
            println!("Private key imported for slot {}.", slot_name(slot));
            Ok(())
        }
        KeysCommand::Export {
            key,
            public_key_output,
            format,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let slot = slot_of(*key);
            let public = session
                .run(|profile, exchange| openpgp::read_public_key(profile, slot, exchange))?;
            let der = public
                .to_spki_der()
                .map_err(|error| format!("cannot encode the public key as SPKI: {error}"))?;
            let data = match format {
                EncodingArg::Pem => ckman_core::x509::pem_encode("PUBLIC KEY", &der),
                EncodingArg::Der => der,
            };
            if public_key_output == "-" {
                super::output::write_stdout(&data)?;
            } else {
                std::fs::write(public_key_output, data)?;
            }
            eprintln!("Public key written to {public_key_output}.");
            Ok(())
        }
        KeysCommand::SetTouch {
            key,
            policy,
            admin_pin,
            force,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let slot = slot_of(*key);
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            let policy_name = format!("{policy:?}").to_lowercase();
            let prompt = format!(
                "Set touch policy of {:?} key to {policy_name}?",
                slot_name(slot)
            );
            let fixed = matches!(policy, TouchPolicyArg::Fixed);
            if fixed {
                println!(
                    "WARNING: This touch policy cannot be changed without deleting the corresponding key slot!"
                );
            }
            if !force && !confirm(&prompt)? {
                return Err("aborted".into());
            }
            let policy = match policy {
                TouchPolicyArg::Off => openpgp::TouchPolicy::Off,
                TouchPolicyArg::On => openpgp::TouchPolicy::On,
                TouchPolicyArg::Fixed => openpgp::TouchPolicy::Permanent,
            };
            session.run(|profile, exchange| {
                openpgp::set_touch_policy(profile, slot, policy, admin, exchange)
            })?;
            println!("Touch policy for slot {} set.", slot_name(slot));
            Ok(())
        }
    }
}

// Import/use support is broader than generation support on pre-2.0 firmware.
// Check this before changing attributes, which can delete the existing key.
fn validate_generation_algorithm(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: openpgp::Algorithm,
) -> CliResult<()> {
    validate_import_algorithm(algorithm, None, slot)?;
    profile
        .openpgp_algorithm_support(algorithm, true)
        .require()?;
    Ok(())
}

// Validate before any algorithm write: changing attributes may discard a key.
fn validate_import_algorithm(
    actual: openpgp::Algorithm,
    requested: Option<KeyAlgorithmArg>,
    slot: Slot,
) -> CliResult<()> {
    use openpgp::Algorithm;
    if requested.is_some_and(|requested| algorithm_of(requested) != actual) {
        return Err("--algorithm does not match the private key".into());
    }
    let supported = matches!(
        actual,
        Algorithm::Rsa2048
            | Algorithm::Rsa3072
            | Algorithm::Rsa4096
            | Algorithm::EccP256
            | Algorithm::EccP384
            | Algorithm::EccP521
            | Algorithm::Secp256k1
            | Algorithm::Ed25519
            | Algorithm::X25519
            | Algorithm::Ed448
            | Algorithm::X448
    );
    if !supported
        || (slot == Slot::Decryption && matches!(actual, Algorithm::Ed25519 | Algorithm::Ed448))
        || (slot != Slot::Decryption && matches!(actual, Algorithm::X25519 | Algorithm::X448))
    {
        return Err("private key algorithm is not supported in this OpenPGP slot".into());
    }
    Ok(())
}

fn certificate_der(input: &[u8]) -> CliResult<Vec<u8>> {
    let (_, decoded) = ckman_core::keys::pem_decode(input, &["CERTIFICATE"])
        .map_err(|error| format!("invalid certificate: {error}"))?;
    let decoded = zeroize::Zeroizing::new(decoded);
    canokey::x509::parse_der(&decoded, Default::default())
        .map(|certificate| certificate.der)
        .map_err(|error| format!("invalid certificate: {error}").into())
}

fn certificates(
    device: Option<u32>,
    reader: Option<&str>,
    command: &CertificatesCommand,
) -> CliResult<()> {
    match command {
        CertificatesCommand::Import {
            key,
            certificate,
            admin_pin,
        } => {
            let data = super::input::read_secret(certificate)?;
            let der = certificate_der(&data)?;
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            session.run(|profile, exchange| {
                openpgp::write_certificate(profile, slot_of(*key), der, admin, exchange)
            })?;
            println!(
                "Certificate imported for slot {}.",
                slot_name(slot_of(*key))
            );
            Ok(())
        }
        CertificatesCommand::Export {
            key,
            certificate,
            format,
        } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let der = session.run(|profile, exchange| {
                openpgp::read_certificate(profile, slot_of(*key), exchange)
            })?;
            if der.is_empty() {
                return Err(
                    format!("no certificate stored in slot {}", slot_name(slot_of(*key))).into(),
                );
            }
            let data = match format {
                EncodingArg::Pem => ckman_core::x509::pem_encode("CERTIFICATE", &der),
                EncodingArg::Der => der,
            };
            if certificate == "-" {
                super::output::write_stdout(&data)?;
            } else {
                std::fs::write(certificate, data)?;
            }
            eprintln!("Certificate written to {certificate}.");
            Ok(())
        }
        CertificatesCommand::Delete { key, admin_pin } => {
            let mut session = OpenPgpSession::connect(device, reader)?;
            let admin = OpenPgpSession::admin(super::secret_str(admin_pin), "Enter Admin PIN")?;
            // CanoKey has no certificate-deletion command; an empty PUT clears it.
            session.run(|profile, exchange| {
                openpgp::write_certificate(profile, slot_of(*key), Vec::new(), admin, exchange)
            })?;
            println!("Certificate deleted for slot {}.", slot_name(slot_of(*key)));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_record_reads_3_1_2_transcripts() {
        use canokey::compatibility::DeviceObservations;
        let profile =
            DeviceProfile::from_observations(DeviceObservations::new(b"3.1.2".to_vec())).unwrap();
        let select: &[u8] = &[0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1];
        // GET DATA commands observed on Canary 3.1.2; faults replace only
        // their response, matching the real PC/SC fault-injection check.
        for tag in [0x65u16, 0x5e, 0x5f50] {
            for response in [
                Some(&[0x6a, 0x88][..]),
                Some(&[0x6d, 0x00][..]),
                Some(&[0x69, 0x82][..]),
                None,
            ] {
                let command = [0, 0xca, (tag >> 8) as u8, tag as u8, 0];
                let mut calls = 0;
                let mut exchange = |actual: &[u8]| -> Result<Vec<u8>, io::Error> {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(actual, select);
                        return Ok(vec![0x90, 0]);
                    }
                    assert_eq!(calls, 2);
                    assert_eq!(actual, command);
                    response
                        .map(Vec::from)
                        .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
                };
                let result = if tag == 0x65 {
                    optional_record(openpgp::read_cardholder_data(&profile, &mut exchange))
                        .map(|v| v.is_some())
                } else {
                    optional_record(openpgp::read_data(&profile, tag, &mut exchange))
                        .map(|v| v.is_some())
                };
                assert_eq!(calls, 2);
                match response {
                    Some([0x6a, 0x88] | [0x6d, 0x00]) => assert!(!result.unwrap()),
                    Some(_) => assert!(
                        matches!(result, Err(DriveError::Protocol(error)) if error.kind == ErrorKind::SecurityStatusNotSatisfied)
                    ),
                    None => assert!(
                        matches!(result, Err(DriveError::Transport(error)) if error.kind() == io::ErrorKind::BrokenPipe)
                    ),
                }
            }
        }
        // A SELECT rejection is a failed applet access, never an absent DO.
        for response in [vec![0x6a, 0x82], vec![0x6d, 0]] {
            let result = optional_record(openpgp::read_cardholder_data(&profile, &mut |actual| {
                assert_eq!(actual, select);
                Ok::<_, io::Error>(response.clone())
            }));
            assert!(
                matches!(result, Err(DriveError::Protocol(error)) if error.phase == canokey::Phase::Select)
            );
        }
        let mut calls = 0;
        let result = optional_record(openpgp::read_cardholder_data(&profile, &mut |actual| {
            calls += 1;
            if calls == 1 {
                assert_eq!(actual, select);
                Ok::<_, io::Error>(vec![0x90, 0])
            } else {
                assert_eq!(actual, &[0, 0xca, 0, 0x65, 0]);
                Ok(vec![0x65, 2, 0x5b, 0x90, 0])
            }
        }));
        assert_eq!(calls, 2);
        assert!(
            matches!(result, Err(DriveError::Protocol(error)) if error.kind == ErrorKind::InvalidResponse)
        );
    }

    #[test]
    fn certificate_import_accepts_pem_preambles_and_der() {
        let pfx = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ckman-core/tests/fixtures/p12_nopw.p12"
        ));
        let certs = ckman_core::keys::certificates_from_pfx(pfx, None).unwrap();
        let pem = ckman_core::x509::pem_encode("CERTIFICATE", &certs[0]);
        assert_eq!(certificate_der(&certs[0]).unwrap(), certs[0]);
        for prefix in [
            "",
            "\n \n",
            "\u{feff}",
            "Bag Attributes\n    friendlyName: audit\n",
            "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
        ] {
            let mut input = prefix.as_bytes().to_vec();
            input.extend(&pem);
            assert_eq!(certificate_der(&input).unwrap(), certs[0], "{prefix:?}");
        }
        for invalid in [
            b"".as_slice(),
            b"\n-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----",
            b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
        ] {
            assert!(certificate_der(invalid).is_err());
        }
    }

    #[test]
    fn key_presence_uses_status_before_fingerprint() {
        // 3.1.2 GET DATA framing: generated/imported keys with no fingerprint,
        // and an empty slot whose old fingerprint has not been cleared.
        let app = openpgp::ApplicationData::parse(&[0x6e, 8, 0x73, 6, 0xde, 4, 1, 1, 2, 2], 4096)
            .unwrap();
        assert!(key_is_present(&app, Slot::Signature).unwrap());
        assert!(key_is_present(&app, Slot::Decryption).unwrap());
        assert_eq!(
            key_origin(&app, Slot::Signature).unwrap(),
            "generated on device"
        );
        assert_eq!(key_origin(&app, Slot::Decryption).unwrap(), "imported");
        assert!(!key_is_present(&app, Slot::Authentication).unwrap());
        let mut bytes = vec![0x6e, 68, 0x73, 66, 0xde, 2, 1, 0, 0xc5, 60];
        bytes.extend([0x11; 60]);
        let app = openpgp::ApplicationData::parse(&bytes, 4096).unwrap();
        assert!(!key_is_present(&app, Slot::Signature).unwrap());
        // Older cards without DE still fall back to their fingerprint.
        assert!(key_is_present(&app, Slot::Decryption).unwrap());
        assert_eq!(key_origin(&app, Slot::Decryption).unwrap(), "unknown");
    }

    #[test]
    fn generation_preflight_rejects_import_only_algorithms_on_old_firmware() {
        use canokey::compatibility::DeviceObservations;
        use openpgp::Algorithm;
        let old =
            DeviceProfile::from_observations(DeviceObservations::new(b"1.6.2".to_vec())).unwrap();
        // Changing to RSA4096 is allowed for import on this profile, but doing
        // so before a generation attempt would discard the current key.
        assert!(old
            .openpgp_algorithm_support(Algorithm::Rsa4096, false)
            .require()
            .is_ok());
        assert!(validate_generation_algorithm(&old, Slot::Signature, Algorithm::Rsa4096).is_err());
        assert!(validate_generation_algorithm(&old, Slot::Signature, Algorithm::Rsa2048).is_ok());
        assert!(validate_generation_algorithm(&old, Slot::Decryption, Algorithm::Ed25519).is_err());
        let modern =
            DeviceProfile::from_observations(DeviceObservations::new(b"3.1.2".to_vec())).unwrap();
        assert!(
            validate_generation_algorithm(&modern, Slot::Signature, Algorithm::Rsa4096).is_ok()
        );
    }

    #[test]
    fn invalid_imports_fail_preflight_before_device_changes() {
        use openpgp::Algorithm;
        assert!(validate_import_algorithm(
            Algorithm::Ed25519,
            Some(KeyAlgorithmArg::EccP256),
            Slot::Signature
        )
        .is_err());
        assert!(validate_import_algorithm(Algorithm::Ed25519, None, Slot::Decryption).is_err());
        assert!(validate_import_algorithm(Algorithm::X25519, None, Slot::Authentication).is_err());
        assert!(validate_import_algorithm(Algorithm::Sm2, None, Slot::Signature).is_err());
        assert!(validate_import_algorithm(Algorithm::Rsa1024, None, Slot::Signature).is_err());
        assert!(validate_import_algorithm(
            Algorithm::Ed25519,
            Some(KeyAlgorithmArg::Ed25519),
            Slot::Signature
        )
        .is_ok());
        assert!(validate_import_algorithm(Algorithm::X25519, None, Slot::Decryption).is_ok());
    }

    #[test]
    fn attributes_name_never_panics_on_device_bytes() {
        assert_eq!(attributes_name(None), "unknown");
        assert_eq!(attributes_name(Some(&[])), "unknown ()");
        assert_eq!(attributes_name(Some(&[1])), "unknown (01)");
        assert_eq!(attributes_name(Some(&[1, 8])), "unknown (0108)");
        assert_eq!(attributes_name(Some(&[1, 8, 0])), "RSA2048");
        assert_eq!(attributes_name(Some(&[1, 0x10, 0, 0, 32, 2])), "RSA4096");
        assert_eq!(attributes_name(Some(&[0x16])), "unknown ()");
        let ed = [0x16, 0x2b, 6, 1, 4, 1, 0xda, 0x47, 15, 1];
        assert_eq!(attributes_name(Some(&ed)), "ED25519");
        let p256 = [0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        assert_eq!(attributes_name(Some(&p256)), "ECCP256");
        assert_eq!(attributes_name(Some(&[0xff, 1, 2])), "unknown (ff0102)");
    }

    #[test]
    fn touch_policy_name_mapping() {
        assert_eq!(touch_policy_name(None), "unknown");
        assert_eq!(touch_policy_name(Some([0, 0x20])), "off");
        assert_eq!(touch_policy_name(Some([1, 0])), "on");
        assert_eq!(touch_policy_name(Some([1, 0x20])), "on");
        assert_eq!(touch_policy_name(Some([2, 0])), "fixed");
        assert_eq!(touch_policy_name(Some([2, 0x20])), "fixed");
        assert_eq!(touch_policy_name(Some([3, 0])), "unknown");
    }
}
