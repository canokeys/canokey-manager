pub mod age;
mod overwrite;

use super::output::SecretOutput;
use super::{confirm, single_target, CliResult, Target};
use ckman_core::admin::{self, Applet};
use ckman_core::piv::{self, PivError};
use ckman_core::{keys, piv::Pin, piv::Puk};
use ckman_core::{x509, DriveError, Exchange};
use ckman_transport::pcsc::Pcsc;

use canokey::piv::{
    Algorithm, KeyParameters, ManagementKey, ManagementKeyAlgorithm, Metadata, MetadataReference,
    PinPolicy, PublicKey, Slot, TouchPolicy,
};
use canokey::{DeviceProfile, ErrorKind, SecretBytes, SecretReference};
use clap::{Args, Subcommand, ValueEnum};
use num_bigint::BigInt;
use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Subcommand)]
pub enum PivCommand {
    /// Display general status of the PIV application.
    Info,
    /// Replace CHUID with an unsigned non-federal identifier (expires 2030-01-01).
    SetChuid {
        /// Cardholder GUID as 32 hex characters (default: a random UUID v4).
        #[arg(long, value_parser = parse_identifier::<16>)]
        guid: Option<[u8; 16]>,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Replace the Card Capability Container with a new card identifier.
    SetCcc {
        /// Card ID suffix as 28 hex characters (default: random). The fixed
        /// A000000116FF02 prefix is added automatically.
        #[arg(long, value_parser = parse_identifier::<14>)]
        card_id: Option<[u8; 14]>,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Reset PIV keys, certificates and PINs. Firmware 4.0.x retains the F9 key
    /// and certificate, and restores the default algorithm map, F9 policies and label.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
        /// CanoKey Admin PIN (prompted when omitted).
        #[arg(long, value_name = "PIN", value_parser = crate::commands::secret_arg)]
        admin_pin: Option<crate::commands::SecretString>,
    },
    /// Manage PIV PIN, PUK and management key.
    Access {
        #[command(subcommand)]
        command: AccessCommand,
    },
    /// Manage PIV keys.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Manage PIV certificates.
    Certificates {
        #[command(subcommand)]
        command: CertificatesCommand,
    },
    /// Read and write arbitrary PIV data objects.
    Objects {
        #[command(subcommand)]
        command: ObjectsCommand,
    },
    /// Sign data with a slot's key (hash with --hash, or pass the exact
    /// operation input with --raw).
    Sign {
        /// PIV slot.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the message (or, with --raw, the exact operation
        /// input) ('-' for stdin).
        input: String,
        /// File to write the signature to ('-' for stdout). ECDSA signatures
        /// are DER-encoded. RSA, SM2 (raw r||s), EdDSA and ML-DSA are
        /// raw bytes.
        output: String,
        /// Hash algorithm for the message (RSA/ECC; default SHA-256). SM2,
        /// EdDSA and ML-DSA sign the message directly.
        #[arg(long, value_enum, conflicts_with = "raw")]
        hash: Option<HashArg>,
        /// Input is already the exact operation input: a modulus-sized
        /// encoded block (RSA), a digest (ECC/SM2), or the message (EdDSA).
        #[arg(long)]
        raw: bool,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Perform the raw RSA private operation on a ciphertext (the output is
    /// still padded; unpadding is the caller's job).
    Decrypt {
        /// PIV slot holding an RSA key.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the modulus-sized ciphertext ('-' for stdin).
        input: String,
        /// File to write the raw plaintext block to ('-' for stdout).
        /// File permissions are restricted to 0600 on Unix.
        output: String,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Derive a raw ECDH, X25519 or X448 shared secret (no KDF).
    Derive {
        /// PIV slot holding an ECDH, X25519 or X448 key.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the peer public key (uncompressed SEC1 point, or
        /// 32 bytes for X25519, or 56 bytes for X448) ('-' for stdin).
        peer_public_key: String,
        /// File to write the shared secret to ('-' for stdout).
        /// File permissions are restricted to 0600 on Unix.
        output: String,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Decapsulate an ML-KEM ciphertext with a slot's key.
    Decapsulate {
        /// PIV slot holding an ML-KEM-512, ML-KEM-768 or ML-KEM-1024 key.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the ciphertext (768, 1088 or 1568 bytes,
        /// respectively) ('-' for stdin).
        ciphertext: String,
        /// File to write the 32-byte shared secret to ('-' for stdout).
        /// File permissions are restricted to 0600 on Unix.
        output: String,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Run an SM2 key agreement with a slot's key (firmware runs the SM2 KDF).
    AgreeSm2 {
        /// PIV slot holding an SM2 key.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the peer's static public key (65-byte
        /// uncompressed SEC1 point).
        #[arg(long)]
        peer_static: String,
        /// File containing the peer's ephemeral public key (same format).
        #[arg(long)]
        peer_ephemeral: String,
        /// File to write the session key to ('-' for stdout).
        /// File permissions are restricted to 0600 on Unix.
        key_output: String,
        /// Protocol role.
        #[arg(long, value_enum, default_value_t = Sm2RoleArg::Initiator)]
        role: Sm2RoleArg,
        /// Requested session-key length in bytes (1-128).
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=128))]
        key_len: u16,
        /// Own identity as hex (1-32 bytes; default: the firmware default).
        #[arg(long)]
        user_id: Option<String>,
        /// Peer identity as hex (1-32 bytes; default: the firmware default).
        #[arg(long)]
        peer_id: Option<String>,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Read bytes from the device RNG (requires PIV application version 6+).
    Random {
        /// Number of random bytes.
        length: usize,
        /// File to write raw bytes to ('-' for stdout); printed as hex when
        /// omitted.
        /// File permissions are restricted to 0600 on Unix.
        output: Option<String>,
    },
    /// Deauthenticate: clear the PIN-verified state on the card.
    Logout,
}

#[derive(Subcommand)]
pub enum AccessCommand {
    /// Set PIN/PUK retry limits, resetting both to the factory defaults.
    SetRetries {
        /// PIN retry count (1-10 on firmware 4.0.x, 1-15 on 3.1.x).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=15))]
        pin_retries: u8,
        /// PUK retry count (1-15).
        #[arg(value_parser = clap::value_parser!(u8).range(1..=15))]
        puk_retries: u8,
        #[command(flatten)]
        mgmt: MgmtArgs,
        #[command(flatten)]
        pin: PinArgs,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Change the PIV PIN.
    ChangePin {
        /// Current PIN (prompted when omitted).
        #[arg(short = 'P', long, value_parser = crate::commands::secret_arg)]
        pin: Option<crate::commands::SecretString>,
        /// New PIN (6-8 ASCII digits on 4.0.x, prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        new_pin: Option<crate::commands::SecretString>,
    },
    /// Change the PUK.
    ChangePuk {
        /// Current PUK (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        puk: Option<crate::commands::SecretString>,
        /// New PUK (prompted when omitted).
        #[arg(short = 'n', long, value_parser = crate::commands::secret_arg)]
        new_puk: Option<crate::commands::SecretString>,
    },
    /// Change the management key.
    ///
    /// Persist a private recovery file before replacing the key. The file is
    /// removed on success and retained on failure or interruption; it contains
    /// the new key and instructions for finishing an interrupted replacement.
    ChangeManagementKey {
        /// Require touch when authenticating with the management key (AES-192 only).
        #[arg(short, long)]
        touch: bool,
        /// New management key as 48 hex characters (prompted when omitted).
        #[arg(short = 'n', long, value_parser = crate::commands::secret_arg)]
        new_management_key: Option<crate::commands::SecretString>,
        /// Management key algorithm (default: the card's current algorithm).
        #[arg(short, long, value_enum)]
        algorithm: Option<MgmtAlgorithmArg>,
        /// Store the new management key protected by PIN; the PUK is replaced
        /// with a random value, so PUK-based unblocking no longer works.
        #[arg(short = 'p', long)]
        protect: bool,
        /// Generate a random management key.
        #[arg(short, long)]
        generate: bool,
        /// Recovery file (must not exist; default: a unique file in the current
        /// directory). Unix permissions are 0600. Removed on success.
        #[arg(long, value_name = "FILE")]
        recovery_file: Option<std::path::PathBuf>,
        /// Do not prompt; requires --generate or --new-management-key.
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        mgmt: MgmtArgs,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Unblock and set a new PIN using the PUK.
    UnblockPin {
        /// Current PUK (prompted when omitted).
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        puk: Option<crate::commands::SecretString>,
        /// New PIN (6-8 ASCII digits on 4.0.x, prompted when omitted).
        #[arg(short = 'n', long, value_parser = crate::commands::secret_arg)]
        new_pin: Option<crate::commands::SecretString>,
    },
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Generate an asymmetric key pair on the device.
    ///
    /// Occupied slots require explicit overwrite confirmation (default: no).
    Generate {
        /// PIV slot (9a, 9c, 9d, 9e, 82-95, or f9; f9 requires ecc-p256 on 3.1.x or ecc-p384 on 4.0.x).
        #[arg(value_parser = parse_key_reference)]
        slot: KeyReference,
        /// File to write the public key to ('-' for stdout).
        public_key_output: String,
        /// Algorithm to use in key generation.
        #[arg(short, long, value_enum, default_value_t = KeyAlgorithmArg::Rsa2048)]
        algorithm: KeyAlgorithmArg,
        /// PIN policy for the key.
        #[arg(long, value_enum)]
        pin_policy: Option<PinPolicyArg>,
        /// Touch policy for the key.
        #[arg(long, value_enum)]
        touch_policy: Option<TouchPolicyArg>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Import a private key from a PEM/DER file (PKCS#8, PKCS#1, SEC1) or a
    /// PKCS#12 bundle (its first private key).
    ///
    /// Occupied slots require explicit overwrite confirmation (default: no).
    Import {
        /// PIV slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_key_reference)]
        slot: KeyReference,
        /// File containing the private key ('-' for stdin).
        private_key: String,
        /// Password used to decrypt the private key.
        #[arg(short, long, value_parser = crate::commands::secret_arg)]
        password: Option<crate::commands::SecretString>,
        /// PIN policy for the key.
        #[arg(long, value_enum)]
        pin_policy: Option<PinPolicyArg>,
        /// Touch policy for the key.
        #[arg(long, value_enum)]
        touch_policy: Option<TouchPolicyArg>,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Write a device-generated attestation certificate for a slot.
    Attest {
        /// PIV slot.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File to write the certificate to ('-' for stdout).
        certificate: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
    },
    /// Verify fresh attestation against a trusted root and the live device.
    ///
    /// Checks the fixed target -> F9 signer -> root chain; no revocation or
    /// anti-replay check is performed. No PIN or management key is required.
    VerifyAttest {
        /// Ordinary PIV slot containing a key generated on the device.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// One P-256 or P-384 PEM/DER root certificate, replacing the built-in CanoKey
        /// PIV Root CA No. 1. No system roots or network lookup are used.
        #[arg(long, value_name = "FILE")]
        ca: Option<std::path::PathBuf>,
    },
    /// Show metadata about an ordinary key or the F9 attestation signer.
    Info {
        /// PIV slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_key_reference)]
        slot: KeyReference,
    },
    /// Export the public key of a slot.
    Export {
        /// PIV slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_key_reference)]
        slot: KeyReference,
        /// File to write the public key to ('-' for stdout).
        public_key_output: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
        /// Verify that the private key matches by a test signature (RSA,
        /// ECCP256 or ECCP384; ordinary slots only, needs PIN).
        #[arg(long)]
        verify: bool,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Generate the same algorithm into several slots in one batch (one
    /// management authentication, progress per slot).
    ///
    /// Save each public key before generating the next slot. On failure,
    /// completed keys and their files remain; no rollback is attempted.
    /// All occupied slots must be confirmed before any key is generated.
    GenerateBatch {
        /// Distinct comma-separated PIV slots (e.g. 9a,9c,9d,9e).
        #[arg(long, required = true, value_delimiter = ',', value_parser = parse_slot)]
        slots: Vec<Slot>,
        /// Algorithm to use in key generation.
        #[arg(short, long, value_enum, default_value_t = KeyAlgorithmArg::Rsa2048)]
        algorithm: KeyAlgorithmArg,
        /// Directory for the public keys (`<slot>.pem` / `<slot>.der`).
        #[arg(long, default_value = ".")]
        output_dir: String,
        /// PIN policy for the keys.
        #[arg(long, value_enum)]
        pin_policy: Option<PinPolicyArg>,
        /// Touch policy for the keys.
        #[arg(long, value_enum)]
        touch_policy: Option<TouchPolicyArg>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Move a key from one slot to another (certificate stays in place).
    Move {
        /// Source slot.
        #[arg(value_parser = parse_slot)]
        source: Slot,
        /// Destination slot.
        #[arg(value_parser = parse_slot)]
        dest: Slot,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Delete the key in a slot (the certificate is retained).
    Delete {
        /// PIV slot.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
}

#[derive(Subcommand)]
pub enum CertificatesCommand {
    /// Import a certificate (PEM/DER/PKCS#12) into a slot.
    ///
    /// A PEM bundle holding several blocks (key plus certificate, or a
    /// certificate chain) contributes its first CERTIFICATE block; a PKCS#12
    /// bundle contributes its leaf certificate. Existing certificates require
    /// explicit overwrite confirmation (default: no), including in f9.
    Import {
        /// PIV certificate slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_certificate_slot)]
        slot: piv::CertificateReference,
        /// File containing the certificate ('-' for stdin).
        certificate: String,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Export the certificate stored in a slot.
    Export {
        /// PIV certificate slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_certificate_slot)]
        slot: piv::CertificateReference,
        /// File to write the certificate to ('-' for stdout).
        certificate: String,
        /// Output format.
        #[arg(long, value_enum, default_value_t = EncodingArg::Pem)]
        format: EncodingArg,
    },
    /// Generate a self-signed certificate, signed by the key in the slot.
    ///
    /// Existing certificates require overwrite confirmation before signing.
    Generate {
        /// PIV slot.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the public key (PEM/DER); defaults to the slot's own key.
        public_key: Option<String>,
        /// Subject for the certificate, as an RFC 4514 string.
        #[arg(short, long)]
        subject: String,
        /// Number of days until the certificate expires.
        #[arg(short, long, default_value_t = 365)]
        valid_days: u32,
        /// Hash for RSA/ECDSA (message-signing algorithms use their own scheme).
        #[arg(long, value_enum, default_value_t = HashArg::Sha256)]
        hash: HashArg,
        #[command(flatten)]
        mgmt: MgmtArgs,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Generate a Certificate Signing Request (CSR).
    Request {
        /// PIV slot.
        #[arg(value_parser = parse_slot)]
        slot: Slot,
        /// File containing the public key (PEM/DER, '-' for stdin).
        public_key: String,
        /// File to write the CSR to ('-' for stdout).
        csr_output: String,
        /// Subject for the requested certificate, as an RFC 4514 string.
        #[arg(short, long)]
        subject: String,
        /// Hash for RSA/ECDSA (message-signing algorithms use their own scheme).
        #[arg(long, value_enum, default_value_t = HashArg::Sha256)]
        hash: HashArg,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Delete the certificate in a slot (the key is retained).
    ///
    /// Existing certificates require explicit confirmation (default: no).
    Delete {
        /// PIV certificate slot (9a, 9c, 9d, 9e, 82-95, or f9).
        #[arg(value_parser = parse_certificate_slot)]
        slot: piv::CertificateReference,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
}

#[derive(Subcommand)]
pub enum ObjectsCommand {
    /// Read an arbitrary PIV object.
    Export {
        /// Object ID as hex (e.g. 5f0000 or 5fc105).
        #[arg(value_parser = parse_object_id)]
        object_id: canokey::piv::ObjectId,
        /// File to write the object value to ('-' for stdout).
        output: String,
        #[command(flatten)]
        pin: PinArgs,
    },
    /// Read or set a slot's UTF-16 container name (firmware 3.1+).
    Name {
        /// PIV slot (9a, 9c, 9d, 9e, retired 82-95, or f9 for attestation).
        #[arg(value_parser = parse_name_slot)]
        slot: piv::ContainerNameReference,
        /// The name to set; omit to print the current one, empty to clear.
        name: Option<String>,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
    /// Write an arbitrary PIV object value (without the outer 53 container).
    ///
    /// Replacing a certificate object requires overwrite confirmation.
    Import {
        /// Object ID as hex (e.g. 5f0000 or 5fc105).
        #[arg(value_parser = parse_object_id)]
        object_id: canokey::piv::ObjectId,
        /// File containing the object value ('-' for stdin).
        data: String,
        #[command(flatten)]
        mgmt: MgmtArgs,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum MgmtAlgorithmArg {
    Tdes,
    Aes192,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyAlgorithmArg {
    Rsa1024,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EccP256,
    EccP384,
    EccP521,
    Secp256k1,
    Sm2,
    Ed25519,
    X25519,
    Ed448,
    X448,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    MlKem512,
    MlKem768,
    MlKem1024,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PinPolicyArg {
    Never,
    Once,
    Always,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum TouchPolicyArg {
    Never,
    Always,
    Cached,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum EncodingArg {
    Pem,
    Der,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum HashArg {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Sm2RoleArg {
    Initiator,
    Responder,
}

/// Current-management-key argument.
#[derive(Args)]
pub struct MgmtArgs {
    /// Current management key as 48 hex characters (prompted when needed).
    #[arg(short, long, value_parser = crate::commands::secret_arg)]
    management_key: Option<crate::commands::SecretString>,
}

/// PIN argument for commands that verify the PIN.
#[derive(Args)]
pub struct PinArgs {
    /// PIN code (prompted when needed).
    #[arg(short = 'P', long, value_parser = crate::commands::secret_arg)]
    pin: Option<crate::commands::SecretString>,
}

pub fn run(selection: super::Selection<'_>, command: &PivCommand) -> CliResult<()> {
    match command {
        PivCommand::Info => info(selection),
        PivCommand::SetChuid { guid, mgmt } => {
            let guid = match guid {
                Some(guid) => *guid,
                None => {
                    let mut guid = [0; 16];
                    getrandom::fill(&mut guid)?;
                    guid[6] = (guid[6] & 0x0f) | 0x40;
                    guid[8] = (guid[8] & 0x3f) | 0x80;
                    guid
                }
            };
            let mut session = PivSession::connect(selection)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::set_chuid(profile, guid, management.access()?, exchange)
            })?;
            println!("CHUID set (GUID: {}).", hex_encode(&guid));
            Ok(())
        }
        PivCommand::SetCcc { card_id, mgmt } => {
            let card_id = match card_id {
                Some(card_id) => *card_id,
                None => {
                    let mut card_id = [0; 14];
                    getrandom::fill(&mut card_id)?;
                    card_id
                }
            };
            let mut session = PivSession::connect(selection)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::set_ccc(profile, card_id, management.access()?, exchange)
            })?;
            println!("CCC set (card ID: a000000116ff02{}).", hex_encode(&card_id));
            Ok(())
        }
        PivCommand::Reset { force, admin_pin } => {
            reset(selection, *force, super::secret_str(admin_pin))
        }
        PivCommand::Access { command } => access(selection, command),
        PivCommand::Keys { command } => keys(selection, command),
        PivCommand::Certificates { command } => certificates(selection, command),
        PivCommand::Objects { command } => objects(selection, command),
        PivCommand::Sign {
            slot,
            input,
            output,
            hash,
            raw,
            pin,
        } => sign(selection, *slot, input, output, *hash, *raw, pin),
        PivCommand::Decrypt {
            slot,
            input,
            output,
            pin,
        } => decrypt(selection, *slot, input, output, pin),
        PivCommand::Derive {
            slot,
            peer_public_key,
            output,
            pin,
        } => derive(selection, *slot, peer_public_key, output, pin),
        PivCommand::Decapsulate {
            slot,
            ciphertext,
            output,
            pin,
        } => decapsulate(selection, *slot, ciphertext, output, pin),
        PivCommand::AgreeSm2 {
            slot,
            peer_static,
            peer_ephemeral,
            key_output,
            role,
            key_len,
            user_id,
            peer_id,
            pin,
        } => agree_sm2(
            selection,
            *slot,
            peer_static,
            peer_ephemeral,
            key_output,
            *role,
            *key_len,
            user_id.as_deref(),
            peer_id.as_deref(),
            pin,
        ),
        PivCommand::Random { length, output } => random(selection, *length, output.as_deref()),
        PivCommand::Logout => logout(selection),
    }
}

// --- private-key operations ----------------------------------------------------

/// The slot key's algorithm from its metadata record.
fn slot_algorithm(session: &mut PivSession, slot: Slot) -> CliResult<Algorithm> {
    let fields = session.key_fields(slot.into())?;
    let id = fields
        .algorithm_id
        .ok_or_else(|| format!("no key algorithm reported for PIV slot {}", slot_name(slot)))?;
    session
        .profile()
        .algorithm_from_wire_id(id)
        .ok_or_else(|| format!("unknown key algorithm (wire id 0x{id:02x})").into())
}

/// The card demands PIN verification (6982): prompt once and retry with the
/// PIN adjacent to the operation, like the Admin-PIN retry elsewhere.
fn needs_pin(error: &PivError<io::Error>) -> bool {
    matches!(
        error,
        PivError::Drive(DriveError::Protocol(error))
            if error.kind == ErrorKind::SecurityStatusNotSatisfied
    )
}

/// Run a private-key operation without a PIN first; when the card requires
/// verification, resolve the PIN (argument or prompt) and retry once.
fn run_with_pin<T>(
    session: &mut PivSession,
    pin: &Option<crate::commands::SecretString>,
    operation: impl Fn(
        &DeviceProfile,
        piv::Access,
        &mut Exchange<'_, io::Error>,
    ) -> Result<T, PivError<io::Error>>,
) -> CliResult<T> {
    match session.run_typed(|profile, exchange| operation(profile, piv::Access::None, exchange)) {
        Ok(value) => Ok(value),
        Err(error) if needs_pin(&error) => {
            let pin = session.resolve_pin(super::secret_str(pin), "Enter PIN")?;
            session.run(|profile, exchange| operation(profile, piv::Access::Pin(pin), exchange))
        }
        Err(error) => Err(describe_piv(&error).into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign(
    selection: super::Selection<'_>,
    slot: Slot,
    input: &str,
    output: &str,
    hash: Option<HashArg>,
    raw: bool,
    pin: &PinArgs,
) -> CliResult<()> {
    let data = read_input(input)?;
    let mut session = PivSession::connect(selection)?;
    let algorithm = slot_algorithm(&mut session, slot)?;
    let signature = if raw {
        #[derive(Clone, Copy)]
        enum Mode {
            RsaBlock,
            Digest,
            Message,
        }
        let mode = match algorithm {
            Algorithm::Rsa1024 | Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                Mode::RsaBlock
            }
            Algorithm::EccP256
            | Algorithm::EccP384
            | Algorithm::EccP521
            | Algorithm::Secp256k1
            | Algorithm::Sm2 => Mode::Digest,
            Algorithm::Ed25519 | Algorithm::Ed448 => Mode::Message,
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                return Err("--raw does not apply to ML-DSA; omit it to sign the message".into())
            }
            Algorithm::X25519
            | Algorithm::X448
            | Algorithm::MlKem512
            | Algorithm::MlKem768
            | Algorithm::MlKem1024 => return Err("this algorithm cannot sign".into()),
        };
        run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
            let input = match mode {
                Mode::RsaBlock => piv::SignInput::RsaEncodedBlock(SecretBytes::new(data.clone())),
                Mode::Digest => piv::SignInput::Digest(SecretBytes::new(data.clone())),
                Mode::Message => piv::SignInput::Message(SecretBytes::new(data.clone())),
            };
            piv::sign(profile, slot, algorithm, input, access, exchange)
        })?
        .as_bytes()
        .to_vec()
    } else {
        let digest = signing_hash(algorithm, hash.unwrap_or(HashArg::Sha256));
        if hash.is_some() && digest.is_none() {
            return Err(
                "--hash applies to RSA/ECC only; this algorithm signs the message directly".into(),
            );
        }
        run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
            piv::sign_message(profile, slot, algorithm, digest, &data, access, exchange)
        })?
    };
    write_output(output, &signature)?;
    eprintln!("Signature written to {output}.");
    Ok(())
}

fn decrypt(
    selection: super::Selection<'_>,
    slot: Slot,
    input: &str,
    output: &str,
    pin: &PinArgs,
) -> CliResult<()> {
    let ciphertext = read_input(input)?;
    let mut destination = SecretOutput::new(output)?;
    let mut session = PivSession::connect(selection)?;
    let algorithm = slot_algorithm(&mut session, slot)?;
    if !matches!(
        algorithm,
        Algorithm::Rsa1024 | Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096
    ) {
        return Err("decrypt requires an RSA key in the slot".into());
    }
    let plaintext = run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
        piv::decrypt(
            profile,
            slot,
            algorithm,
            SecretBytes::new(ciphertext.clone()),
            access,
            exchange,
        )
    })?;
    destination.write(plaintext.as_bytes())?;
    eprintln!("Plaintext block written to {output}.");
    Ok(())
}

fn derive(
    selection: super::Selection<'_>,
    slot: Slot,
    peer_public_key: &str,
    output: &str,
    pin: &PinArgs,
) -> CliResult<()> {
    let peer = read_input(peer_public_key)?;
    let mut destination = SecretOutput::new(output)?;
    let mut session = PivSession::connect(selection)?;
    let algorithm = slot_algorithm(&mut session, slot)?;
    if !matches!(
        algorithm,
        Algorithm::EccP256
            | Algorithm::EccP384
            | Algorithm::EccP521
            | Algorithm::Secp256k1
            | Algorithm::X25519
            | Algorithm::X448
    ) {
        return Err("derive requires an ECDH, X25519 or X448 key in the slot".into());
    }
    let secret = run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
        piv::derive(profile, slot, algorithm, peer.clone(), access, exchange)
    })?;
    destination.write(secret.as_bytes())?;
    eprintln!("Shared secret written to {output}.");
    Ok(())
}

fn decapsulate(
    selection: super::Selection<'_>,
    slot: Slot,
    ciphertext: &str,
    output: &str,
    pin: &PinArgs,
) -> CliResult<()> {
    let ciphertext = read_input(ciphertext)?;
    let mut destination = SecretOutput::new(output)?;
    let mut session = PivSession::connect(selection)?;
    let algorithm = slot_algorithm(&mut session, slot)?;
    if !matches!(
        algorithm,
        Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024
    ) {
        return Err("decapsulate requires an ML-KEM key in the slot".into());
    }
    let secret = run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
        piv::decapsulate_with_algorithm(
            profile,
            slot,
            algorithm,
            SecretBytes::new(ciphertext.clone()),
            access,
            exchange,
        )
    })?;
    destination.write(secret.as_bytes())?;
    eprintln!("Shared secret written to {output}.");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn agree_sm2(
    selection: super::Selection<'_>,
    slot: Slot,
    peer_static: &str,
    peer_ephemeral: &str,
    key_output: &str,
    role: Sm2RoleArg,
    key_len: u16,
    user_id: Option<&str>,
    peer_id: Option<&str>,
    pin: &PinArgs,
) -> CliResult<()> {
    let peer_static = read_input(peer_static)?;
    let peer_ephemeral = read_input(peer_ephemeral)?;
    let parse_id = |value: Option<&str>, name: &str| -> CliResult<Option<Vec<u8>>> {
        value
            .map(|text| {
                hex_decode(text).ok_or_else(|| format!("{name} must be hex-encoded").into())
            })
            .transpose()
    };
    let user_id = parse_id(user_id, "--user-id")?;
    let peer_id = parse_id(peer_id, "--peer-id")?;
    let mut destination = SecretOutput::new(key_output)?;
    let mut session = PivSession::connect(selection)?;
    let algorithm = slot_algorithm(&mut session, slot)?;
    if algorithm != Algorithm::Sm2 {
        return Err("agree-sm2 requires an SM2 key in the slot".into());
    }
    let role = match role {
        Sm2RoleArg::Initiator => piv::Sm2Role::Initiator,
        Sm2RoleArg::Responder => piv::Sm2Role::Responder,
    };
    let agreement = run_with_pin(&mut session, &pin.pin, |profile, access, exchange| {
        piv::agree_sm2(
            profile,
            slot,
            piv::Sm2AgreementInput {
                role,
                peer_static: peer_static.clone(),
                peer_ephemeral: peer_ephemeral.clone(),
                user_id: user_id.clone(),
                peer_id: peer_id.clone(),
                key_len,
            },
            access,
            exchange,
        )
    })?;
    destination.write(agreement.key.as_bytes())?;
    // The peer needs our ephemeral point to complete its side.
    eprintln!(
        "Own ephemeral public key: {}",
        hex_encode(&agreement.ephemeral_public)
    );
    eprintln!("Session key written to {key_output}.");
    Ok(())
}

fn random(selection: super::Selection<'_>, length: usize, output: Option<&str>) -> CliResult<()> {
    let mut destination = output.map(SecretOutput::new).transpose()?;
    let mut session = PivSession::connect(selection)?;
    let bytes = session.run(|profile, exchange| piv::random(profile, length, exchange))?;
    match output {
        Some(path) => {
            destination
                .as_mut()
                .expect("prepared output")
                .write(bytes.as_bytes())?;
            eprintln!("{length} random byte(s) written to {path}.");
        }
        None => println!("{}", hex_encode(bytes.as_bytes())),
    }
    Ok(())
}

fn logout(selection: super::Selection<'_>) -> CliResult<()> {
    let mut session = PivSession::connect(selection)?;
    session.run(|profile, exchange| piv::logout(profile, exchange))?;
    println!("PIV PIN verification state cleared.");
    Ok(())
}

// --- shared plumbing ---------------------------------------------------------

/// Key reference for metadata and provisioning; F9 remains outside ordinary Slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyReference {
    Key(Slot),
    Attestation,
}

impl From<Slot> for KeyReference {
    fn from(slot: Slot) -> Self {
        Self::Key(slot)
    }
}

impl KeyReference {
    fn certificate(self) -> piv::CertificateReference {
        match self {
            Self::Key(slot) => slot.into(),
            Self::Attestation => piv::CertificateReference::Attestation,
        }
    }
    fn name(self) -> String {
        certificate_slot_name(self.certificate())
    }
}

fn into_metadata_fields(metadata: Metadata) -> canokey::piv::MetadataFields {
    match metadata {
        Metadata::Key { fields, .. }
        | Metadata::Pin(fields)
        | Metadata::Puk(fields)
        | Metadata::Management(fields) => fields,
    }
}

fn key_location(profile: &DeviceProfile, reference: KeyReference) -> String {
    let slot = reference.name();
    match super::profile_serial(profile) {
        Some(serial) => format!("PIV slot {slot} on CanoKey {serial}"),
        None => format!("PIV slot {slot}"),
    }
}

// A failed SELECT or unsupported metadata query cannot establish absence.
// Preserve typed errors so overwrite checks can still handle legacy firmware.
fn query_key_fields(
    profile: &DeviceProfile,
    reference: KeyReference,
    exchange: &mut Exchange<'_, io::Error>,
) -> Result<Option<canokey::piv::MetadataFields>, PivError<io::Error>> {
    let result = match reference {
        KeyReference::Key(slot) => piv::metadata(
            profile,
            MetadataReference::Key(slot),
            piv::Access::None,
            exchange,
        )
        .map(into_metadata_fields),
        KeyReference::Attestation => piv::attestation_metadata(profile, exchange),
    };
    match result {
        Ok(fields)
            if fields.origin == Some(piv::KnownOrUnknown::Known(piv::KeyOrigin::NotPresent))
                && fields.public_key.is_none() =>
        {
            Ok(None)
        }
        Ok(fields) => Ok(Some(fields)),
        Err(PivError::Drive(DriveError::Protocol(e)))
            if e.phase == canokey::Phase::Command && e.kind == ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn read_key_fields(
    profile: &DeviceProfile,
    reference: KeyReference,
    exchange: &mut Exchange<'_, io::Error>,
) -> CliResult<Option<canokey::piv::MetadataFields>> {
    query_key_fields(profile, reference, exchange).map_err(|error| {
        format!(
            "cannot read key metadata for {}: {}",
            key_location(profile, reference),
            describe_piv(&error)
        )
        .into()
    })
}

fn missing_key(profile: &DeviceProfile, reference: KeyReference) -> String {
    format!("no private key in {}", key_location(profile, reference))
}

fn validate_key_provisioning(reference: KeyReference, algorithm: Algorithm) -> CliResult<()> {
    if reference == KeyReference::Attestation
        && !matches!(algorithm, Algorithm::EccP256 | Algorithm::EccP384)
    {
        return Err("the F9 attestation key only supports P-256 on 3.1.x or P-384 on 4.0.x".into());
    }
    Ok(())
}

fn check_f9_algorithm(
    profile: &canokey::DeviceProfile,
    slot: KeyReference,
    algorithm: Algorithm,
) -> CliResult<()> {
    if slot == KeyReference::Attestation {
        let required = profile.piv_attestation_algorithm()?;
        if algorithm != required {
            let name = if required == Algorithm::EccP384 {
                "ecc-p384"
            } else {
                "ecc-p256"
            };
            return Err(format!("F9 on this firmware requires {name}").into());
        }
    }
    Ok(())
}

fn parse_certificate_slot(text: &str) -> Result<piv::CertificateReference, String> {
    match text.to_ascii_lowercase().as_str() {
        "f9" | "att" | "attestation" => Ok(piv::CertificateReference::Attestation),
        _ => parse_slot(text).map(piv::CertificateReference::Key),
    }
}

fn certificate_slot_name(reference: piv::CertificateReference) -> String {
    match reference {
        piv::CertificateReference::Key(slot) => slot_name(slot),
        piv::CertificateReference::Attestation => "f9".to_string(),
    }
}

fn parse_key_reference(text: &str) -> Result<KeyReference, String> {
    match text.to_ascii_lowercase().as_str() {
        "f9" | "att" | "attestation" => Ok(KeyReference::Attestation),
        _ => parse_slot(text).map(KeyReference::Key),
    }
}

pub(super) fn parse_slot(text: &str) -> Result<Slot, String> {
    match text.to_ascii_lowercase().as_str() {
        "9a" => Ok(Slot::Authentication),
        "9c" => Ok(Slot::Signature),
        "9d" => Ok(Slot::KeyManagement),
        "9e" => Ok(Slot::CardAuthentication),
        other => {
            let reference =
                u8::from_str_radix(other, 16).map_err(|_| "invalid slot".to_string())?;
            if (0x82..=0x95).contains(&reference) {
                piv::RetiredSlot::new(reference - 0x81)
                    .map(Slot::Retired)
                    .map_err(|_| "invalid slot".to_string())
            } else {
                Err("invalid slot (expected 9a, 9c, 9d, 9e, or 82-95)".to_string())
            }
        }
    }
}

fn parse_object_id(text: &str) -> Result<canokey::piv::ObjectId, String> {
    let bytes = hex_decode(text).ok_or_else(|| "invalid hex object id".to_string())?;
    canokey::piv::ObjectId::from_bytes(&bytes).map_err(|_| "invalid object id".to_string())
}

fn parse_identifier<const N: usize>(text: &str) -> Result<[u8; N], String> {
    hex_decode(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("identifier must be exactly {} hex characters", N * 2))
}

fn slot_name(slot: Slot) -> String {
    format!("{:02x}", slot.reference())
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2)?, 16).ok())
        .collect()
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn read_input(path: &str) -> CliResult<Vec<u8>> {
    if path == "-" {
        let mut data = Vec::new();
        std::io::stdin().read_to_end(&mut data)?;
        Ok(data)
    } else {
        Ok(std::fs::read(path)?)
    }
}

fn write_output(path: &str, data: &[u8]) -> CliResult<()> {
    if path == "-" {
        super::output::write_stdout(data)?;
    } else {
        std::fs::write(path, data)?;
    }
    Ok(())
}

pub(super) fn describe_piv(error: &PivError<io::Error>) -> String {
    match error {
        PivError::Random(error) => format!("failed to generate randomness: {error}"),
        PivError::ManagementKeyUpdate { stage, source } => format!(
            "management key replacement may already have committed (stage {stage:?}): {}",
            describe_piv_drive(source)
        ),
        PivError::X509(error) => format!("{error}"),
        PivError::Key(error) => format!("{error}"),
        PivError::Attestation(error) => error.to_string(),
        PivError::Drive(error) => describe_piv_drive(error),
    }
}

fn describe_piv_drive(error: &DriveError<io::Error>) -> String {
    match error {
        DriveError::Transport(error) => {
            format!("transport exchange failed: {error}")
        }
        DriveError::Protocol(error) => match error.kind {
            ErrorKind::AuthenticationFailed => match error.reference {
                Some(SecretReference::Pin) => match error.retries_remaining {
                    Some(retries) => format!("incorrect PIN ({retries} attempts remaining)"),
                    None => "incorrect PIN".to_string(),
                },
                Some(SecretReference::Puk) => match error.retries_remaining {
                    Some(retries) => format!("incorrect PUK ({retries} attempts remaining)"),
                    None => "incorrect PUK".to_string(),
                },
                Some(SecretReference::ManagementKey) => "incorrect management key".to_string(),
                _ => "authentication failed".to_string(),
            },
            ErrorKind::InvalidPin => {
                "invalid PIV PIN or PUK. Firmware 4.0.x requires a PIN of 6-8 ASCII digits"
                    .to_string()
            }
            ErrorKind::PinBlocked => match error.reference {
                Some(SecretReference::Puk) => "the PUK is blocked".to_string(),
                _ => "the PIN is blocked".to_string(),
            },
            ErrorKind::NotFound => "not found on the device".to_string(),
            ErrorKind::CapabilityUnknown => {
                "cannot determine whether this CanoKey supports the requested PIV operation"
                    .to_string()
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

/// The resolved management key (and the PIN when it unlocked the key).
/// Every operation builds a fresh mutual authentication from the key:
/// libcanokey forbids reusing a cloned mutual request across executions,
/// because it would replay the same challenge.
struct ResolvedManagement {
    key: ManagementKey,
    pin: Option<Pin>,
}

impl ResolvedManagement {
    /// A fresh mutual authentication; the getrandom failure converts into
    /// the caller's `PivError::Random` inside operation closures.
    fn access(&self) -> Result<piv::Access, getrandom::Error> {
        Ok(piv::Access::Management(piv::mutual_auth(self.key.clone())?))
    }

    fn pin_and_management(&self, pin: Pin) -> Result<piv::Access, getrandom::Error> {
        Ok(piv::Access::PinAndManagement {
            pin,
            management: piv::mutual_auth(self.key.clone())?,
        })
    }
}

/// True for the typed "this firmware cannot answer" errors that license a
/// legacy fallback; transport and protocol failures are not gates.
fn is_capability_gate(error: &PivError<io::Error>) -> bool {
    matches!(
        error,
        PivError::Drive(DriveError::Protocol(error))
            if matches!(
                error.kind,
                ErrorKind::UnsupportedFeature | ErrorKind::CapabilityUnknown
            )
    )
}

/// A connected PIV target with credential resolution helpers.
struct PivSession {
    target: Target,
}

fn checked_pin(profile: &canokey::DeviceProfile, bytes: &[u8]) -> CliResult<Pin> {
    profile.validate_piv_pin(bytes).map_err(|_| {
        if super::firmware_4_0(profile) {
            "PIV PIN must contain 6-8 ASCII digits on firmware 4.0.x"
        } else {
            "PIV PIN must be 6-8 bytes"
        }
    })?;
    Pin::from_bytes(bytes).map_err(|_| "PIV PIN must be 6-8 bytes".into())
}

impl PivSession {
    fn connect(selection: super::Selection<'_>) -> CliResult<Self> {
        let pcsc = Pcsc::establish()?;
        let target = single_target(&pcsc, selection)?;
        Ok(Self { target })
    }

    fn key_fields(&mut self, reference: KeyReference) -> CliResult<canokey::piv::MetadataFields> {
        read_key_fields(&self.target.profile, reference, &mut |command| {
            self.target.connection.exchange(command)
        })?
        .ok_or_else(|| missing_key(self.profile(), reference).into())
    }

    fn confirm_key_replacement(&mut self, slot: KeyReference) -> CliResult<()> {
        overwrite::key(
            &self.target.profile,
            slot,
            &mut |command| self.target.connection.exchange(command),
            &mut confirm,
        )
    }

    fn confirm_key_replacements(&mut self, slots: &[Slot]) -> CliResult<()> {
        overwrite::keys(
            &self.target.profile,
            slots,
            &mut |command| self.target.connection.exchange(command),
            &mut confirm,
        )
    }

    fn confirm_certificate_change(
        &mut self,
        reference: piv::CertificateReference,
        change: overwrite::CertificateChange,
    ) -> CliResult<()> {
        overwrite::certificate(
            &self.target.profile,
            reference,
            change,
            &mut |command| self.target.connection.exchange(command),
            &mut confirm,
        )
    }

    fn profile(&self) -> &DeviceProfile {
        &self.target.profile
    }

    fn run<T>(
        &mut self,
        operation: impl FnOnce(
            &DeviceProfile,
            &mut Exchange<'_, io::Error>,
        ) -> Result<T, PivError<io::Error>>,
    ) -> CliResult<T> {
        self.run_typed(operation)
            .map_err(|error| describe_piv(&error).into())
    }

    /// Run an operation, keeping the typed error for capability inspection.
    fn run_typed<T>(
        &mut self,
        operation: impl FnOnce(
            &DeviceProfile,
            &mut Exchange<'_, io::Error>,
        ) -> Result<T, PivError<io::Error>>,
    ) -> Result<T, PivError<io::Error>> {
        operation(&self.target.profile, &mut |command| {
            self.target.connection.exchange(command)
        })
    }

    /// Resolve the management-key authentication: an explicit `-m` hex key
    /// wins; then a PIN-protected stored key; then a PIN-derived key;
    /// otherwise prompt, with a blank answer meaning the factory default.
    /// Warns when the default key is in use. Yields the key (and the PIN when
    /// it was needed); each operation
    /// builds a fresh mutual authentication from it — libcanokey forbids
    /// reusing a cloned mutual request, since it would replay the challenge.
    fn resolve_management(
        &mut self,
        management_key: Option<&str>,
        pin: Option<&str>,
    ) -> CliResult<ResolvedManagement> {
        self.resolve_management_protection(management_key, pin, false)
    }

    fn resolve_management_protection(
        &mut self,
        management_key: Option<&str>,
        pin: Option<&str>,
        complete_protection: bool,
    ) -> CliResult<ResolvedManagement> {
        if let Some(hex) = management_key {
            let bytes = hex_decode(hex).ok_or("management key must be hex-encoded")?;
            let algorithm = self.management_algorithm()?;
            let key = ManagementKey::from_bytes(algorithm, &bytes)
                .map_err(|_| "management key must be 24 bytes (48 hex characters)")?;
            return Ok(ResolvedManagement { key, pin: None });
        }
        let pivman = self.run(|profile, exchange| piv::read_pivman_data(profile, exchange))?;
        if pivman.has_stored_key() {
            let pin = self.resolve_pin(pin, "Enter PIN (to unlock the stored management key)")?;
            let key_bytes = if complete_protection && !pivman.puk_blocked() {
                // Legacy stored-key records gain the blocking policy in
                // set_management_key_synced, after current-key authentication.
                self.run(|profile, exchange| {
                    piv::read_pivman_protected(profile, piv::Access::Pin(pin.clone()), exchange)
                })?
                .key
                .ok_or("PIN-protected management key is missing")?
            } else {
                self.run(|profile, exchange| {
                    if complete_protection {
                        piv::complete_pin_managed_key(profile, pin.clone(), exchange)
                    } else {
                        piv::pin_managed_key(profile, pin.clone(), exchange)
                    }
                })?
            };
            let algorithm = self.management_algorithm()?;
            let key = ManagementKey::from_bytes(algorithm, key_bytes.as_bytes())
                .map_err(|_| "stored management key has an unexpected length")?;
            return Ok(ResolvedManagement {
                key,
                pin: Some(pin),
            });
        }
        if pivman.has_derived_key() {
            let pin =
                self.resolve_pin_string(pin, "Enter PIN (the management key is derived from it)")?;
            let salt = pivman.salt.expect("derived key has a salt");
            let key = ManagementKey::from_bytes(
                ManagementKeyAlgorithm::Tdes,
                piv::derive_management_key(pin.as_bytes(), &salt).as_slice(),
            )
            .map_err(|_| "derived management key is invalid")?;
            let pin = checked_pin(&self.target.profile, pin.as_bytes())?;
            return Ok(ResolvedManagement {
                key,
                pin: Some(pin),
            });
        }
        let entered =
            super::prompt_password("Enter the management key [blank to use default key]: ")?;
        let (key, default) = if entered.is_empty() {
            let algorithm = self.management_algorithm()?;
            (piv::default_management_key(algorithm), true)
        } else {
            let bytes = hex_decode(&entered).ok_or("management key must be hex-encoded")?;
            let algorithm = self.management_algorithm()?;
            (
                ManagementKey::from_bytes(algorithm, &bytes)
                    .map_err(|_| "management key must be 24 bytes (48 hex characters)")?,
                false,
            )
        };
        if default || self.management_is_default()?.unwrap_or(false) {
            eprintln!("WARNING: Using default Management key!");
        }
        Ok(ResolvedManagement { key, pin: None })
    }

    /// The card's management-key algorithm from metadata, defaulting to TDES
    /// only when the metadata command is missing (legacy firmware); transport
    /// and protocol failures propagate.
    fn management_algorithm(&mut self) -> CliResult<ManagementKeyAlgorithm> {
        match self.run_typed(|profile, exchange| {
            piv::metadata(
                profile,
                MetadataReference::Management,
                canokey::piv::Access::None,
                exchange,
            )
        }) {
            Ok(metadata) => match metadata.fields().algorithm_id {
                Some(3) => Ok(ManagementKeyAlgorithm::Tdes),
                Some(10) => Ok(ManagementKeyAlgorithm::Aes192),
                _ => Err("unknown management key algorithm on the card".into()),
            },
            Err(error) if is_capability_gate(&error) => Ok(ManagementKeyAlgorithm::Tdes),
            Err(error) => Err(describe_piv(&error).into()),
        }
    }

    /// Ok(None) when the metadata command is unavailable (legacy firmware);
    /// transport and protocol failures propagate so the default-key warning
    /// is never suppressed by a flaky read.
    fn management_is_default(&mut self) -> CliResult<Option<bool>> {
        match self.run_typed(|profile, exchange| {
            piv::metadata(
                profile,
                MetadataReference::Management,
                canokey::piv::Access::None,
                exchange,
            )
        }) {
            Ok(metadata) => Ok(match metadata.fields().is_default {
                Some(piv::KnownOrUnknown::Known(value)) => Some(value),
                _ => None,
            }),
            Err(error) if is_capability_gate(&error) => Ok(None),
            Err(error) => Err(describe_piv(&error).into()),
        }
    }

    fn resolve_pin_string(
        &mut self,
        pin: Option<&str>,
        prompt: &str,
    ) -> CliResult<super::SecretString> {
        match pin {
            Some(pin) => Ok(super::SecretString::new(pin.to_string())),
            None => Ok(super::prompt_password(&format!("{prompt}: "))?),
        }
    }

    fn resolve_pin(&mut self, pin: Option<&str>, prompt: &str) -> CliResult<Pin> {
        let pin = self.resolve_pin_string(pin, prompt)?;
        checked_pin(&self.target.profile, pin.as_bytes())
    }

    fn resolve_puk(&mut self, puk: Option<&str>) -> CliResult<Puk> {
        let puk = match puk {
            Some(puk) => super::SecretString::new(puk.to_string()),
            None => super::prompt_password("Enter PUK: ")?,
        };
        Puk::from_bytes(puk.as_bytes()).map_err(|_| "PUK must be 6-8 bytes".into())
    }
}

fn pin_policy_of(arg: Option<PinPolicyArg>) -> PinPolicy {
    match arg {
        None => PinPolicy::Default,
        Some(PinPolicyArg::Never) => PinPolicy::Never,
        Some(PinPolicyArg::Once) => PinPolicy::Once,
        Some(PinPolicyArg::Always) => PinPolicy::Always,
    }
}

fn touch_policy_of(arg: Option<TouchPolicyArg>) -> TouchPolicy {
    match arg {
        None => TouchPolicy::Default,
        Some(TouchPolicyArg::Never) => TouchPolicy::Never,
        Some(TouchPolicyArg::Always) => TouchPolicy::Always,
        Some(TouchPolicyArg::Cached) => TouchPolicy::Cached,
    }
}

fn key_algorithm(arg: KeyAlgorithmArg) -> Algorithm {
    match arg {
        KeyAlgorithmArg::Rsa1024 => Algorithm::Rsa1024,
        KeyAlgorithmArg::Rsa2048 => Algorithm::Rsa2048,
        KeyAlgorithmArg::Rsa3072 => Algorithm::Rsa3072,
        KeyAlgorithmArg::Rsa4096 => Algorithm::Rsa4096,
        KeyAlgorithmArg::EccP256 => Algorithm::EccP256,
        KeyAlgorithmArg::EccP384 => Algorithm::EccP384,
        KeyAlgorithmArg::EccP521 => Algorithm::EccP521,
        KeyAlgorithmArg::Secp256k1 => Algorithm::Secp256k1,
        KeyAlgorithmArg::Sm2 => Algorithm::Sm2,
        KeyAlgorithmArg::Ed25519 => Algorithm::Ed25519,
        KeyAlgorithmArg::X25519 => Algorithm::X25519,
        KeyAlgorithmArg::Ed448 => Algorithm::Ed448,
        KeyAlgorithmArg::X448 => Algorithm::X448,
        KeyAlgorithmArg::MlDsa44 => Algorithm::MlDsa44,
        KeyAlgorithmArg::MlDsa65 => Algorithm::MlDsa65,
        KeyAlgorithmArg::MlDsa87 => Algorithm::MlDsa87,
        KeyAlgorithmArg::MlKem512 => Algorithm::MlKem512,
        KeyAlgorithmArg::MlKem768 => Algorithm::MlKem768,
        KeyAlgorithmArg::MlKem1024 => Algorithm::MlKem1024,
    }
}

fn hash_algorithm(arg: HashArg) -> x509::HashAlgorithm {
    match arg {
        HashArg::Sha256 => x509::HashAlgorithm::Sha256,
        HashArg::Sha384 => x509::HashAlgorithm::Sha384,
        HashArg::Sha512 => x509::HashAlgorithm::Sha512,
    }
}

// --- commands ------------------------------------------------------------------

fn info(selection: super::Selection<'_>) -> CliResult<()> {
    let mut session = PivSession::connect(selection)?;
    let version = session
        .profile()
        .info()
        .piv_version()
        .map(|v| format!("{}.{}.{}", v.0[0], v.0[1], v.0[2]))
        .unwrap_or_else(|| "unknown".to_string());
    println!("PIV version:            {version}");

    // GET METADATA exists only on 2.0+; on legacy firmware fall back to the
    // baseline empty-VERIFY for the PIN counter and
    // skip the PUK/management records.
    let pin_meta = optional_piv(session.run_typed(|profile, exchange| {
        piv::metadata(
            profile,
            MetadataReference::Pin,
            canokey::piv::Access::None,
            exchange,
        )
    }))?;
    match pin_meta {
        Some(metadata) => {
            let fields = metadata.fields();
            if fields.is_default == Some(piv::KnownOrUnknown::Known(true)) {
                println!("WARNING: Using default PIN!");
            }
            if let Some((total, remaining)) = fields.retries {
                println!("PIN tries remaining:    {remaining}/{total}");
            }
        }
        None => {
            let status = session.run(|profile, exchange| piv::pin_status(profile, exchange))?;
            if let Some(remaining) = status.retries_remaining {
                let text = if remaining == 15 {
                    "15 or more".to_string()
                } else {
                    remaining.to_string()
                };
                println!("PIN tries remaining:    {text}");
            }
        }
    }
    // pivman is read before the PUK section so the protection flag can be
    // reflected in the PUK state: with a PIN-protected management key the PUK
    // has been randomized even though its live retry counter is untouched.
    let pivman = session.run(|profile, exchange| piv::read_pivman_data(profile, exchange))?;
    let puk_meta = optional_piv(session.run_typed(|profile, exchange| {
        piv::metadata(
            profile,
            MetadataReference::Puk,
            canokey::piv::Access::None,
            exchange,
        )
    }))?;
    if let Some(puk_meta) = &puk_meta {
        let fields = puk_meta.fields();
        if let Some((total, remaining)) = fields.retries {
            if remaining == 0 {
                println!("PUK is blocked");
            } else if pivman.puk_blocked() {
                println!(
                    "PUK recovery is unavailable (PUK randomized for PIN-protected management key)"
                );
            } else if fields.is_default == Some(piv::KnownOrUnknown::Known(true)) {
                println!("WARNING: Using default PUK!");
            }
            println!("PUK tries remaining:    {remaining}/{total}");
        }
    }
    let mgmt_meta = optional_piv(session.run_typed(|profile, exchange| {
        piv::metadata(
            profile,
            MetadataReference::Management,
            canokey::piv::Access::None,
            exchange,
        )
    }))?;
    let algorithm = match &mgmt_meta {
        Some(metadata) => {
            let fields = metadata.fields();
            if fields.is_default == Some(piv::KnownOrUnknown::Known(true)) {
                println!("WARNING: Using default Management key!");
            }
            match fields.algorithm_id {
                Some(3) => "TDES",
                Some(10) => "AES192",
                other => return Err(format!("unknown management key algorithm {other:?}").into()),
            }
        }
        // No metadata on legacy firmware: the management key is 3DES there.
        None => "TDES",
    };
    println!("Management key algorithm: {algorithm}");

    if puk_meta.is_none() && pivman.puk_blocked() {
        println!("PUK recovery is unavailable (PUK randomized for PIN-protected management key)");
    }
    if pivman.has_derived_key() {
        println!("Management key is derived from PIN.");
    }
    if pivman.has_stored_key() {
        println!("Management key is stored on the CanoKey, protected by PIN.");
    }

    // CHUID/CCC objects.
    for (name, id) in [("CHUID", [0x5f, 0xc1, 2]), ("CCC", [0x5f, 0xc1, 7])] {
        let id = canokey::piv::ObjectId::from_bytes(&id)?;
        match optional_piv(session.run_typed(|profile, exchange| {
            piv::read_object(profile, id, canokey::piv::Access::None, exchange)
        }))? {
            Some(data) => println!("{name}:                   {} bytes", data.as_bytes().len()),
            None => println!("{name}:                   No data available."),
        }
    }

    // Per-slot key and certificate state.
    let mut slots = vec![
        Slot::Authentication,
        Slot::Signature,
        Slot::KeyManagement,
        Slot::CardAuthentication,
    ];
    slots.extend((1..=20).map(|i| Slot::Retired(piv::RetiredSlot::new(i).unwrap())));
    for slot in slots {
        let key = optional_piv(session.run_typed(|profile, exchange| {
            piv::metadata(
                profile,
                MetadataReference::Key(slot),
                canokey::piv::Access::None,
                exchange,
            )
        }))?;
        let certificate = optional_piv(session.run_typed(|profile, exchange| {
            piv::read_certificate(profile, slot, canokey::piv::Access::None, exchange)
        }))?;
        if key.is_none() && certificate.is_none() {
            continue;
        }
        println!("Slot {:>4}:", slot_name(slot));
        println!(
            "  Private key type: {}",
            slot_key_type(session.profile(), key.as_ref())
        );
        if let Some(Metadata::Key { fields, .. }) = &key {
            if let Some(origin) = &fields.origin {
                let origin = match origin {
                    piv::KnownOrUnknown::Known(piv::KeyOrigin::Generated) => {
                        "generated on device".to_string()
                    }
                    piv::KnownOrUnknown::Known(piv::KeyOrigin::Imported) => "imported".to_string(),
                    piv::KnownOrUnknown::Known(piv::KeyOrigin::NotPresent) => "none".to_string(),
                    piv::KnownOrUnknown::Unknown(value) => format!("unknown ({value})"),
                };
                println!("  Origin:             {origin}");
            }
            if let Some(piv::KnownOrUnknown::Known(policy)) = fields.pin_policy {
                println!("  PIN policy:         {policy:?}");
            }
            if let Some(piv::KnownOrUnknown::Known(policy)) = fields.touch_policy {
                println!("  Touch policy:       {policy:?}");
            }
        }
        if let Some(certificate) = &certificate {
            print_certificate(certificate);
        }
    }
    if session
        .profile()
        .capability(canokey::compatibility::Capability::Attestation)
        .support
        == canokey::compatibility::Support::Supported
    {
        attestation_info(&mut session)?;
    }
    Ok(())
}

fn print_certificate(certificate: &piv::Certificate) {
    match canokey::x509::parse_der(certificate.der(), Default::default()) {
        Ok(info) => {
            println!("  Subject DN:         {}", info.subject.display);
            println!("  Issuer DN:          {}", info.issuer.display);
            let serial = BigInt::from_signed_bytes_be(&info.serial_number);
            println!("  Serial:             {serial}");
            println!(
                "  Fingerprint (SHA-256): {}",
                hex_encode(&info.sha256_fingerprint())
            );
            println!(
                "  Not before:         {}",
                certificate_time(info.validity.not_before_unix)
            );
            println!(
                "  Not after:          {}",
                certificate_time(info.validity.not_after_unix)
            );
        }
        Err(_) => println!("  Error: failed to parse certificate"),
    }
}

fn attestation_info(session: &mut PivSession) -> CliResult<()> {
    let key = optional_piv(session.run_typed(piv::attestation_metadata))?;
    let certificate = optional_piv(session.run_typed(piv::attestation_certificate))?;
    println!("Slot   f9 (Attestation):");
    println!(
        "  State:              {}",
        match (key.is_some(), certificate.is_some()) {
            (true, true) => "key and certificate present (trust not checked)",
            (true, false) => "key only; certificate not configured",
            (false, true) => "certificate only; key not configured",
            (false, false) => "not configured",
        }
    );
    if let Some(fields) = key {
        println!(
            "  Private key type: {}",
            fields
                .algorithm_id
                .and_then(|id| session_algorithm_name(session.profile(), id))
                .unwrap_or("unknown")
        );
        if let Some(origin) = fields.origin {
            println!("  Origin:             {origin:?}");
        }
    }
    if let Some(certificate) = certificate {
        print_certificate(&certificate);
    }
    Ok(())
}

fn certificate_time(timestamp: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(date) => format!(
            "{} {:02}:{:02}:{:02} UTC",
            date.date(),
            date.hour(),
            date.minute(),
            date.second()
        ),
        Err(_) => format!("invalid timestamp ({timestamp})"),
    }
}

fn slot_key_type(profile: &DeviceProfile, metadata: Option<&Metadata>) -> &'static str {
    match metadata {
        Some(Metadata::Key { fields, .. }) => fields
            .algorithm_id
            .and_then(|id| session_algorithm_name(profile, id))
            .unwrap_or("unknown"),
        None if profile
            .capability(canokey::compatibility::Capability::Metadata)
            .support
            == canokey::compatibility::Support::Supported =>
        {
            "EMPTY"
        }
        _ => "unknown (key metadata unavailable)",
    }
}

fn session_algorithm_name(profile: &DeviceProfile, id: u8) -> Option<&'static str> {
    profile.algorithm_from_wire_id(id).map(algorithm_name)
}

fn algorithm_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Rsa1024 => "RSA1024",
        Algorithm::Rsa2048 => "RSA2048",
        Algorithm::Rsa3072 => "RSA3072",
        Algorithm::Rsa4096 => "RSA4096",
        Algorithm::EccP256 => "ECCP256",
        Algorithm::EccP384 => "ECCP384",
        Algorithm::EccP521 => "ECCP521",
        Algorithm::Secp256k1 => "SECP256K1",
        Algorithm::Sm2 => "SM2",
        Algorithm::Ed25519 => "ED25519",
        Algorithm::X25519 => "X25519",
        Algorithm::Ed448 => "ED448",
        Algorithm::X448 => "X448",
        Algorithm::MlDsa44 => "ML-DSA-44",
        Algorithm::MlDsa65 => "ML-DSA-65",
        Algorithm::MlDsa87 => "ML-DSA-87",
        Algorithm::MlKem512 => "ML-KEM-512",
        Algorithm::MlKem768 => "ML-KEM-768",
        Algorithm::MlKem1024 => "ML-KEM-1024",
    }
}

fn reset(selection: super::Selection<'_>, force: bool, admin_pin: Option<&str>) -> CliResult<()> {
    let pcsc = Pcsc::establish()?;
    let mut target = single_target(&pcsc, selection)?;
    let retains_f9 = super::firmware_4_0(&target.profile);
    let description = if retains_f9 {
        "PIV reset deletes ordinary keys and certificates and resets the algorithm map, F9 policies and label. The F9 key and certificate are retained."
    } else {
        "PIV reset removes stored PIV credentials and restores factory settings."
    };
    if !force && !confirm(&format!("{description} Proceed?"))? {
        return Err("PIV reset aborted".into());
    }
    let pin = admin_pin
        .map(|pin| admin::Pin::from_bytes(pin.as_bytes()).map_err(|error| format!("{error}")))
        .transpose()?;
    super::with_admin_pin_retry(pin, |pin| {
        admin::reset_applet(&target.profile, Applet::Piv, pin, &mut |command| {
            target.connection.exchange(command)
        })
    })?;
    println!("PIV reset complete.");
    if retains_f9 {
        println!("The F9 key and certificate were retained. The algorithm map, F9 policies and label were reset.");
    }
    println!("Your CanoKey now has the default PIN, PUK and Management Key:");
    println!("\tPIN:\t123456");
    println!("\tPUK:\t12345678");
    println!(
        "\tManagement Key:\t{}",
        hex_encode(&piv::DEFAULT_MANAGEMENT_KEY)
    );
    Ok(())
}

fn access(selection: super::Selection<'_>, command: &AccessCommand) -> CliResult<()> {
    match command {
        AccessCommand::SetRetries {
            pin_retries,
            puk_retries,
            mgmt,
            pin,
            force,
        } => {
            let mut session = PivSession::connect(selection)?;
            let profile = &session.target.profile;
            if super::firmware_4_0(profile) && *pin_retries > 10 {
                return Err("firmware 4.0.x accepts 1-10 PIN retries and 1-15 PUK retries".into());
            }
            profile.validate_piv_retry_limits(*pin_retries, *puk_retries)?;
            ensure_pin_reset_safe(&mut session)?;
            if !force
                && !confirm(
                    "This sets the retry counters and resets PIN and PUK to the factory defaults (123456 / 12345678). Proceed?",
                )?
            {
                return Err("aborted".into());
            }
            let management = session.resolve_management(
                super::secret_str(&mgmt.management_key),
                super::secret_str(&pin.pin),
            )?;
            let pin = match &management.pin {
                Some(pin) => pin.clone(),
                None => {
                    session.resolve_pin(super::secret_str(&pin.pin), "Enter the current PIN")?
                }
            };
            session.run(|profile, exchange| {
                piv::set_retries(
                    profile,
                    *pin_retries,
                    *puk_retries,
                    management.pin_and_management(pin)?,
                    exchange,
                )
            })?;
            // pivman: clear the PUK-blocked claim.
            let mut pivman =
                session.run(|profile, exchange| piv::read_pivman_data(profile, exchange))?;
            if pivman.puk_blocked() {
                pivman.set_puk_blocked(false);
                let management =
                    session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
                session.run(|profile, exchange| {
                    piv::write_object(
                        profile,
                        piv::pivman_object_id(),
                        SecretBytes::new(pivman.to_value()),
                        management.access()?,
                        exchange,
                    )
                })?;
            }
            println!("Retry counters set; PIN and PUK are now at their factory defaults.");
            Ok(())
        }
        AccessCommand::ChangePin { pin, new_pin } => {
            let mut session = PivSession::connect(selection)?;
            let old = match pin {
                Some(pin) => pin.clone(),
                None => super::prompt_password("Enter current PIN: ")?,
            };
            let new = match new_pin {
                Some(pin) => pin.clone(),
                None => {
                    let entered = super::prompt_password("Enter new PIN: ")?;
                    let repeated = super::prompt_password("Repeat new PIN: ")?;
                    if entered != repeated {
                        return Err("the PINs do not match".into());
                    }
                    entered
                }
            };
            checked_pin(&session.target.profile, old.as_bytes())?;
            checked_pin(&session.target.profile, new.as_bytes())?;
            session.run(|profile, exchange| {
                piv::change_pin_synced(profile, old.as_bytes(), new.as_bytes(), exchange)
            })?;
            println!("PIN changed.");
            Ok(())
        }
        AccessCommand::ChangePuk { puk, new_puk } => {
            let mut session = PivSession::connect(selection)?;
            let old = session.resolve_puk(super::secret_str(puk))?;
            let new = match new_puk {
                Some(puk) => {
                    Puk::from_bytes(puk.as_bytes()).map_err(|_| "PUK must be 6-8 bytes")?
                }
                None => {
                    let entered = super::prompt_password("Enter new PUK: ")?;
                    let repeated = super::prompt_password("Repeat new PUK: ")?;
                    if entered != repeated {
                        return Err("the PUKs do not match".into());
                    }
                    Puk::from_bytes(entered.as_bytes()).map_err(|_| "PUK must be 6-8 bytes")?
                }
            };
            session.run(|profile, exchange| piv::change_puk(profile, old, new, exchange))?;
            println!("PUK changed.");
            Ok(())
        }
        AccessCommand::ChangeManagementKey {
            touch,
            new_management_key,
            algorithm,
            protect,
            generate,
            recovery_file,
            force,
            mgmt,
            pin,
        } => {
            if new_management_key.is_some() && *generate {
                return Err("--new-management-key conflicts with --generate".into());
            }
            let mut session = PivSession::connect(selection)?;
            let algorithm = match algorithm {
                Some(MgmtAlgorithmArg::Tdes) => ManagementKeyAlgorithm::Tdes,
                Some(MgmtAlgorithmArg::Aes192) => ManagementKeyAlgorithm::Aes192,
                None => session.management_algorithm()?,
            };
            let new_bytes: [u8; 24] = if let Some(hex) = new_management_key {
                hex_decode(hex)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or("management key must be 24 bytes (48 hex characters)")?
            } else if *generate || *protect {
                let mut bytes = [0; 24];
                getrandom::fill(&mut bytes)?;
                if !protect {
                    println!("Generated management key: {}", hex_encode(&bytes));
                }
                bytes
            } else if *force {
                return Err(
                    "new management key not given; drop --force or use --generate/--new-management-key"
                        .into(),
                );
            } else {
                let entered = super::prompt_password("Enter the new management key: ")?;
                let repeated = super::prompt_password("Repeat the new management key: ")?;
                if entered != repeated {
                    return Err("the management keys do not match".into());
                }
                hex_decode(&entered)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or("management key must be 24 bytes (48 hex characters)")?
            };
            let new_bytes = zeroize::Zeroizing::new(new_bytes);
            ManagementKey::from_bytes(algorithm, &new_bytes[..])
                .map_err(|_| "new management key is invalid for the requested algorithm")?;
            // Validate inputs before explicit protection can block PUK retries.
            let management = session.resolve_management_protection(
                super::secret_str(&mgmt.management_key),
                super::secret_str(&pin.pin),
                *protect,
            )?;
            let pin = if *protect {
                Some(match management.pin.clone() {
                    Some(pin) => pin,
                    None => session.resolve_pin(super::secret_str(&pin.pin), "Enter PIN")?,
                })
            } else {
                management.pin.clone()
            };
            let touch = if *touch {
                piv::ManagementTouchPolicy::Always
            } else {
                piv::ManagementTouchPolicy::Never
            };
            let recovery = super::piv_recovery::ManagementKeyRecovery::create(
                recovery_file.as_deref(),
                session.target.serial(),
                session.target.connection.reader_name(),
                algorithm,
                &new_bytes,
                *protect,
                touch == piv::ManagementTouchPolicy::Always,
            )?;
            eprintln!(
                "Management key recovery file temporarily saved at {} (removed after a successful update)",
                recovery.path().display()
            );
            recovery.run(|| {
                session.run(|profile, exchange| {
                    piv::set_management_key_synced(
                        profile,
                        piv::ManagementKeyUpdate {
                            new_key_bytes: *new_bytes,
                            algorithm,
                            touch,
                            protect: *protect,
                            pin,
                            access: management.access()?,
                        },
                        exchange,
                    )
                })?;
                Ok(())
            })?;
            println!("New management key set.");
            Ok(())
        }
        AccessCommand::UnblockPin { puk, new_pin } => {
            let mut session = PivSession::connect(selection)?;
            ensure_pin_reset_safe(&mut session)?;
            let puk = session.resolve_puk(super::secret_str(puk))?;
            let new = match new_pin {
                Some(pin) => pin.clone(),
                None => {
                    let entered = super::prompt_password("Enter new PIN: ")?;
                    let repeated = super::prompt_password("Repeat new PIN: ")?;
                    if entered != repeated {
                        return Err("the PINs do not match".into());
                    }
                    entered
                }
            };
            let new = checked_pin(&session.target.profile, new.as_bytes())?;
            session.run(|profile, exchange| piv::unblock_pin(profile, puk, new, exchange))?;
            println!("PIN unblocked and set.");
            Ok(())
        }
    }
}

fn keys(selection: super::Selection<'_>, command: &KeysCommand) -> CliResult<()> {
    match command {
        KeysCommand::Generate {
            slot,
            public_key_output,
            algorithm,
            pin_policy,
            touch_policy,
            format,
            mgmt,
        } => {
            validate_key_provisioning(*slot, key_algorithm(*algorithm))?;
            let mut output = if public_key_output == "-" {
                None
            } else {
                Some(super::output::PreparedFile::new(std::path::Path::new(
                    public_key_output,
                ))?)
            };
            let mut session = PivSession::connect(selection)?;
            check_f9_algorithm(&session.target.profile, *slot, key_algorithm(*algorithm))?;
            session.confirm_key_replacement(*slot)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            let public = session.run(|profile, exchange| match slot {
                KeyReference::Key(slot) => {
                    let mut parameters = KeyParameters::new(*slot, key_algorithm(*algorithm));
                    parameters.pin_policy = pin_policy_of(*pin_policy);
                    parameters.touch_policy = touch_policy_of(*touch_policy);
                    piv::generate_key(profile, parameters, management.access()?, exchange)
                }
                KeyReference::Attestation => piv::generate_attestation_key(
                    profile,
                    piv::AttestationKeyParameters {
                        pin_policy: pin_policy_of(*pin_policy),
                        touch_policy: touch_policy_of(*touch_policy),
                    },
                    management.access()?,
                    exchange,
                ),
            })?;
            let der = public
                .to_spki_der()
                .map_err(|error| format!("cannot encode the public key: {error}"))?;
            let data = match format {
                EncodingArg::Pem => x509::pem_encode("PUBLIC KEY", &der),
                EncodingArg::Der => der,
            };
            match &mut output {
                Some(output) => output.write(&data)?,
                None => write_output(public_key_output, &data)?,
            }
            eprintln!(
                "Private key generated in slot {}, public key written to {public_key_output}.",
                slot.name()
            );
            Ok(())
        }
        KeysCommand::GenerateBatch {
            slots,
            algorithm,
            output_dir,
            pin_policy,
            touch_policy,
            format,
            mgmt,
        } => {
            let mut outputs = prepare_batch_outputs(slots, output_dir, *format)?;
            let mut session = PivSession::connect(selection)?;
            session.confirm_key_replacements(slots)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            let parameters: Vec<KeyParameters> = slots
                .iter()
                .map(|slot| {
                    let mut parameters = KeyParameters::new(*slot, key_algorithm(*algorithm));
                    parameters.pin_policy = pin_policy_of(*pin_policy);
                    parameters.touch_policy = touch_policy_of(*touch_policy);
                    parameters
                })
                .collect();
            let total = parameters.len();
            let management = piv::mutual_auth(management.key.clone())?;
            let target = &mut session.target;
            piv::generate_keys_with_progress(
                &target.profile,
                parameters,
                management,
                &mut |command| target.connection.exchange(command),
                &mut |done, public| -> CliResult<()> {
                    let der = public
                        .to_spki_der()
                        .map_err(|error| format!("cannot encode the public key: {error}"))?;
                    let data = match format {
                        EncodingArg::Pem => x509::pem_encode("PUBLIC KEY", &der),
                        EncodingArg::Der => der,
                    };
                    outputs[done - 1].write(&data).map_err(|error| {
                        format!(
                            "key generated in slot {}, but its public key could not be saved: {error}; batch stopped",
                            slot_name(slots[done - 1])
                        )
                    })?;
                    eprintln!(
                        "Generated {done}/{total} key(s); public key written to {}.",
                        outputs[done - 1].destination().display()
                    );
                    Ok(())
                },
            )
            .map_err(|error| match error {
                piv::GenerateKeysError::Operation(error) => describe_piv(&error).into(),
                piv::GenerateKeysError::Callback(error) => error,
            })?;
            Ok(())
        }
        KeysCommand::Import {
            slot,
            private_key,
            password,
            pin_policy,
            touch_policy,
            mgmt,
        } => {
            let data = super::input::read_secret(private_key)?;
            let imported = super::parse_private_key_input(&data, password)?;
            validate_key_provisioning(*slot, imported.algorithm)?;
            let material = imported
                .piv_material()
                .map_err(|error| format!("{error}"))?;
            let mut session = PivSession::connect(selection)?;
            check_f9_algorithm(&session.target.profile, *slot, imported.algorithm)?;
            session.confirm_key_replacement(*slot)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| match slot {
                KeyReference::Key(slot) => {
                    let mut parameters = KeyParameters::new(*slot, imported.algorithm);
                    parameters.pin_policy = pin_policy_of(*pin_policy);
                    parameters.touch_policy = touch_policy_of(*touch_policy);
                    piv::import_key(
                        profile,
                        parameters,
                        material,
                        management.access()?,
                        exchange,
                    )
                }
                KeyReference::Attestation => piv::import_attestation_key(
                    profile,
                    piv::AttestationKeyParameters {
                        pin_policy: pin_policy_of(*pin_policy),
                        touch_policy: touch_policy_of(*touch_policy),
                    },
                    material,
                    management.access()?,
                    exchange,
                ),
            })?;
            println!("Private key imported in slot {}.", slot.name());
            Ok(())
        }
        KeysCommand::Attest {
            slot,
            certificate,
            format,
        } => {
            let mut session = PivSession::connect(selection)?;
            let der = session.run(|profile, exchange| piv::attest(profile, *slot, exchange))?;
            let data = match format {
                EncodingArg::Pem => x509::pem_encode("CERTIFICATE", &der),
                EncodingArg::Der => der,
            };
            write_output(certificate, &data)?;
            eprintln!("Attestation certificate written to {certificate}.");
            Ok(())
        }
        KeysCommand::VerifyAttest { slot, ca } => {
            let root = match ca {
                Some(path) => {
                    let mut bytes = Vec::new();
                    std::fs::File::open(path)?
                        .take((piv::attestation::MAX_CERTIFICATE_BYTES * 2 + 1) as u64)
                        .read_to_end(&mut bytes)?;
                    piv::attestation::decode_root(&bytes)?
                }
                None => piv::attestation::decode_root(piv::attestation::CANOKEY_PIV_ROOT)?,
            };
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let mut session = PivSession::connect(selection)?;
            let verified = session.run(|profile, exchange| {
                piv::verify_attestation(profile, *slot, &root, now, exchange)
            })?;
            println!("Slot:         {}", slot_name(*slot));
            println!("Signature:    verified");
            println!("Device/key:   matched");
            println!(
                "Trust:        {}",
                if ca.is_some() {
                    "custom root"
                } else {
                    "CanoKey PIV Root CA No. 1"
                }
            );
            println!("Root SHA-256: {}", hex_encode(&verified.root_fingerprint));
            Ok(())
        }
        KeysCommand::Info { slot } => {
            let mut session = PivSession::connect(selection)?;
            let fields = session.key_fields(*slot)?;
            if let Some(id) = fields.algorithm_id {
                let name = session_algorithm_name(session.profile(), id).unwrap_or("unknown");
                println!("Algorithm:    {name} (wire id 0x{id:02x})");
            }
            if let Some(origin) = &fields.origin {
                println!("Origin:       {origin:?}");
            }
            if let Some(policy) = fields.pin_policy {
                println!("PIN policy:   {policy:?}");
            }
            if let Some(policy) = fields.touch_policy {
                println!("Touch policy: {policy:?}");
            }
            for field in &fields.unknown_fields {
                println!(
                    "Unknown field 0x{:x}: {}",
                    field.tag.value(),
                    hex_encode(field.value.as_bytes())
                );
            }
            Ok(())
        }
        KeysCommand::Export {
            slot,
            public_key_output,
            format,
            verify,
            pin,
        } => {
            if *slot == KeyReference::Attestation && *verify {
                return Err("--verify is only supported for ordinary PIV key slots".into());
            }
            let mut session = PivSession::connect(selection)?;
            let fields = session.key_fields(*slot)?;
            let public = fields.public_key.ok_or_else(|| {
                format!(
                    "cannot read the public key from {}",
                    key_location(session.profile(), *slot)
                )
            })?;
            let der = public
                .to_spki_der()
                .map_err(|error| format!("cannot encode the public key: {error}"))?;
            let data = match format {
                EncodingArg::Pem => x509::pem_encode("PUBLIC KEY", &der),
                EncodingArg::Der => der,
            };
            if let (true, KeyReference::Key(slot)) = (*verify, slot) {
                require_export_verification(public.algorithm())?;
                let pin = session.resolve_pin(super::secret_str(&pin.pin), "Enter PIN")?;
                let algorithm = public.algorithm();
                let message = b"test";
                let signature = session.run(|profile, exchange| {
                    piv::sign_message(
                        profile,
                        *slot,
                        algorithm,
                        Some(x509::HashAlgorithm::Sha256),
                        message,
                        canokey::piv::Access::Pin(pin),
                        exchange,
                    )
                })?;
                let ok = verify_signature(&public, message, &signature);
                if !ok {
                    return Err("private key in slot does NOT match the exported public key".into());
                }
                eprintln!("Private key verified against the public key.");
            }
            write_output(public_key_output, &data)?;
            eprintln!("Public key written to {public_key_output}.");
            Ok(())
        }
        KeysCommand::Move { source, dest, mgmt } => {
            let mut session = PivSession::connect(selection)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::move_key(profile, *source, *dest, management.access()?, exchange)
            })?;
            println!(
                "Key moved from {} to {}.",
                slot_name(*source),
                slot_name(*dest)
            );
            Ok(())
        }
        KeysCommand::Delete { slot, mgmt } => {
            let mut session = PivSession::connect(selection)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::delete_key(profile, *slot, management.access()?, exchange)
            })?;
            println!("Key deleted from slot {}.", slot_name(*slot));
            Ok(())
        }
    }
}

fn prepare_batch_outputs(
    slots: &[Slot],
    directory: &str,
    format: EncodingArg,
) -> CliResult<Vec<super::output::PreparedFile>> {
    piv::validate_generation_slots(slots)
        .map_err(|_| "batch generation requires at least one slot and no duplicate slots")?;
    let extension = match format {
        EncodingArg::Pem => "pem",
        EncodingArg::Der => "der",
    };
    let mut outputs: Vec<super::output::PreparedFile> = Vec::with_capacity(slots.len());
    for slot in slots {
        let path =
            std::path::Path::new(directory).join(format!("{}.{extension}", slot_name(*slot)));
        let output = super::output::PreparedFile::new(&path)?;
        if outputs
            .iter()
            .any(|previous| previous.destination() == output.destination())
        {
            return Err("multiple public key outputs resolve to the same file".into());
        }
        outputs.push(output);
    }
    Ok(outputs)
}

// Missing/unsupported optional records are expected. Communication and parsing
// failures must not be interpreted as an empty slot or bypass a key check.
fn optional_piv<T>(result: Result<T, PivError<io::Error>>) -> CliResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(PivError::Drive(DriveError::Protocol(error)))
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
        Err(error) => Err(describe_piv(&error).into()),
    }
}

fn require_export_verification(algorithm: Algorithm) -> CliResult<()> {
    if matches!(
        algorithm,
        Algorithm::Rsa1024
            | Algorithm::Rsa2048
            | Algorithm::Rsa3072
            | Algorithm::Rsa4096
            | Algorithm::EccP256
            | Algorithm::EccP384
    ) {
        Ok(())
    } else {
        Err("host-side --verify is supported only for RSA, ECCP256 and ECCP384; omit --verify to export this key".into())
    }
}

fn signing_hash(algorithm: Algorithm, hash: HashArg) -> Option<x509::HashAlgorithm> {
    match algorithm {
        Algorithm::Sm2
        | Algorithm::Ed25519
        | Algorithm::Ed448
        | Algorithm::MlDsa44
        | Algorithm::MlDsa65
        | Algorithm::MlDsa87 => None,
        _ => Some(hash_algorithm(hash)),
    }
}

fn validate_slot_public_key(
    metadata: &Metadata,
    algorithm: Algorithm,
    spki: &[u8],
) -> CliResult<()> {
    if let Some(public) = &metadata.fields().public_key {
        let actual = public
            .to_spki_der()
            .map_err(|error| format!("cannot encode the slot public key: {error}"))?;
        if public.algorithm() != algorithm || !keys::public_keys_equal(&actual, spki)? {
            return Err("the public key does not match the private key in the slot".into());
        }
    }
    Ok(())
}

fn ensure_pin_reset_safe(session: &mut PivSession) -> CliResult<()> {
    let pivman = session.run(|profile, exchange| piv::read_pivman_data(profile, exchange))?;
    validate_pin_reset(&pivman)
}

fn validate_pin_reset(pivman: &piv::PivmanData) -> CliResult<()> {
    if pivman.has_derived_key() {
        return Err("PIN reset would invalidate the PIN-derived management key; change to an independent or PIN-protected management key first".into());
    }
    Ok(())
}

/// Host-side signature verification for `keys export --verify`.
fn verify_signature(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    match public {
        PublicKey::Rsa {
            modulus, exponent, ..
        } => {
            // The device signed our DigestInfo-padded block; verify by
            // comparing the raw public operation against the expected block.
            let Ok(key) = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(modulus),
                rsa::BigUint::from_bytes_be(exponent),
            ) else {
                return false;
            };
            rsa_pkcs1v15_verify(&key, message, signature).unwrap_or(false)
        }
        PublicKey::Ec { algorithm, point } => match algorithm {
            Algorithm::EccP256 => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
                    return false;
                };
                let Ok(signature) = Signature::from_der(signature) else {
                    return false;
                };
                let digest = x509::HashAlgorithm::Sha256.hash(message);
                key.verify_prehash(&digest, &signature).is_ok()
            }
            Algorithm::EccP384 => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier;
                use p384::ecdsa::{Signature, VerifyingKey};
                let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
                    return false;
                };
                let Ok(signature) = Signature::from_der(signature) else {
                    return false;
                };
                let digest = x509::HashAlgorithm::Sha256.hash(message);
                key.verify_prehash(&digest, &signature).is_ok()
            }
            _ => false,
        },
        PublicKey::Raw { .. } => false,
    }
}

fn rsa_pkcs1v15_verify(
    key: &rsa::RsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, rsa::Error> {
    use rsa::traits::PublicKeyParts;
    // Re-encode the expected block and compare against the raw signature
    // raised to the public exponent.
    let modulus_bytes = key.size();
    let expected = x509::rsa_pkcs1v15_encode(x509::HashAlgorithm::Sha256, message, modulus_bytes)
        .map_err(|_| rsa::Error::Verification)?;
    if signature.len() != modulus_bytes {
        return Ok(false);
    }
    let signature_int = rsa::BigUint::from_bytes_be(signature);
    if &signature_int >= key.n() {
        return Ok(false);
    }
    let em = signature_int.modpow(key.e(), key.n()).to_bytes_be();
    let mut padded = vec![0; modulus_bytes.saturating_sub(em.len())];
    padded.extend(em);
    Ok(padded == expected)
}

fn read_signing_public_key(path: &str, hash: HashArg) -> CliResult<keys::ImportedPublicKey> {
    let parsed = keys::parse_public_key(&read_input(path)?).map_err(|error| format!("{error}"))?;
    x509::signature_algorithm(parsed.algorithm, signing_hash(parsed.algorithm, hash))?;
    Ok(parsed)
}

fn certificates(selection: super::Selection<'_>, command: &CertificatesCommand) -> CliResult<()> {
    match command {
        CertificatesCommand::Import {
            slot,
            certificate,
            mgmt,
        } => {
            let data = super::input::read_secret(certificate)?;
            let parsed = super::parse_certificate_input(&data)?;
            let mut session = PivSession::connect(selection)?;
            let public = match slot {
                piv::CertificateReference::Key(slot) => {
                    optional_piv(session.run_typed(|profile, exchange| {
                        piv::metadata(
                            profile,
                            MetadataReference::Key(*slot),
                            canokey::piv::Access::None,
                            exchange,
                        )
                    }))?
                    .and_then(|metadata| metadata.fields().public_key.clone())
                }
                piv::CertificateReference::Attestation => {
                    optional_piv(session.run_typed(piv::attestation_metadata))?
                        .and_then(|fields| fields.public_key)
                }
            };
            if let Some(public) = public {
                let slot_spki = public
                    .to_spki_der()
                    .map_err(|error| format!("cannot encode the slot public key: {error}"))?;
                if !keys::public_keys_equal(&slot_spki, &parsed.public_key.spki_der)? {
                    return Err("the certificate does not match the private key in the slot".into());
                }
            }
            session.confirm_certificate_change(*slot, overwrite::CertificateChange::Replace)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::write_certificate_at(
                    profile,
                    *slot,
                    SecretBytes::new(parsed.der.clone()),
                    management.access()?,
                    exchange,
                )
            })?;
            println!(
                "Certificate imported in slot {}.",
                certificate_slot_name(*slot)
            );
            Ok(())
        }
        CertificatesCommand::Export {
            slot,
            certificate,
            format,
        } => {
            let mut session = PivSession::connect(selection)?;
            let cert = session
                .run(|profile, exchange| piv::read_certificate_at(profile, *slot, exchange))?;
            let data = match format {
                EncodingArg::Pem => x509::pem_encode("CERTIFICATE", cert.der()),
                EncodingArg::Der => cert.der().to_vec(),
            };
            write_output(certificate, &data)?;
            eprintln!("Certificate written to {certificate}.");
            Ok(())
        }
        CertificatesCommand::Generate {
            slot,
            public_key,
            subject,
            valid_days,
            hash,
            mgmt,
            pin,
        } => {
            x509::parse_rfc4514(subject)?;
            let now = i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before the Unix epoch")?
                    .as_secs(),
            )
            .map_err(|_| x509::X509Error::TimeRange)?;
            let not_after = now
                .checked_add(i64::from(*valid_days) * 86400)
                .ok_or(x509::X509Error::TimeRange)?;
            x509::validity(now, not_after)?;
            let supplied_public = public_key
                .as_ref()
                .map(|path| read_signing_public_key(path, *hash))
                .transpose()?;
            let mut session = PivSession::connect(selection)?;
            let metadata = session.run(|profile, exchange| {
                piv::metadata(
                    profile,
                    MetadataReference::Key(*slot),
                    canokey::piv::Access::None,
                    exchange,
                )
            })?;
            let fields = metadata.fields();
            if fields.touch_policy == Some(piv::KnownOrUnknown::Known(TouchPolicy::Always))
                || fields.touch_policy == Some(piv::KnownOrUnknown::Known(TouchPolicy::Cached))
            {
                eprintln!("Touch your CanoKey...");
            }
            let (spki_der, algorithm) = match supplied_public {
                Some(parsed) => (parsed.spki_der, parsed.algorithm),
                None => {
                    let public = fields
                        .public_key
                        .clone()
                        .ok_or("no public key metadata for this slot; supply PUBLIC-KEY")?;
                    (
                        public
                            .to_spki_der()
                            .map_err(|error| format!("cannot encode the public key: {error}"))?,
                        public.algorithm(),
                    )
                }
            };
            validate_slot_public_key(&metadata, algorithm, &spki_der)?;
            x509::signature_algorithm(algorithm, signing_hash(algorithm, *hash))?;
            session.confirm_certificate_change(
                (*slot).into(),
                overwrite::CertificateChange::Replace,
            )?;
            let management = session.resolve_management(
                super::secret_str(&mgmt.management_key),
                super::secret_str(&pin.pin),
            )?;
            let pin = match &management.pin {
                Some(pin) => pin.clone(),
                None => session.resolve_pin(super::secret_str(&pin.pin), "Enter PIN")?,
            };
            // Each operation gets a fresh mutual authentication; a cloned
            // challenge must never be replayed (libcanokey contract).
            let der = session.run(|profile, exchange| {
                piv::generate_self_signed_certificate(
                    profile,
                    &piv::SignRequest {
                        slot: *slot,
                        algorithm,
                        spki_der: &spki_der,
                        subject,
                        hash: signing_hash(algorithm, *hash),
                        access: management.pin_and_management(pin)?,
                    },
                    now,
                    not_after,
                    exchange,
                )
            })?;
            session.run(|profile, exchange| {
                piv::write_certificate(
                    profile,
                    *slot,
                    SecretBytes::new(der),
                    management.access()?,
                    exchange,
                )
            })?;
            println!("Certificate generated in slot {}.", slot_name(*slot));
            Ok(())
        }
        CertificatesCommand::Request {
            slot,
            public_key,
            csr_output,
            subject,
            hash,
            pin,
        } => {
            x509::parse_rfc4514(subject)?;
            let parsed = read_signing_public_key(public_key, *hash)?;
            let mut output = if csr_output == "-" {
                None
            } else {
                Some(super::output::PreparedFile::new(std::path::Path::new(
                    csr_output,
                ))?)
            };
            let mut session = PivSession::connect(selection)?;
            let metadata = session.run(|profile, exchange| {
                piv::metadata(
                    profile,
                    MetadataReference::Key(*slot),
                    canokey::piv::Access::None,
                    exchange,
                )
            })?;
            if metadata.fields().touch_policy
                == Some(piv::KnownOrUnknown::Known(TouchPolicy::Always))
                || metadata.fields().touch_policy
                    == Some(piv::KnownOrUnknown::Known(TouchPolicy::Cached))
            {
                eprintln!("Touch your CanoKey...");
            }
            validate_slot_public_key(&metadata, parsed.algorithm, &parsed.spki_der)?;
            let pin = session.resolve_pin(super::secret_str(&pin.pin), "Enter PIN")?;
            let der = session.run(|profile, exchange| {
                piv::generate_csr(
                    profile,
                    &piv::SignRequest {
                        slot: *slot,
                        algorithm: parsed.algorithm,
                        spki_der: &parsed.spki_der,
                        subject,
                        hash: signing_hash(parsed.algorithm, *hash),
                        access: canokey::piv::Access::Pin(pin),
                    },
                    exchange,
                )
            })?;
            let data = x509::pem_encode("CERTIFICATE REQUEST", &der);
            match output.as_mut() {
                Some(output) => output.write(&data)?,
                None => write_output(csr_output, &data)?,
            }
            eprintln!("CSR for slot {} written to {csr_output}.", slot_name(*slot));
            Ok(())
        }
        CertificatesCommand::Delete { slot, mgmt } => {
            let mut session = PivSession::connect(selection)?;
            session.confirm_certificate_change(*slot, overwrite::CertificateChange::Delete)?;
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::delete_certificate_at(profile, *slot, management.access()?, exchange)
            })?;
            println!(
                "Certificate in slot {} deleted.",
                certificate_slot_name(*slot)
            );
            Ok(())
        }
    }
}

fn parse_name_slot(text: &str) -> Result<piv::ContainerNameReference, String> {
    match text.to_ascii_lowercase().as_str() {
        "f9" | "att" | "attestation" => Ok(piv::ContainerNameReference::Attestation),
        _ => parse_slot(text).map(piv::ContainerNameReference::Key),
    }
}

fn objects(selection: super::Selection<'_>, command: &ObjectsCommand) -> CliResult<()> {
    match command {
        ObjectsCommand::Name { slot, name, mgmt } => {
            let mut session = PivSession::connect(selection)?;
            match name {
                None => {
                    let text = session
                        .run(|profile, exchange| piv::container_name(profile, *slot, exchange))?;
                    if text.is_empty() {
                        println!("(no container name set)");
                    } else {
                        println!("{text}");
                    }
                }
                Some(name) => {
                    let management = session
                        .resolve_management(super::secret_str(&mgmt.management_key), None)?;
                    session.run(|profile, exchange| {
                        piv::set_container_name_op(
                            profile,
                            *slot,
                            name,
                            management.access()?,
                            exchange,
                        )
                    })?;
                    println!("Container name set.");
                }
            }
            Ok(())
        }
        ObjectsCommand::Export {
            object_id,
            output,
            pin,
        } => {
            let mut session = PivSession::connect(selection)?;
            let access = match &pin.pin {
                Some(pin) => {
                    canokey::piv::Access::Pin(checked_pin(&session.target.profile, pin.as_bytes())?)
                }
                None => canokey::piv::Access::None,
            };
            let data = session
                .run(|profile, exchange| piv::read_object(profile, *object_id, access, exchange))?;
            write_output(output, data.as_bytes())?;
            eprintln!("Object written to {output}.");
            Ok(())
        }
        ObjectsCommand::Import {
            object_id,
            data,
            mgmt,
        } => {
            let data = read_input(data)?;
            let mut session = PivSession::connect(selection)?;
            if let Some(reference) = piv::CertificateReference::from_object_id(*object_id) {
                session
                    .confirm_certificate_change(reference, overwrite::CertificateChange::Replace)?;
            }
            let management =
                session.resolve_management(super::secret_str(&mgmt.management_key), None)?;
            session.run(|profile, exchange| {
                piv::write_object(
                    profile,
                    *object_id,
                    SecretBytes::new(data),
                    management.access()?,
                    exchange,
                )
            })?;
            println!("Object written.");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canokey::compatibility::{DeviceObservations, PivApplicationVersion};

    #[test]
    fn identifier_commands_validate_input_before_connecting() {
        use clap::Parser;
        for (command, option, length) in [("set-chuid", "--guid", 32), ("set-ccc", "--card-id", 28)]
        {
            assert!(crate::cli::Cli::try_parse_from(["ckman", "piv", command]).is_ok());
            let valid = "AB".repeat(length / 2);
            assert!(crate::cli::Cli::try_parse_from([
                "ckman",
                "piv",
                command,
                option,
                &valid,
                "-m",
                "010203040506070801020304050607080102030405060708",
            ])
            .is_ok());
            for invalid in [
                String::new(),
                "ab".repeat(length / 2 - 1),
                "ab".repeat(length / 2 + 1),
                "z".repeat(length),
                "é".repeat(length / 2),
            ] {
                assert!(crate::cli::Cli::try_parse_from([
                    "ckman", "piv", command, option, &invalid,
                ])
                .is_err());
            }
        }
        assert_eq!(
            parse_identifier::<16>(&"aB".repeat(16)).unwrap(),
            [0xab; 16]
        );
    }

    #[test]
    fn f9_is_accepted_by_dedicated_key_and_certificate_references() {
        for spelling in ["f9", "F9", "att", "attestation"] {
            assert!(matches!(
                parse_key_reference(spelling),
                Ok(KeyReference::Attestation)
            ));
            assert_eq!(
                parse_certificate_slot(spelling).unwrap(),
                piv::CertificateReference::Attestation
            );
            assert!(parse_slot(spelling).is_err());
        }
        assert!(matches!(
            parse_key_reference("9a"),
            Ok(KeyReference::Key(Slot::Authentication))
        ));
    }

    #[test]
    fn f9_provisioning_and_certificate_commands_parse_without_enabling_private_operations() {
        use clap::Parser;
        for arguments in [
            vec!["ckman", "piv", "certificates", "import", "f9", "cert.pem"],
            vec!["ckman", "piv", "certificates", "export", "f9", "cert.pem"],
            vec!["ckman", "piv", "certificates", "delete", "f9"],
            vec![
                "ckman", "piv", "keys", "generate", "f9", "pub.pem", "-a", "ecc-p256",
            ],
            vec!["ckman", "piv", "keys", "import", "f9", "key.pem"],
            vec!["ckman", "piv", "keys", "export", "f9", "pub.pem"],
        ] {
            assert!(crate::cli::Cli::try_parse_from(arguments).is_ok());
        }
        for arguments in [
            vec!["ckman", "piv", "keys", "delete", "f9"],
            vec!["ckman", "piv", "keys", "move", "f9", "9a"],
            vec!["ckman", "piv", "keys", "move", "9a", "f9"],
            vec!["ckman", "piv", "keys", "generate-batch", "--slots", "9a,f9"],
            vec!["ckman", "piv", "sign", "f9", "message", "signature"],
            vec![
                "ckman",
                "piv",
                "certificates",
                "generate",
                "f9",
                "--subject",
                "CN=test",
            ],
            vec![
                "ckman",
                "piv",
                "certificates",
                "request",
                "f9",
                "pub.pem",
                "req.pem",
                "--subject",
                "CN=test",
            ],
        ] {
            assert!(crate::cli::Cli::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn f9_curve_and_pin_validation_follow_the_connected_firmware() {
        use canokey::compatibility::{DeviceObservations, PivApplicationVersion};
        let f9 = KeyReference::Attestation;
        for (version, applet, expected, wrong) in [
            ("3.1.2", [6, 0, 0], Algorithm::EccP256, Algorithm::EccP384),
            ("4.0.0", [6, 1, 0], Algorithm::EccP384, Algorithm::EccP256),
        ] {
            let mut obs = DeviceObservations::new(version.as_bytes().to_vec());
            obs.piv_version = Some(PivApplicationVersion(applet));
            let profile = canokey::DeviceProfile::from_observations(obs).unwrap();
            validate_key_provisioning(f9, expected).unwrap();
            check_f9_algorithm(&profile, f9, expected).unwrap();
            assert!(check_f9_algorithm(&profile, f9, wrong).is_err());
            assert_eq!(
                checked_pin(&profile, b"abc123").is_err(),
                version == "4.0.0"
            );
        }
    }

    #[test]
    fn f9_invalid_algorithm_and_private_verification_fail_before_device_access() {
        let mgmt = MgmtArgs {
            management_key: None,
        };
        let command = KeysCommand::Generate {
            slot: KeyReference::Attestation,
            public_key_output: "-".to_string(),
            algorithm: KeyAlgorithmArg::Rsa2048,
            pin_policy: None,
            touch_policy: None,
            format: EncodingArg::Pem,
            mgmt,
        };
        assert!(keys(crate::commands::Selection::test_reader(), &command)
            .unwrap_err()
            .to_string()
            .contains("only supports P-256"));
        let command = KeysCommand::Export {
            slot: KeyReference::Attestation,
            public_key_output: "-".to_string(),
            format: EncodingArg::Pem,
            verify: true,
            pin: PinArgs { pin: None },
        };
        assert!(keys(crate::commands::Selection::test_reader(), &command)
            .unwrap_err()
            .to_string()
            .contains("ordinary PIV key slots"));
    }

    #[test]
    fn invalid_attestation_root_is_rejected_before_device_access() {
        let directory = super::super::output::tests::TestDirectory::new();
        let path = directory.0.join("root.pem");
        std::fs::write(&path, b"invalid root").unwrap();
        let error = keys(
            crate::commands::Selection::test_reader(),
            &KeysCommand::VerifyAttest {
                slot: Slot::Authentication,
                ca: Some(path),
            },
        )
        .unwrap_err();
        assert!(
            error
                .downcast_ref::<piv::attestation::AttestationError>()
                .is_some(),
            "{error}"
        );
    }

    #[test]
    fn secret_destinations_are_checked_before_device_access() {
        let directory = super::super::output::tests::TestDirectory::new();
        let input = directory.0.join("input.bin");
        std::fs::write(&input, [0; 65]).unwrap();
        let input = input.to_str().unwrap();
        let output = directory.0.to_str().unwrap();
        let pin = PinArgs { pin: None };
        let selection = crate::commands::Selection::test_reader();
        let errors = [
            decrypt(selection, Slot::KeyManagement, input, output, &pin).unwrap_err(),
            derive(selection, Slot::KeyManagement, input, output, &pin).unwrap_err(),
            decapsulate(selection, Slot::KeyManagement, input, output, &pin).unwrap_err(),
            agree_sm2(
                selection,
                Slot::KeyManagement,
                input,
                input,
                output,
                Sm2RoleArg::Initiator,
                16,
                None,
                None,
                &pin,
            )
            .unwrap_err(),
            random(selection, 32, Some(output)).unwrap_err(),
        ];
        for error in errors {
            assert!(error.to_string().contains("not a regular file"), "{error}");
        }
    }

    #[test]
    fn invalid_certificate_expiry_fails_before_device_access() {
        let command = CertificatesCommand::Generate {
            slot: Slot::Authentication,
            public_key: None,
            subject: "CN=audit".to_string(),
            valid_days: u32::MAX,
            hash: HashArg::Sha256,
            mgmt: MgmtArgs {
                management_key: None,
            },
            pin: PinArgs { pin: None },
        };
        let error = certificates(crate::commands::Selection::test_reader(), &command).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<x509::X509Error>(),
            Some(x509::X509Error::TimeRange)
        ));
    }

    #[test]
    fn certificate_signing_rejects_invalid_public_keys_before_device_access() {
        let directory = super::super::output::tests::TestDirectory::new();
        let path = directory.0.join("public.der");
        let mut inputs = vec![b"invalid public key".to_vec()];
        for (algorithm, width) in [(Algorithm::X25519, 32), (Algorithm::MlKem768, 1184)] {
            inputs.push(
                PublicKey::Raw {
                    algorithm,
                    bytes: vec![0x42; width],
                }
                .to_spki_der()
                .unwrap(),
            );
        }
        for input in inputs {
            std::fs::write(&path, input).unwrap();
            let commands = [
                CertificatesCommand::Generate {
                    slot: Slot::Authentication,
                    public_key: Some(path.display().to_string()),
                    subject: "CN=audit".to_string(),
                    valid_days: 365,
                    hash: HashArg::Sha256,
                    mgmt: MgmtArgs {
                        management_key: None,
                    },
                    pin: PinArgs { pin: None },
                },
                CertificatesCommand::Request {
                    slot: Slot::Authentication,
                    public_key: path.display().to_string(),
                    csr_output: "-".to_string(),
                    subject: "CN=audit".to_string(),
                    hash: HashArg::Sha256,
                    pin: PinArgs { pin: None },
                },
            ];
            for command in commands {
                let error =
                    certificates(crate::commands::Selection::test_reader(), &command).unwrap_err();
                assert!(!error.to_string().contains("reader"), "{error}");
            }
        }
    }

    #[test]
    fn csr_output_is_prepared_before_device_access_and_preserved_on_failure() {
        use p256::pkcs8::EncodePublicKey;
        let directory = super::super::output::tests::TestDirectory::new();
        let public_path = directory.0.join("public.der");
        let public = p256::SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key()
            .to_public_key_der()
            .unwrap();
        std::fs::write(&public_path, public.as_bytes()).unwrap();
        let command = |output: &std::path::Path| CertificatesCommand::Request {
            slot: Slot::Authentication,
            public_key: public_path.display().to_string(),
            csr_output: output.display().to_string(),
            subject: "CN=audit".to_string(),
            hash: HashArg::Sha256,
            pin: PinArgs { pin: None },
        };
        for invalid in [&directory.0, &directory.0.join("missing/csr.pem")] {
            let error = certificates(crate::commands::Selection::test_reader(), &command(invalid))
                .unwrap_err();
            assert!(!error.to_string().contains("reader"), "{error}");
        }
        let existing = directory.0.join("existing.pem");
        std::fs::write(&existing, b"previous CSR").unwrap();
        for output in [&existing, &public_path] {
            let error = certificates(crate::commands::Selection::test_reader(), &command(output))
                .unwrap_err();
            // CI may have no running PC/SC service; either connection failure
            // must preserve the prepared destination and input.
            assert!(
                error
                    .downcast_ref::<ckman_transport::pcsc::PcscError>()
                    .is_some()
                    || error.to_string().contains("no such reader"),
                "{error}"
            );
            assert_eq!(std::fs::read(&existing).unwrap(), b"previous CSR");
            assert_eq!(std::fs::read(&public_path).unwrap(), public.as_bytes());
            assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 2);
        }
    }

    #[test]
    fn rsa_export_verification_rejects_noncanonical_signatures() {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::traits::PublicKeyParts;
        let public =
            include_bytes!("../../../ckman-core/tests/fixtures/rsa-export-verify-openssl-pub.der");
        let signature =
            include_bytes!("../../../ckman-core/tests/fixtures/rsa-export-verify-openssl.sig");
        let message = b"ckman RSA export verification fixture\n";
        let key = rsa::RsaPublicKey::from_public_key_der(public).unwrap();
        assert!(rsa_pkcs1v15_verify(&key, message, signature).unwrap());
        let mut overlong = vec![0];
        overlong.extend(signature);
        assert!(!rsa_pkcs1v15_verify(&key, message, &overlong).unwrap());
        let out_of_range = rsa::BigUint::from_bytes_be(signature) + key.n();
        let mut encoded = out_of_range.to_bytes_be();
        assert!(encoded.len() <= key.size());
        let mut padded = vec![0; key.size() - encoded.len()];
        padded.append(&mut encoded);
        assert!(!rsa_pkcs1v15_verify(&key, message, &padded).unwrap());
        assert!(!rsa_pkcs1v15_verify(&key, message, &signature[1..]).unwrap());
        assert!(!rsa_pkcs1v15_verify(&key, b"another message", signature).unwrap());
    }

    #[test]
    fn unsupported_rsa_import_exponent_fails_before_device_access() {
        use rsa::pkcs8::EncodePrivateKey;
        let directory = super::super::output::tests::TestDirectory::new();
        let private = rsa::RsaPrivateKey::new_with_exp(
            &mut rsa::rand_core::OsRng,
            1024,
            &rsa::BigUint::from(3u8),
        )
        .unwrap();
        let path = directory.0.join("rsa-e3.der");
        std::fs::write(&path, private.to_pkcs8_der().unwrap().as_bytes()).unwrap();
        let command = KeysCommand::Import {
            slot: KeyReference::Key(Slot::Authentication),
            private_key: path.display().to_string(),
            password: None,
            pin_policy: None,
            touch_policy: None,
            mgmt: MgmtArgs {
                management_key: None,
            },
        };
        let error = keys(crate::commands::Selection::test_reader(), &command).unwrap_err();
        assert!(error
            .to_string()
            .contains("only RSA keys with public exponent 65537"));
    }

    #[test]
    fn key_generation_rejects_invalid_output_before_device_access() {
        let directory = super::super::output::tests::TestDirectory::new();
        for output in [
            directory.0.clone(),
            directory.0.join("missing").join("key.pem"),
        ] {
            let command = KeysCommand::Generate {
                slot: KeyReference::Key(Slot::Authentication),
                public_key_output: output.display().to_string(),
                algorithm: KeyAlgorithmArg::EccP256,
                pin_policy: None,
                touch_policy: None,
                format: EncodingArg::Pem,
                mgmt: MgmtArgs {
                    management_key: None,
                },
            };
            let error = keys(crate::commands::Selection::test_reader(), &command).unwrap_err();
            assert!(!error.to_string().contains("reader"));
        }
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
    }

    #[test]
    fn batch_generation_preflights_slots_and_files_before_device_access() {
        let directory = super::super::output::tests::TestDirectory::new();
        let make_command = |slots, output_dir| KeysCommand::GenerateBatch {
            slots,
            algorithm: KeyAlgorithmArg::EccP256,
            output_dir,
            pin_policy: None,
            touch_policy: None,
            format: EncodingArg::Pem,
            mgmt: MgmtArgs {
                management_key: None,
            },
        };
        for slots in [vec![], vec![Slot::Authentication; 2]] {
            let command = make_command(slots, directory.0.display().to_string());
            let error = keys(crate::commands::Selection::test_reader(), &command).unwrap_err();
            assert!(error.to_string().contains("no duplicate slots"));
        }
        let command = make_command(
            vec![Slot::Authentication],
            directory.0.join("missing-directory").display().to_string(),
        );
        let error = keys(crate::commands::Selection::test_reader(), &command).unwrap_err();
        assert!(error.downcast_ref::<io::Error>().is_some());

        let original = directory.0.join("9a.pem");
        std::fs::write(&original, b"original public key").unwrap();
        std::fs::create_dir(directory.0.join("9c.pem")).unwrap();
        let command = make_command(
            vec![Slot::Authentication, Slot::Signature],
            directory.0.display().to_string(),
        );
        let error = keys(crate::commands::Selection::test_reader(), &command).unwrap_err();
        assert!(error.to_string().contains("output is not a regular file"));
        assert_eq!(std::fs::read(original).unwrap(), b"original public key");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn batch_outputs_reject_symlinks_to_the_same_destination() {
        let directory = super::super::output::tests::TestDirectory::new();
        let destination = directory.0.join("shared.pem");
        std::fs::write(&destination, b"original public key").unwrap();
        for file in ["9a.pem", "9c.pem"] {
            std::os::unix::fs::symlink(&destination, directory.0.join(file)).unwrap();
        }
        let error = prepare_batch_outputs(
            &[Slot::Authentication, Slot::Signature],
            directory.0.to_str().unwrap(),
            EncodingArg::Pem,
        )
        .err()
        .expect("aliased output files must be rejected");
        assert!(error.to_string().contains("resolve to the same file"));
        assert_eq!(std::fs::read(destination).unwrap(), b"original public key");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn invalid_certificate_subjects_fail_before_device_access() {
        for subject in ["CN=#0c01ff", "CN=bad\\", "CN=good,OU"] {
            let commands = [
                CertificatesCommand::Generate {
                    slot: Slot::Authentication,
                    public_key: None,
                    subject: subject.to_string(),
                    valid_days: 365,
                    hash: HashArg::Sha256,
                    mgmt: MgmtArgs {
                        management_key: None,
                    },
                    pin: PinArgs { pin: None },
                },
                CertificatesCommand::Request {
                    slot: Slot::Authentication,
                    public_key: "-".to_string(),
                    csr_output: "-".to_string(),
                    subject: subject.to_string(),
                    hash: HashArg::Sha256,
                    pin: PinArgs { pin: None },
                },
            ];
            for command in commands {
                let error =
                    certificates(crate::commands::Selection::test_reader(), &command).unwrap_err();
                // The request must not read stdin, connect or prompt for a PIN.
                assert!(error.downcast_ref::<x509::X509Error>().is_some(), "{error}");
            }
        }
    }

    #[test]
    fn signing_hash_matches_message_signing_algorithms() {
        for algorithm in [
            Algorithm::Sm2,
            Algorithm::Ed25519,
            Algorithm::Ed448,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
        ] {
            for hash in [HashArg::Sha256, HashArg::Sha384, HashArg::Sha512] {
                let selected = signing_hash(algorithm, hash);
                assert!(selected.is_none());
                assert!(x509::signature_algorithm(algorithm, selected).is_ok());
            }
        }
        for algorithm in [Algorithm::Rsa2048, Algorithm::EccP256, Algorithm::EccP384] {
            let selected = signing_hash(algorithm, HashArg::Sha256);
            assert!(selected.is_some());
            assert!(x509::signature_algorithm(algorithm, selected).is_ok());
        }
    }

    fn metadata_for_p256(point: &[u8]) -> Metadata {
        // 3.1.2 GET METADATA framing, based on ckman-core PIV transcripts.
        let mut observations = DeviceObservations::new(b"3.1.2".to_vec());
        observations.piv_version = Some(PivApplicationVersion([6, 0, 0]));
        let profile = DeviceProfile::from_observations(observations).unwrap();
        let mut response = vec![1, 1, 0x11, 4, 67, 0x86, 65];
        response.extend(point);
        response.extend([0x90, 0]);
        let mut script = [
            (vec![0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], vec![0x90, 0]),
            (vec![0, 0xf7, 0, 0x9a, 0], response),
        ]
        .into_iter();
        let metadata = piv::metadata(
            &profile,
            MetadataReference::Key(Slot::Authentication),
            piv::Access::None,
            &mut |command| {
                let (expected, response) = script.next().expect("unexpected device operation");
                assert_eq!(command, expected);
                Ok::<_, io::Error>(response)
            },
        )
        .unwrap();
        assert!(script.next().is_none());
        metadata
    }

    #[test]
    fn certificate_and_csr_reject_another_public_key_in_the_same_algorithm() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::from_slice(&[1; 32]).unwrap();
        let point = secret.public_key().to_encoded_point(false);
        let metadata = metadata_for_p256(point.as_bytes());
        let public = metadata.fields().public_key.as_ref().unwrap();
        let spki = public.to_spki_der().unwrap();
        assert!(validate_slot_public_key(&metadata, Algorithm::EccP256, &spki).is_ok());
        // A certificate/CSR may legally carry the same EC point compressed.
        let key = p256::PublicKey::from_sec1_bytes(point.as_bytes()).unwrap();
        let compressed = key.to_encoded_point(true);
        // SPKI for P-256: named curve AlgorithmIdentifier, then the SEC1 point.
        let mut compressed_spki = vec![
            0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0,
        ];
        compressed_spki.extend_from_slice(compressed.as_bytes());
        assert!(validate_slot_public_key(&metadata, Algorithm::EccP256, &compressed_spki).is_ok());
        let other = p256::SecretKey::from_slice(&[2; 32]).unwrap();
        let other = PublicKey::Ec {
            algorithm: Algorithm::EccP256,
            point: other
                .public_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        assert!(validate_slot_public_key(
            &metadata,
            Algorithm::EccP256,
            &other.to_spki_der().unwrap()
        )
        .is_err());
    }

    #[test]
    fn legacy_key_metadata_unavailability_is_not_an_empty_slot() {
        let mut observations = DeviceObservations::new(b"1.6.2".to_vec());
        observations.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        let legacy = DeviceProfile::from_observations(observations).unwrap();
        let result = piv::metadata(
            &legacy,
            MetadataReference::Key(Slot::Authentication),
            piv::Access::None,
            &mut |_| -> io::Result<Vec<u8>> { panic!("legacy metadata must fail before any APDU") },
        );
        assert!(matches!(
            &result,
            Err(PivError::Drive(DriveError::Protocol(error)))
                if error.kind == ErrorKind::UnsupportedFeature
        ));
        let metadata = optional_piv(result).unwrap();
        assert_eq!(
            slot_key_type(&legacy, metadata.as_ref()),
            "unknown (key metadata unavailable)"
        );

        // Firmware 3.1.2 explicitly reporting 6A88 does establish absence.
        let mut observations = DeviceObservations::new(b"3.1.2".to_vec());
        observations.piv_version = Some(PivApplicationVersion([6, 0, 0]));
        let modern = DeviceProfile::from_observations(observations).unwrap();
        let mut script = [
            (vec![0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], vec![0x90, 0]),
            (vec![0, 0xf7, 0, 0x9a, 0], vec![0x6a, 0x88]),
        ]
        .into_iter();
        let result = piv::metadata(
            &modern,
            MetadataReference::Key(Slot::Authentication),
            piv::Access::None,
            &mut |command| {
                let (expected, response) = script.next().expect("unexpected APDU");
                assert_eq!(command, expected);
                Ok::<_, io::Error>(response)
            },
        );
        assert!(script.next().is_none());
        let metadata = optional_piv(result).unwrap();
        assert_eq!(slot_key_type(&modern, metadata.as_ref()), "EMPTY");
        // A failed SELECT cannot establish that a slot is empty.
        for response in [vec![0x6a, 0x82], vec![0x6d, 0]] {
            let result = piv::metadata(
                &modern,
                MetadataReference::Key(Slot::Authentication),
                piv::Access::None,
                &mut |command| {
                    assert_eq!(command, &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8]);
                    Ok::<_, io::Error>(response.clone())
                },
            );
            assert!(optional_piv(result).is_err());
        }

        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let public = p256::SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key()
            .to_encoded_point(false);
        let metadata = metadata_for_p256(public.as_bytes());
        assert_eq!(slot_key_type(&modern, Some(&metadata)), "ECCP256");
    }

    #[test]
    fn optional_records_preserve_real_failures() {
        for kind in [ErrorKind::NotFound, ErrorKind::UnsupportedFeature] {
            let result: Result<(), _> = Err(PivError::Drive(DriveError::Protocol(
                canokey::Error::new(kind),
            )));
            assert!(optional_piv(result).unwrap().is_none());
        }
        for kind in [
            ErrorKind::InvalidResponse,
            ErrorKind::SecurityStatusNotSatisfied,
            ErrorKind::CapabilityUnknown,
        ] {
            let result: Result<(), _> = Err(PivError::Drive(DriveError::Protocol(
                canokey::Error::new(kind),
            )));
            assert!(optional_piv(result).is_err());
        }
        let result: Result<(), _> = Err(PivError::Drive(DriveError::Transport(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "disconnected",
        ))));
        assert!(optional_piv(result).is_err());
    }

    #[test]
    fn pin_reset_rejects_derived_management_keys() {
        assert!(validate_pin_reset(&piv::PivmanData::default()).is_ok());
        let derived = piv::PivmanData {
            salt: Some(vec![1; 16]),
            ..Default::default()
        };
        assert!(validate_pin_reset(&derived).is_err());
    }

    #[test]
    fn export_verification_is_honest_about_supported_algorithms() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let signing = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let point = signing.verifying_key().to_encoded_point(false);
        let public = PublicKey::Ec {
            algorithm: Algorithm::EccP256,
            point: point.as_bytes().to_vec(),
        };
        let digest = x509::HashAlgorithm::Sha256.hash(b"test");
        let signature: p256::ecdsa::Signature = signing.sign_prehash(&digest).unwrap();
        assert!(require_export_verification(public.algorithm()).is_ok());
        assert!(verify_signature(
            &public,
            b"test",
            signature.to_der().as_bytes()
        ));
        assert!(!verify_signature(
            &public,
            b"another message",
            signature.to_der().as_bytes()
        ));
        for algorithm in [
            Algorithm::Ed25519,
            Algorithm::EccP521,
            Algorithm::Secp256k1,
            Algorithm::Sm2,
            Algorithm::MlDsa65,
        ] {
            assert!(require_export_verification(algorithm)
                .unwrap_err()
                .to_string()
                .contains("supported only"));
        }
    }
}
