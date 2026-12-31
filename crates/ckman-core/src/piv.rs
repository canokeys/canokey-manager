//! Typed wrappers around `canokey::piv` operations, plus the pivman
//! management-key model (PIN-derived keys and PIN-protected on-device key
//! storage) and host-side certificate/CSR generation whose private-key
//! signature runs on the device.
//!
//! Operations select the PIV applet and apply the supplied access credentials.
//! The firmware determines whether re-selection clears existing grants.
//! PINs/PUKs are 6-8 byte credentials enforced by [`Pin`]/[`Puk`]; the
//! management key is 24 bytes of 3DES or AES-192.
//!
//! The pivman metadata lives in two PIV objects: ADMIN DATA (5FFF00) carries
//! the protection flags and the derivation salt, PRINTED (5FC109) stores the
//! PIN-protected management key itself.

/// Host-side CanoKey PIV attestation chain and device-binding policy.
pub mod attestation;

use crate::{execute, DriveError, Exchange};
use canokey::piv::{self, SelectionInfo};
use canokey::tlv::{Tag, TlvReader, TlvWriter};
use canokey::{DeviceProfile, Error, ErrorKind, OperationOptions, Phase, SecretBytes};
use zeroize::Zeroizing;

pub use crate::x509::HashAlgorithm;
pub use canokey::piv::{sign_streaming, ContainerName, ContainerNameReference, StreamingSignInput};
pub use canokey::piv::{
    Access, Algorithm, AttestationKeyParameters, Certificate, KeyOrigin, KeyParameters,
    KnownOrUnknown, ManagementAuthentication, ManagementKey, ManagementKeyAlgorithm,
    ManagementTouchPolicy, Metadata, MetadataReference, MutationResult, ObjectId, Pin, PinPolicy,
    PinStatus, PrivateKeyMaterial, PublicKey, Puk, RetiredSlot, SignInput, Signature, Slot,
    TouchPolicy,
};
pub use canokey::piv::{BatchItem, BatchRequest, Sm2Agreement, Sm2AgreementInput, Sm2Role};

/// Stage at which a management-key replacement failed. The key may already
/// have changed, including when the replacement command lost its response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagementKeyUpdateStage {
    /// Replacing the card's active management key.
    ReplaceKey,
    /// Updating ADMIN DATA after the replacement.
    UpdateMetadata,
    /// Updating the PIN-protected PRINTED object.
    StoreProtectedKey,
    /// Completing and verifying PUK blocking.
    ProtectPuk,
}

/// Failure preparing or driving a PIV operation.
#[derive(Debug, thiserror::Error)]
pub enum PivError<E> {
    /// Transport or protocol failure while driving the operation.
    #[error(transparent)]
    Drive(#[from] DriveError<E>),
    /// The host CSPRNG failed before any I/O; nothing was sent to the card.
    #[error("failed to generate randomness: {0}")]
    Random(#[from] getrandom::Error),
    /// A replacement was attempted; callers must retain their recovery key.
    #[error("management key replacement may have committed; failed at {stage:?}: {source}")]
    ManagementKeyUpdate {
        /// Last attempted stage; no rollback or retry was performed.
        stage: ManagementKeyUpdateStage,
        /// Underlying error, without key bytes.
        source: DriveError<E>,
    },
    /// Host-side X.509 building failed.
    #[error(transparent)]
    X509(#[from] crate::x509::X509Error),
    /// Host-side attestation trust or device-binding checks failed.
    #[error(transparent)]
    Attestation(#[from] attestation::AttestationError),
    /// Host-side key-file parsing failed.
    #[error(transparent)]
    Key(#[from] crate::keys::KeyError),
}

impl<E> PivError<E> {
    pub(crate) fn protocol(kind: ErrorKind) -> Self {
        Self::Drive(DriveError::Protocol(Error::new(kind)))
    }
}

fn run<T, E>(
    operation: Result<canokey::Operation<T>, Error>,
    exchange: &mut Exchange<'_, E>,
) -> Result<T, PivError<E>> {
    Ok(execute(operation.map_err(DriveError::from)?, exchange)?)
}

fn options() -> OperationOptions {
    OperationOptions::default()
}

/// The factory-default management key bytes, documented for the user after a
/// reset. The wire algorithm is the card's: 3DES on firmware through 3.0.3,
/// AES-192 on 3.1.x and 4.0.x. It is never submitted implicitly.
pub const DEFAULT_MANAGEMENT_KEY: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];

/// The default management key typed for the card's management algorithm
/// (3DES on firmware through 3.0.3, AES-192 on 3.1.x and 4.0.x).
pub fn default_management_key(algorithm: ManagementKeyAlgorithm) -> ManagementKey {
    ManagementKey::from_bytes(algorithm, &DEFAULT_MANAGEMENT_KEY)
        .expect("the default management key is 24 bytes")
}

/// Generate a fresh random management key for the algorithm.
pub fn random_management_key(
    algorithm: ManagementKeyAlgorithm,
) -> Result<ManagementKey, getrandom::Error> {
    let mut bytes = Zeroizing::new([0; 24]);
    getrandom::fill(&mut bytes[..])?;
    ManagementKey::from_bytes(algorithm, &bytes[..]).map_err(|_| getrandom::Error::new_custom(0))
}

/// Mutual management authentication with a fresh CSPRNG challenge; prefer
/// this over [`external_auth`] so the card is authenticated too.
pub fn mutual_auth(key: ManagementKey) -> Result<ManagementAuthentication, getrandom::Error> {
    let mut challenge = Zeroizing::new(vec![0; key.algorithm().block_len()]);
    getrandom::fill(&mut challenge[..])?;
    ManagementAuthentication::mutual(key, &challenge[..])
        .map_err(|_| getrandom::Error::new_custom(0))
}

/// External management authentication; does not authenticate the card.
pub fn external_auth(key: ManagementKey) -> ManagementAuthentication {
    ManagementAuthentication::external(key)
}

// --- PIN/PUK -------------------------------------------------------------

/// Empty-VERIFY status query: verified flag and remaining retries.
pub fn pin_status<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<PinStatus, PivError<E>> {
    run(piv::get_pin_status(profile, options()), exchange)
}

/// Verify the PIN explicitly; no persistent authorization token results.
pub fn verify_pin<E>(
    profile: &DeviceProfile,
    pin: Pin,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::verify_pin(profile, pin, options()), exchange)
}

/// Clear PIN verification state on the card.
pub fn logout<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::logout(profile, options()), exchange)
}

/// Change the user PIN. Use [`change_pin_synced`] to keep a PIN-derived
/// management key working afterwards.
pub fn change_pin<E>(
    profile: &DeviceProfile,
    old: Pin,
    new: Pin,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::change_pin(profile, old, new, options()), exchange)?;
    Ok(())
}

/// Change the PUK.
pub fn change_puk<E>(
    profile: &DeviceProfile,
    old: Puk,
    new: Puk,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::change_puk(profile, old, new, options()), exchange)?;
    Ok(())
}

/// Unblock and replace the PIN using the PUK.
pub fn unblock_pin<E>(
    profile: &DeviceProfile,
    puk: Puk,
    new_pin: Pin,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::unblock_pin(profile, puk, new_pin, options()), exchange)?;
    Ok(())
}

/// Set PIN/PUK retry limits, resetting both to the firmware defaults
/// (123456 / 12345678). Firmware limits each to 1..=15. Requires management
/// and PIN access; the caller's PIN must be the current one.
pub fn set_retries<E>(
    profile: &DeviceProfile,
    pin_retries: u8,
    puk_retries: u8,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::reset_pin_puk_retries(profile, pin_retries, puk_retries, access, options()),
        exchange,
    )?;
    Ok(())
}

// --- Management key --------------------------------------------------------

/// Recover the PIN-protected management key stored in PRINTED: requires
/// PIN access and ADMIN DATA
/// claiming both PIN protection and a blocked PUK. Returns the verified
/// 24-byte key.
pub fn pin_managed_key<E>(
    profile: &DeviceProfile,
    pin: Pin,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    run(
        piv::protection::pin_managed(profile, None, piv::Access::Pin(pin), options()),
        exchange,
    )
}

/// Finish explicitly requested PIN protection before recovering the stored key.
/// Authenticates the stored management key before blocking any remaining PUK
/// retries. Ordinary key resolution must use [`pin_managed_key`] instead.
pub fn complete_pin_managed_key<E>(
    profile: &DeviceProfile,
    pin: Pin,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    let replacement = random_puk_replacement()?;
    run(
        piv::protection::pin_managed(profile, Some(replacement), piv::Access::Pin(pin), options()),
        exchange,
    )
}

fn random_puk_replacement() -> Result<SecretBytes, getrandom::Error> {
    // The SDK maps eight random bytes to the PIV eight-digit PUK format.
    let mut bytes = Zeroizing::new([0; 8]);
    getrandom::fill(bytes.as_mut())?;
    Ok(SecretBytes::new(bytes.to_vec()))
}

/// Perform one standalone management-key authentication (selects PIV first).
pub fn authenticate<E>(
    profile: &DeviceProfile,
    auth: ManagementAuthentication,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::authenticate_management_key(profile, auth, true, options()),
        exchange,
    )
}

/// Replace the management key, without touching pivman metadata. Use
/// [`set_management_key_synced`] to keep ADMIN DATA / PRINTED in sync.
pub fn set_management_key<E>(
    profile: &DeviceProfile,
    key: ManagementKey,
    touch: ManagementTouchPolicy,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::set_management_key(profile, key, touch, false, access, options()),
        exchange,
    )?;
    Ok(())
}

// --- Objects and certificates ----------------------------------------------

/// Replace the CHUID (5FC102) with an unsigned, non-federal identifier.
/// Uses the interoperable FASC-N and 2030-01-01 expiry used by ykman;
/// `guid` is the 16-byte cardholder identifier, without UUID text encoding.
pub fn set_chuid<E>(
    profile: &DeviceProfile,
    guid: [u8; 16],
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    // SP 800-73 CHUID: FASC-N, GUID, expiration date, empty signature/LRC.
    let mut value = vec![
        0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73, 0x9d, 0x83, 0x68,
        0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xc8, 0x42, 0x10, 0xc3, 0xeb, 0x34, 0x10,
    ];
    value.extend(guid);
    value.extend(b"\x35\x0820300101\x3e\0\xfe\0");
    write_object(
        profile,
        ObjectId::from_bytes(&[0x5f, 0xc1, 0x02]).map_err(DriveError::from)?,
        SecretBytes::new(value),
        access,
        exchange,
    )
}

/// Replace the CCC (5FC107) with the standard PIV capability container.
/// `card_id` supplies the 14-byte identifier after the GSC-RID/manufacturer/
/// card-type prefix A000000116FF02, matching ykman's generated CCC format.
pub fn set_ccc<E>(
    profile: &DeviceProfile,
    card_id: [u8; 14],
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    let mut value = vec![0xf0, 0x15, 0xa0, 0, 0, 1, 0x16, 0xff, 2];
    value.extend(card_id);
    value.extend([
        0xf1, 1, 0x21, 0xf2, 1, 0x21, 0xf3, 0, 0xf4, 1, 0, 0xf5, 1, 0x10, 0xf6, 0, 0xf7, 0, 0xfa,
        0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0,
    ]);
    write_object(
        profile,
        ObjectId::from_bytes(&[0x5f, 0xc1, 0x07]).map_err(DriveError::from)?,
        SecretBytes::new(value),
        access,
        exchange,
    )
}

/// Read a PIV object (the value inside its 53 container).
pub fn read_object<E>(
    profile: &DeviceProfile,
    id: ObjectId,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    run(piv::read_object(profile, id, access, options()), exchange)
}

/// Write a PIV object value (without the outer 53 container); requires
/// management access.
pub fn write_object<E>(
    profile: &DeviceProfile,
    id: ObjectId,
    data: SecretBytes,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::write_object(profile, id, data, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Certificate-container reference, separate from ordinary private-key slots.
/// F9 supports certificate storage without becoming a general signing slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateReference {
    /// A certificate associated with an ordinary PIV key slot.
    Key(Slot),
    /// The F9 attestation signer certificate in object 5FFF01 (3.1.x or 4.0.x).
    Attestation,
}

impl From<Slot> for CertificateReference {
    fn from(slot: Slot) -> Self {
        Self::Key(slot)
    }
}

impl CertificateReference {
    /// Map this reference to its certificate object's BER identifier.
    pub fn object_id(self) -> ObjectId {
        match self {
            Self::Key(slot) => ObjectId::certificate(slot),
            Self::Attestation => {
                ObjectId::from_bytes(&[0x5f, 0xff, 1]).expect("fixed PIV object ID")
            }
        }
    }

    /// Recognize an ordinary or F9 certificate object, without inferring support.
    /// Other objects are returned as None, including private-key references.
    pub fn from_object_id(id: ObjectId) -> Option<Self> {
        if id == Self::Attestation.object_id() {
            return Some(Self::Attestation);
        }
        [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
        ]
        .into_iter()
        .chain(
            (1..=20).map(|index| {
                Slot::Retired(RetiredSlot::new(index).expect("fixed retired slot range"))
            }),
        )
        .find(|slot| ObjectId::certificate(*slot) == id)
        .map(Self::Key)
    }

    fn check<E>(self, profile: &DeviceProfile) -> Result<(), PivError<E>> {
        if self == Self::Attestation {
            profile
                .capability(canokey::compatibility::Capability::Attestation)
                .require()
                .map_err(DriveError::from)?;
        }
        Ok(())
    }
}

/// Read the raw certificate object, preserving malformed inner certificate data.
/// Used to inspect existing content before replacement; only a typed NotFound
/// proves absence. F9 is gated to supported attestation firmware before I/O.
pub fn read_certificate_object<E>(
    profile: &DeviceProfile,
    reference: CertificateReference,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    reference.check(profile)?;
    read_object(profile, reference.object_id(), Access::None, exchange)
}

/// Read and unwrap an ordinary or F9 certificate, without validating X.509 trust.
/// F9 is gated before I/O and uses its dedicated library operation.
pub fn read_certificate_at<E>(
    profile: &DeviceProfile,
    reference: CertificateReference,
    exchange: &mut Exchange<'_, E>,
) -> Result<Certificate, PivError<E>> {
    match reference {
        CertificateReference::Key(slot) => read_certificate(profile, slot, Access::None, exchange),
        CertificateReference::Attestation => attestation_certificate(profile, exchange),
    }
}

/// Store a nonempty certificate in an ordinary or F9 container, retaining its key.
/// Requires explicit management access. F9 uses the standard 70/71=00/FE
/// container with the library's bounded, authenticated object-write operation;
/// firmware support and input limits are checked before I/O. No X.509 trust or
/// public-key matching is inferred; caller-side overwrite consent is required.
pub fn write_certificate_at<E>(
    profile: &DeviceProfile,
    reference: CertificateReference,
    der: SecretBytes,
    access: Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    reference.check(profile)?;
    if let CertificateReference::Key(slot) = reference {
        return write_certificate(profile, slot, der, access, exchange);
    }
    if der.is_empty() {
        return Err(PivError::protocol(ErrorKind::InvalidArgument));
    }
    let mut writer = TlvWriter::new(options().limits.max_input_bytes);
    for (tag, value) in [(0x70, der.as_bytes()), (0x71, &[0][..]), (0xfe, &[][..])] {
        writer
            .push(Tag::from_bytes(&[tag]).map_err(DriveError::from)?, value)
            .map_err(DriveError::from)?;
    }
    write_object(
        profile,
        reference.object_id(),
        writer.into_bytes(),
        access,
        exchange,
    )
}

/// Delete an ordinary or F9 certificate without deleting its key.
/// Requires evidenced certificate-deletion support and explicit management
/// access. The library writes the empty object container without retries;
/// callers must obtain confirmation before deleting existing content.
pub fn delete_certificate_at<E>(
    profile: &DeviceProfile,
    reference: CertificateReference,
    access: Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    reference.check(profile)?;
    match reference {
        CertificateReference::Key(slot) => delete_certificate(profile, slot, access, exchange),
        CertificateReference::Attestation => {
            profile
                .capability(canokey::compatibility::Capability::CertificateDeletion)
                .require()
                .map_err(DriveError::from)?;
            write_object(
                profile,
                reference.object_id(),
                SecretBytes::default(),
                access,
                exchange,
            )
        }
    }
}

/// Read and unwrap a certificate (gzip handled by libcanokey); no X.509
/// validation is performed.
pub fn read_certificate<E>(
    profile: &DeviceProfile,
    slot: Slot,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<Certificate, PivError<E>> {
    run(
        piv::read_certificate(profile, slot, access, options()),
        exchange,
    )
}

/// Store an uncompressed certificate payload.
pub fn write_certificate<E>(
    profile: &DeviceProfile,
    slot: Slot,
    der: SecretBytes,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::write_certificate(profile, slot, der, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Delete a certificate, retaining its key (requires 3.1.0 certificate
/// deletion support).
pub fn delete_certificate<E>(
    profile: &DeviceProfile,
    slot: Slot,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::delete_certificate(profile, slot, access, options()),
        exchange,
    )?;
    Ok(())
}

// --- Keys ------------------------------------------------------------------

/// Read one key/PIN/PUK/management metadata record.
pub fn metadata<E>(
    profile: &DeviceProfile,
    reference: MetadataReference,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<Metadata, PivError<E>> {
    run(
        piv::get_metadata(profile, reference, access, options()),
        exchange,
    )
}

/// Generate a key pair on-device; returns the public key (SPKI-encodable).
pub fn generate_key<E>(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<PublicKey, PivError<E>> {
    run(
        piv::generate_key(profile, parameters, access, options()),
        exchange,
    )
}

/// Import caller-owned private key material.
pub fn import_key<E>(
    profile: &DeviceProfile,
    parameters: KeyParameters,
    material: PrivateKeyMaterial,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::import_key(profile, parameters, material, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Delete a key (certificate and name handling per firmware); capability-gated.
pub fn delete_key<E>(
    profile: &DeviceProfile,
    slot: Slot,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(piv::delete_key(profile, slot, access, options()), exchange)?;
    Ok(())
}

/// Move a key to an empty slot; capability-gated.
pub fn move_key<E>(
    profile: &DeviceProfile,
    source: Slot,
    target: Slot,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::move_key(profile, source, target, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Request a device-generated attestation certificate (opaque DER).
pub fn attest<E>(
    profile: &DeviceProfile,
    slot: Slot,
    exchange: &mut Exchange<'_, E>,
) -> Result<Vec<u8>, PivError<E>> {
    Ok(run(piv::attest(profile, slot, true, options()), exchange)?
        .as_bytes()
        .to_vec())
}

/// Generate the firmware-selected F9 signer (P-256 or P-384) with explicit management access.
/// The old key is replaced, certificates remain, and failures are never retried.
/// Callers must obtain overwrite consent before invoking this operation.
pub fn generate_attestation_key<E>(
    profile: &DeviceProfile,
    parameters: AttestationKeyParameters,
    access: Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<PublicKey, PivError<E>> {
    run(
        piv::generate_attestation_key(profile, parameters, access, options()),
        exchange,
    )
}

/// Import firmware-matched P-256 or P-384 material into F9 with explicit management access.
/// Owned material is wiped by the library. Certificates remain; callers must
/// obtain overwrite consent. Unsupported firmware/material fails before I/O.
pub fn import_attestation_key<E>(
    profile: &DeviceProfile,
    parameters: AttestationKeyParameters,
    material: PrivateKeyMaterial,
    access: Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    run(
        piv::import_attestation_key(profile, parameters, material, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Read F9 signer metadata separately from ordinary private-operation slots.
/// Unsupported firmware fails before I/O; absent keys remain NotFound.
pub fn attestation_metadata<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<canokey::piv::MetadataFields, PivError<E>> {
    run(piv::read_attestation_metadata(profile, options()), exchange)
}

/// Read and unwrap the F9 certificate (5FFF01), without inferring trust.
/// Key and certificate presence are independent; malformed containers fail.
pub fn attestation_certificate<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<Certificate, PivError<E>> {
    run(
        piv::read_attestation_certificate(profile, options()),
        exchange,
    )
}

/// Collect fresh attestation evidence and verify it against an independent root.
/// The caller must retain one exclusive connection, including the probe that
/// observed `profile`'s serial, for the entire operation. No authentication,
/// mutation, target-key private operation or retries are performed. `root` is
/// DER and `now_unix` is current UTC Unix time; see [`attestation::verify`].
/// Missing evidence, unsupported firmware and all chain/binding failures fail.
pub fn verify_attestation<E>(
    profile: &DeviceProfile,
    slot: Slot,
    root: &[u8],
    now_unix: u64,
    exchange: &mut Exchange<'_, E>,
) -> Result<attestation::VerifiedAttestation, PivError<E>> {
    profile
        .capability(canokey::compatibility::Capability::Attestation)
        .require()
        .map_err(DriveError::from)?;
    let serial = profile
        .info()
        .serial()
        .and_then(|serial| serial.try_into().ok())
        .ok_or(attestation::AttestationError::Binding(
            "device serial unavailable",
        ))?;
    let target = metadata(
        profile,
        MetadataReference::Key(slot),
        Access::None,
        exchange,
    )?;
    let certificate = attest(profile, slot, exchange)?;
    let issuer = attestation_certificate(profile, exchange)?;
    let signer = attestation_metadata(profile, exchange)?;
    Ok(attestation::verify(
        attestation::Evidence {
            certificate: &certificate,
            issuer: issuer.der(),
            slot,
            serial,
            target: target.fields(),
            signer: &signer,
        },
        root,
        now_unix,
    )?)
}

/// Read a slot's UTF-16 container name (3.1+; empty when unset).
pub fn container_name<E>(
    profile: &DeviceProfile,
    slot: ContainerNameReference,
    exchange: &mut Exchange<'_, E>,
) -> Result<String, PivError<E>> {
    Ok(run(
        piv::read_container_name(profile, slot, piv::Access::None, options()),
        exchange,
    )?
    .text())
}

/// Set (or clear, with an empty name) a slot's container name; requires
/// management access.
pub fn set_container_name_op<E>(
    profile: &DeviceProfile,
    slot: ContainerNameReference,
    name: &str,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    let name = ContainerName::from_text(name).map_err(DriveError::from)?;
    run(
        piv::set_container_name(profile, slot, name, access, options()),
        exchange,
    )?;
    Ok(())
}

/// Select PIV without further commands (raw selection data).
pub fn select<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<SelectionInfo, PivError<E>> {
    run(piv::select(profile, options()), exchange)
}

// Legacy GENERAL AUTHENTICATE cannot be chained. A 4096-bit RSA block
// plus TLVs and extended Lc/Le needs 531 bytes. Keep modern chaining.
fn private_options(profile: &DeviceProfile, input_len: usize) -> OperationOptions {
    let mut opts = options();
    // At the short Lc boundary the 7C and 81 TLVs each take three
    // header bytes, plus two bytes for the empty 82 field. Enabling
    // extended encoding for smaller inputs also changes their Le.
    if input_len > 255 - 8 && profile.piv_general_authenticate_requires_unchained_apdu() {
        opts.exchange.allow_extended = true;
        opts.exchange.max_command_bytes = 1024;
    }
    opts
}

fn sign_options(profile: &DeviceProfile, input: &SignInput) -> OperationOptions {
    match input {
        SignInput::RsaEncodedBlock(bytes) | SignInput::Message(bytes) => {
            private_options(profile, bytes.as_bytes().len())
        }
        SignInput::Digest(_) => options(),
    }
}

/// Sign one explicitly prepared input; hashing/padding is the caller's job
/// (see [`sign_message`] for the certificate-oriented form).
pub fn sign<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    input: SignInput,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<Signature, PivError<E>> {
    let opts = sign_options(profile, &input);
    run(
        piv::sign(profile, slot, algorithm, input, access, opts),
        exchange,
    )
}

/// Perform the raw RSA private operation on a modulus-sized ciphertext block,
/// returning the raw modulus-sized plaintext block (zeroized). Unpadding is
/// the caller's job; libcanokey implements no padding-oracle policy.
pub fn decrypt<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    ciphertext: SecretBytes,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    let opts = private_options(profile, ciphertext.as_bytes().len());
    run(
        piv::decrypt(profile, slot, algorithm, ciphertext, access, opts),
        exchange,
    )
}

/// Derive a raw ECDH, X25519 or X448 shared secret (no KDF). The peer encoding is
/// validated against the algorithm before any I/O.
pub fn derive<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    peer: Vec<u8>,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    run(
        piv::derive(profile, slot, algorithm, peer, access, options()),
        exchange,
    )
}

/// Decapsulate an ML-KEM-768 ciphertext (exactly 1088 bytes) with the slot's
/// key, returning the 32-byte shared secret (zeroized). Implicit rejection
/// means a successful call does not authenticate the ciphertext's sender.
pub fn decapsulate<E>(
    profile: &DeviceProfile,
    slot: Slot,
    ciphertext: SecretBytes,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    decapsulate_with_algorithm(
        profile,
        slot,
        Algorithm::MlKem768,
        ciphertext,
        access,
        exchange,
    )
}

/// Decapsulate an ML-KEM ciphertext using the slot's algorithm and return a
/// zeroized 32-byte shared secret. See [`decapsulate`] for implicit rejection.
pub fn decapsulate_with_algorithm<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    ciphertext: SecretBytes,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    run(
        piv::decapsulate_with_algorithm(profile, slot, algorithm, ciphertext, access, options()),
        exchange,
    )
}

/// Agree an SM2 session key from pre-exchanged peer static/ephemeral keys;
/// the firmware runs the SM2 KDF. The initiator role rejects PIN-always keys
/// before generating the ephemeral key (see libcanokey's notes).
pub fn agree_sm2<E>(
    profile: &DeviceProfile,
    slot: Slot,
    input: Sm2AgreementInput,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<Sm2Agreement, PivError<E>> {
    run(
        piv::agree_sm2(profile, slot, input, access, options()),
        exchange,
    )
}

/// Read `length` bytes from the device RNG. SELECTs PIV, then issues the
/// version-gated RNG commands; PIV application versions below 6 fail with
/// `ErrorKind::UnsupportedFeature` after the version read.
pub fn random<E>(
    profile: &DeviceProfile,
    length: usize,
    exchange: &mut Exchange<'_, E>,
) -> Result<SecretBytes, PivError<E>> {
    select(profile, exchange)?;
    run(piv::random_selected(length, options()), exchange)
}

/// Failure during a batch of key generations or its progress callback.
#[derive(Debug, thiserror::Error)]
pub enum GenerateKeysError<E, C> {
    /// Card, transport, or preflight failure. Completed callbacks stay committed.
    #[error(transparent)]
    Operation(#[from] PivError<E>),
    /// The callback failed; no further card commands were sent.
    #[error("key generation callback failed: {0}")]
    Callback(C),
}

/// Validate that a generation batch targets at least one distinct slot.
/// Duplicate targets would replace the same private key more than once.
pub fn validate_generation_slots(slots: &[Slot]) -> Result<(), Error> {
    if slots.is_empty()
        || slots
            .iter()
            .enumerate()
            .any(|(index, slot)| slots[..index].contains(slot))
    {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    Ok(())
}

/// Generate one key pair per distinct slot in a single batched operation: one SELECT,
/// one explicit management authentication, then one GENERATE per slot.
/// `progress` is called with the number of completed keys after each one
/// finishes. A failure stops the batch (no rollback); the error retains its
/// typed kind, and keys completed before it stay on the card.
pub fn generate_keys<E>(
    profile: &DeviceProfile,
    slots: Vec<KeyParameters>,
    management: ManagementAuthentication,
    exchange: &mut Exchange<'_, E>,
    progress: &mut dyn FnMut(usize),
) -> Result<Vec<PublicKey>, PivError<E>> {
    match generate_keys_with_progress(profile, slots, management, exchange, &mut |done, _| {
        progress(done);
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(keys) => Ok(keys),
        Err(GenerateKeysError::Operation(error)) => Err(error),
        Err(GenerateKeysError::Callback(never)) => match never {},
    }
}

/// Generate distinct slot keys, calling `progress` with each public key before
/// sending any command for the next slot. The count is one-based. A callback
/// error aborts immediately; generated keys and completed callbacks are retained.
/// This lets callers save public keys even if a later generation fails.
pub fn generate_keys_with_progress<E, C>(
    profile: &DeviceProfile,
    slots: Vec<KeyParameters>,
    management: ManagementAuthentication,
    exchange: &mut Exchange<'_, E>,
    progress: &mut dyn FnMut(usize, &PublicKey) -> Result<(), C>,
) -> Result<Vec<PublicKey>, GenerateKeysError<E, C>> {
    validate_generation_slots(
        &slots
            .iter()
            .map(|parameters| parameters.slot)
            .collect::<Vec<_>>(),
    )
    .map_err(DriveError::from)
    .map_err(PivError::from)?;
    let total = slots.len();
    let mut requests = Vec::with_capacity(total + 1);
    requests.push(BatchRequest::AuthenticateManagement(management));
    requests.extend(slots.into_iter().map(BatchRequest::GenerateKey));
    let mut operation = piv::batch(profile, requests, options())
        .map_err(DriveError::from)
        .map_err(PivError::from)?;
    let mut step = operation
        .start()
        .map_err(DriveError::from)
        .map_err(PivError::from)?;
    let mut reported = 0;
    while step == canokey::Step::Exchange {
        let command = operation
            .command()
            .map_err(DriveError::from)
            .map_err(PivError::from)?;
        let response = exchange(command.as_bytes())
            .map_err(DriveError::Transport)
            .map_err(PivError::from)?;
        step = operation
            .advance(&response)
            .map_err(DriveError::from)
            .map_err(PivError::from)?;
        if let Some(done) = piv::batch_progress(&operation) {
            // The first item is the management authentication.
            for item in done.items().iter().skip(reported + 1) {
                let BatchItem::PublicKey(public) = item else {
                    return Err(PivError::protocol(ErrorKind::InvalidResponse).into());
                };
                reported += 1;
                progress(reported, public).map_err(GenerateKeysError::Callback)?;
            }
        }
    }
    let results = operation
        .take_result()
        .map_err(DriveError::from)
        .map_err(PivError::from)?;
    let keys: Vec<PublicKey> = results
        .into_items()
        .into_iter()
        .filter_map(|item| match item {
            BatchItem::PublicKey(key) => Some(key),
            _ => None,
        })
        .collect();
    if keys.len() != total {
        return Err(PivError::protocol(ErrorKind::InvalidResponse).into());
    }
    Ok(keys)
}

/// Single-slot agent signing after verifying the key and policy snapshot.
/// No fallback or retry after sending a command. Require successful logout
/// after a PIN-backed signature before returning it to the agent.
pub(crate) fn sign_legacy<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    input: SignInput,
    access: Access,
    exchange: &mut Exchange<E>,
) -> Result<Signature, PivError<E>> {
    let opts = sign_options(profile, &input);
    let verified = matches!(access, Access::Pin(_));
    let op = piv::sign_with_legacy_defaults(profile, slot, algorithm, input, access, opts)
        .map_err(DriveError::from)?;
    let result = execute(op, exchange);
    if verified {
        match &result {
            Ok(_) => logout(profile, exchange)?,
            Err(DriveError::Protocol(e)) if e.status_word.is_some() => {
                let _ = logout(profile, exchange);
            }
            _ => {}
        }
    }
    Ok(result?)
}

/// Execute one or both signatures under a single selection. Never return batch progress.
pub(crate) fn sign_batch<E>(
    profile: &DeviceProfile,
    mut requests: Vec<BatchRequest>,
    verified: bool,
    exchange: &mut Exchange<E>,
) -> Result<Vec<Signature>, PivError<E>> {
    if verified {
        requests.push(BatchRequest::Logout);
    }
    let opts = requests
        .iter()
        .find_map(|request| match request {
            BatchRequest::Sign { input, .. } => Some(sign_options(profile, input)),
            _ => None,
        })
        .unwrap_or_default();
    let op = piv::batch(profile, requests, opts).map_err(DriveError::from)?;
    let result = execute(op, exchange);
    // Batch processing stops at the first error. Clear a possible grant only
    // after a completed card reply, never after a transport failure.
    if verified && matches!(&result, Err(DriveError::Protocol(e)) if e.status_word.is_some()) {
        let _ = logout(profile, exchange);
    }
    Ok(result?
        .into_items()
        .into_iter()
        .filter_map(|item| match item {
            BatchItem::Signature(signature) => Some(signature),
            _ => None,
        })
        .collect())
}

// --- Host-side signing for certificates/CSRs ---------------------------------

/// Hash and (for RSA) pad `message`, sign it with the slot key, and return
/// the signature in certificate encoding (e.g. DER ECDSA or raw EdDSA).
pub fn sign_message<E>(
    profile: &DeviceProfile,
    slot: Slot,
    algorithm: Algorithm,
    hash: Option<HashAlgorithm>,
    message: &[u8],
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<Vec<u8>, PivError<E>> {
    if let Some(error) = crate::x509::non_signing_key_error(algorithm) {
        return Err(error.into());
    }
    let signature = match algorithm {
        Algorithm::Rsa1024 | Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
            let width = match algorithm {
                Algorithm::Rsa1024 => 128,
                Algorithm::Rsa2048 => 256,
                Algorithm::Rsa3072 => 384,
                _ => 512,
            };
            let encoded = crate::x509::rsa_pkcs1v15_encode(
                hash.ok_or(crate::x509::X509Error::UnsupportedHash)?,
                message,
                width,
            )?;
            sign(
                profile,
                slot,
                algorithm,
                SignInput::RsaEncodedBlock(SecretBytes::new(encoded)),
                access,
                exchange,
            )?
        }
        Algorithm::EccP256 | Algorithm::EccP384 | Algorithm::EccP521 | Algorithm::Secp256k1 => {
            let digest = hash
                .ok_or(crate::x509::X509Error::UnsupportedHash)?
                .hash(message);
            sign(
                profile,
                slot,
                algorithm,
                SignInput::Digest(SecretBytes::new(digest)),
                access,
                exchange,
            )?
        }
        Algorithm::Ed25519 => sign(
            profile,
            slot,
            algorithm,
            SignInput::Message(SecretBytes::new(message.to_vec())),
            access,
            exchange,
        )?,
        // Firmware computes SM3(ZA || M) itself; the default user ID applies.
        Algorithm::Sm2 => run(
            sign_streaming(
                profile,
                slot,
                StreamingSignInput::Sm2 {
                    message: SecretBytes::new(message.to_vec()),
                    user_id: None,
                },
                access,
                options(),
            ),
            exchange,
        )?,
        // Pure signing modes use an empty context.
        Algorithm::Ed448 | Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
            let message = SecretBytes::new(message.to_vec());
            let input = match algorithm {
                Algorithm::Ed448 => StreamingSignInput::Ed448Randomized(message),
                Algorithm::MlDsa44 => StreamingSignInput::MlDsa44(message),
                Algorithm::MlDsa65 => StreamingSignInput::MlDsa65(message),
                Algorithm::MlDsa87 => StreamingSignInput::MlDsa87(message),
                _ => unreachable!(),
            };
            run(
                sign_streaming(profile, slot, input, access, options()),
                exchange,
            )?
        }
        _ => return Err(crate::x509::X509Error::UnsupportedAlgorithm.into()),
    };
    Ok(signature.as_bytes().to_vec())
}

/// Inputs for on-device certificate/CSR signing.
#[derive(Debug)]
pub struct SignRequest<'a> {
    /// Slot holding the signing key.
    pub slot: Slot,
    /// Key algorithm; must match the slot key.
    pub algorithm: Algorithm,
    /// SubjectPublicKeyInfo DER of the slot's public key.
    pub spki_der: &'a [u8],
    /// Subject as an RFC 4514 string.
    pub subject: &'a str,
    /// Hash for RSA/ECDSA; `None` selects PureEdDSA for Ed25519.
    pub hash: Option<HashAlgorithm>,
    /// PIN access (management too when the certificate is written after).
    pub access: piv::Access,
}

/// Generate a self-signed certificate, signing with the slot key on-device.
/// The serial is 16 fresh random bytes with the sign bit cleared. Returns
/// certificate DER.
pub fn generate_self_signed_certificate<E>(
    profile: &DeviceProfile,
    request: &SignRequest<'_>,
    not_before: i64,
    not_after: i64,
    exchange: &mut Exchange<'_, E>,
) -> Result<Vec<u8>, PivError<E>> {
    let subject = crate::x509::parse_rfc4514(request.subject)?;
    let signature_algorithm = crate::x509::signature_algorithm(request.algorithm, request.hash)?;
    let mut serial = [0; 16];
    getrandom::fill(&mut serial)?;
    serial[0] &= 0x7f; // Keep the serial INTEGER positive.
    let tbs = crate::x509::tbs_self_signed(
        request.spki_der,
        &subject,
        &serial,
        not_before,
        not_after,
        signature_algorithm.clone(),
    )?;
    // The signing access is borrowed per call; clone for the owned request.
    let signature = sign_message(
        profile,
        request.slot,
        request.algorithm,
        request.hash,
        &tbs,
        request.access.clone(),
        exchange,
    )?;
    Ok(crate::x509::assemble_certificate(
        &tbs,
        signature_algorithm,
        &signature,
    )?)
}

/// Generate a CSR, signing with the slot key on-device. Returns CSR DER.
pub fn generate_csr<E>(
    profile: &DeviceProfile,
    request: &SignRequest<'_>,
    exchange: &mut Exchange<'_, E>,
) -> Result<Vec<u8>, PivError<E>> {
    let subject = crate::x509::parse_rfc4514(request.subject)?;
    let signature_algorithm = crate::x509::signature_algorithm(request.algorithm, request.hash)?;
    let cri = crate::x509::certification_request_info(request.spki_der, &subject)?;
    let signature = sign_message(
        profile,
        request.slot,
        request.algorithm,
        request.hash,
        &cri,
        request.access.clone(),
        exchange,
    )?;
    Ok(crate::x509::assemble_csr(
        &cri,
        signature_algorithm,
        &signature,
    )?)
}

// --- pivman: the management-key data model ------------------------------

/// ADMIN DATA object identifier (5FFF00), holding pivman flags and the
/// PIN-derivation salt.
pub fn pivman_object_id() -> ObjectId {
    ObjectId::from_bytes(&[0x5f, 0xff, 0]).expect("fixed object id")
}

/// PRINTED object identifier (5FC109), holding the PIN-protected management key.
pub fn pivman_protected_object_id() -> ObjectId {
    ObjectId::from_bytes(&[0x5f, 0xc1, 9]).expect("fixed object id")
}

/// Derive a 24-byte 3DES management key from the user PIN and a salt:
/// PBKDF2-HMAC-SHA1, 10000 iterations. Deprecated in favor of the
/// PIN-protected stored key; kept for compatibility with existing devices.
pub fn derive_management_key(pin: &[u8], salt: &[u8]) -> Zeroizing<[u8; 24]> {
    let mut output = Zeroizing::new([0; 24]);
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pin, salt, 10000, output.as_mut());
    output
}

/// The parsed ADMIN DATA (pivman) value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PivmanData {
    /// Flag byte: bit 0 = PUK blocked, bit 1 = management key stored on device.
    pub flags: Option<u8>,
    /// Salt for the (deprecated) PIN-derived management key.
    pub salt: Option<Vec<u8>>,
    /// Last PIN-change timestamp.
    pub pin_timestamp: Option<u32>,
}

impl PivmanData {
    /// Parse the object value (the content of the outer 53 tag): `80 { 81
    /// flags, 82 salt, 83 timestamp }`. Empty input is valid unconfigured data.
    pub fn from_value(value: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing);
        if value.is_empty() {
            return Ok(Self::default());
        }
        let mut reader = TlvReader::new_ber(value, Default::default());
        let outer = reader.next()?.ok_or_else(invalid)?;
        if outer.tag.value() != 0x80 || reader.next()?.is_some() {
            return Err(invalid());
        }
        let mut data = Self::default();
        if outer.value.is_empty() {
            return Ok(data);
        }
        let mut inner = TlvReader::new_ber(outer.value, Default::default());
        while let Some(field) = inner.next()? {
            match field.tag.value() {
                0x81 if data.flags.is_none() && field.value.len() == 1 => {
                    data.flags = Some(field.value[0])
                }
                0x82 if data.salt.is_none() => data.salt = Some(field.value.to_vec()),
                0x83 if data.pin_timestamp.is_none() && field.value.len() == 4 => {
                    data.pin_timestamp = Some(u32::from_be_bytes(field.value.try_into().unwrap()))
                }
                _ => return Err(invalid()),
            }
        }
        Ok(data)
    }

    /// Encode the object value; empty when nothing is configured (writing an
    /// empty value deletes the object firmware-side).
    pub fn to_value(&self) -> Vec<u8> {
        let mut inner = TlvWriter::default();
        if let Some(flags) = self.flags {
            inner
                .push(Tag::from_bytes(&[0x81]).unwrap(), &[flags])
                .unwrap();
        }
        if let Some(salt) = &self.salt {
            inner.push(Tag::from_bytes(&[0x82]).unwrap(), salt).unwrap();
        }
        if let Some(timestamp) = self.pin_timestamp {
            inner
                .push(Tag::from_bytes(&[0x83]).unwrap(), &timestamp.to_be_bytes())
                .unwrap();
        }
        let inner = inner.into_bytes();
        if inner.as_bytes().is_empty() {
            return Vec::new();
        }
        let mut outer = TlvWriter::default();
        outer
            .push(Tag::from_bytes(&[0x80]).unwrap(), inner.as_bytes())
            .unwrap();
        outer.into_bytes().as_bytes().to_vec()
    }

    /// Whether the flags claim a blocked PUK (verify live retries separately).
    pub fn puk_blocked(&self) -> bool {
        self.flags.unwrap_or(0) & 1 != 0
    }

    /// Whether a management key is stored on-device, protected by PIN.
    pub fn has_stored_key(&self) -> bool {
        self.flags.unwrap_or(0) & 2 != 0
    }

    /// Whether a PIN-derived management key is in use.
    pub fn has_derived_key(&self) -> bool {
        self.salt.is_some()
    }

    fn set_flag(&mut self, mask: u8, value: bool) {
        if value {
            self.flags = Some(self.flags.unwrap_or(0) | mask);
        } else if let Some(flags) = &mut self.flags {
            *flags &= !mask;
        }
    }

    /// Set the stored-key flag.
    pub fn set_stored_key(&mut self, value: bool) {
        self.set_flag(2, value);
    }

    /// Set the PUK-blocked flag.
    pub fn set_puk_blocked(&mut self, value: bool) {
        self.set_flag(1, value);
    }
}

/// The parsed PRINTED object value.
#[derive(Clone, Debug, Default)]
pub struct PivmanProtectedData {
    /// The stored 24-byte management key, when present.
    pub key: Option<SecretBytes>,
}

impl PivmanProtectedData {
    /// Parse the object value: `88 { 89 key }`.
    pub fn from_value(value: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidResponse).at(Phase::Parsing);
        if value.is_empty() {
            return Ok(Self::default());
        }
        let mut reader = TlvReader::new_ber(value, Default::default());
        let outer = reader.next()?.ok_or_else(invalid)?;
        if outer.tag.value() != 0x88 || reader.next()?.is_some() {
            return Err(invalid());
        }
        if outer.value.is_empty() {
            return Ok(Self::default());
        }
        let mut inner = TlvReader::new_ber(outer.value, Default::default());
        let field = inner.next()?.ok_or_else(invalid)?;
        if field.tag.value() != 0x89 || field.value.len() != 24 || inner.next()?.is_some() {
            return Err(invalid());
        }
        Ok(Self {
            key: Some(SecretBytes::new(field.value.to_vec())),
        })
    }

    /// Encode the object value (`88 {}` when the key is cleared).
    pub fn to_value(&self) -> Vec<u8> {
        let mut inner = TlvWriter::default();
        if let Some(key) = &self.key {
            inner
                .push(Tag::from_bytes(&[0x89]).unwrap(), key.as_bytes())
                .unwrap();
        }
        let mut outer = TlvWriter::default();
        outer
            .push(
                Tag::from_bytes(&[0x88]).unwrap(),
                inner.into_bytes().as_bytes(),
            )
            .unwrap();
        outer.into_bytes().as_bytes().to_vec()
    }
}

/// Read ADMIN DATA, tolerating a missing object as unconfigured.
pub fn read_pivman_data<E>(
    profile: &DeviceProfile,
    exchange: &mut Exchange<'_, E>,
) -> Result<PivmanData, PivError<E>> {
    match read_object(profile, pivman_object_id(), piv::Access::None, exchange) {
        Ok(value) => PivmanData::from_value(value.as_bytes())
            .map_err(|e| PivError::Drive(DriveError::Protocol(e))),
        Err(PivError::Drive(DriveError::Protocol(error))) if error.kind == ErrorKind::NotFound => {
            Ok(PivmanData::default())
        }
        Err(error) => Err(error),
    }
}

/// Read the PIN-protected PRINTED object. The caller must supply PIN access.
pub fn read_pivman_protected<E>(
    profile: &DeviceProfile,
    access: piv::Access,
    exchange: &mut Exchange<'_, E>,
) -> Result<PivmanProtectedData, PivError<E>> {
    match read_object(profile, pivman_protected_object_id(), access, exchange) {
        Ok(value) => PivmanProtectedData::from_value(value.as_bytes())
            .map_err(|e| PivError::Drive(DriveError::Protocol(e))),
        Err(PivError::Drive(DriveError::Protocol(error))) if error.kind == ErrorKind::NotFound => {
            Ok(PivmanProtectedData::default())
        }
        Err(error) => Err(error),
    }
}

/// A management-key replacement, keeping pivman metadata in sync.
pub struct ManagementKeyUpdate {
    /// The new 24-byte management key.
    pub new_key_bytes: [u8; 24],
    /// Its algorithm.
    pub algorithm: ManagementKeyAlgorithm,
    /// Touch requirement (AES-192 only).
    pub touch: ManagementTouchPolicy,
    /// Store the key on-device, protected by PIN, and block PUK recovery.
    pub protect: bool,
    /// PIN, required when `protect` is set or an old stored key is cleared.
    pub pin: Option<Pin>,
    /// Authentication with the current management key.
    pub access: piv::Access,
}

impl std::fmt::Debug for ManagementKeyUpdate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagementKeyUpdate")
            .field("new_key_bytes", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("touch", &self.touch)
            .field("protect", &self.protect)
            .field("pin", &self.pin)
            .field("access", &self.access)
            .finish()
    }
}

fn management_update_error<E>(stage: ManagementKeyUpdateStage, error: PivError<E>) -> PivError<E> {
    // These card-operation factories return drive failures; preparation
    // errors occur before replacement and retain their original type.
    match error {
        PivError::Drive(source) => PivError::ManagementKeyUpdate { stage, source },
        error => error,
    }
}

/// Replace the management key while keeping pivman metadata in sync:
/// clears the derivation salt, tracks
/// the stored-key flag in ADMIN DATA, and stores/clears the key in PRINTED.
/// Follow-up writes authenticate externally with the new key within the same
/// connection. The PIN is verified adjacent to the protected-object writes.
/// Protection also blocks the PUK and verifies its live retry count before
/// returning, so PUK recovery cannot bypass the protected management key.
///
/// These card commands are not atomic. Before calling, durably retain the new
/// key for recovery after a disconnect or process termination. Failures from
/// the replacement attempt onward carry [`PivError::ManagementKeyUpdate`];
/// callers must not assume the old key is still active or retry blindly.
pub fn set_management_key_synced<E>(
    profile: &DeviceProfile,
    update: ManagementKeyUpdate,
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    let ManagementKeyUpdate {
        new_key_bytes,
        algorithm,
        touch,
        protect,
        pin,
        access,
    } = update;
    let new_key_bytes = Zeroizing::new(new_key_bytes);
    let new_key_bytes = &*new_key_bytes;
    let new_key = ManagementKey::from_bytes(algorithm, new_key_bytes).map_err(DriveError::from)?;
    let replacement = if protect {
        Some(random_puk_replacement()?)
    } else {
        None
    };
    let pivman = read_pivman_data(profile, exchange)?;
    // Ensure protected-data access before committing the key replacement.
    let protected = if protect || pivman.has_stored_key() {
        let pin = pin
            .clone()
            .ok_or_else(|| PivError::protocol(ErrorKind::SecurityStatusNotSatisfied))?;
        Some(read_pivman_protected(
            profile,
            piv::Access::Pin(pin),
            exchange,
        )?)
    } else {
        None
    };
    let old_value = pivman.to_value();
    set_management_key(profile, new_key.clone(), touch, access, exchange)
        .map_err(|error| management_update_error(ManagementKeyUpdateStage::ReplaceKey, error))?;
    let mut updated = pivman.clone();
    if updated.has_derived_key() {
        updated.salt = None;
    }
    updated.set_stored_key(protect);
    if protect {
        updated.set_puk_blocked(true);
    }
    // Store the recovery copy before publishing the stored-key flag. Do not
    // overwrite the old copy before the active key has been replaced.
    if let Some(mut protected) = protected {
        let write_protected = if protect {
            protected.key = Some(SecretBytes::new(new_key_bytes.to_vec()));
            true
        } else {
            protected.key.take().is_some()
        };
        if write_protected {
            let pin = pin.clone().expect("PIN presence checked above");
            write_object(
                profile,
                pivman_protected_object_id(),
                SecretBytes::new(protected.to_value()),
                piv::Access::PinAndManagement {
                    pin,
                    management: external_auth(new_key.clone()),
                },
                exchange,
            )
            .map_err(|error| {
                management_update_error(ManagementKeyUpdateStage::StoreProtectedKey, error)
            })?;
        }
    }
    if updated.to_value() != old_value {
        write_object(
            profile,
            pivman_object_id(),
            SecretBytes::new(updated.to_value()),
            piv::Access::Management(external_auth(new_key)),
            exchange,
        )
        .map_err(|error| {
            management_update_error(ManagementKeyUpdateStage::UpdateMetadata, error)
        })?;
    }
    if let Some(replacement) = replacement {
        run(
            piv::protection::pin_managed(
                profile,
                Some(replacement),
                piv::Access::Pin(pin.expect("PIN presence checked above")),
                options(),
            ),
            exchange,
        )
        .map_err(|error| management_update_error(ManagementKeyUpdateStage::ProtectPuk, error))?;
    }
    Ok(())
}

/// Change the PIN while keeping a PIN-derived management key working:
/// after the change, re-derive with a fresh salt and rotate the management
/// key. Raw PIN bytes are required for the derivation.
pub fn change_pin_synced<E>(
    profile: &DeviceProfile,
    old_pin: &[u8],
    new_pin: &[u8],
    exchange: &mut Exchange<'_, E>,
) -> Result<(), PivError<E>> {
    let old = Pin::from_bytes(old_pin).map_err(DriveError::from)?;
    let new = Pin::from_bytes(new_pin).map_err(DriveError::from)?;
    // Read synchronization state before changing the PIN. A failed read must
    // not leave a changed PIN paired with the old derived management key.
    let pivman = read_pivman_data(profile, exchange)?;
    if !pivman.has_derived_key() {
        return change_pin(profile, old, new, exchange);
    }
    let salt = pivman.salt.as_ref().expect("derived key has a salt");
    let old_key = ManagementKey::from_bytes(
        ManagementKeyAlgorithm::Tdes,
        derive_management_key(old_pin, salt).as_slice(),
    )
    .map_err(DriveError::from)?;
    // Authenticate and prepare randomness before committing any mutation.
    authenticate(profile, external_auth(old_key.clone()), exchange)?;
    let mut new_salt = [0; 16];
    getrandom::fill(&mut new_salt)?;
    let new_key = ManagementKey::from_bytes(
        ManagementKeyAlgorithm::Tdes,
        derive_management_key(new_pin, &new_salt).as_slice(),
    )
    .map_err(DriveError::from)?;
    change_pin(profile, old, new.clone(), exchange)?;
    verify_pin(profile, new, exchange)?;
    set_management_key(
        profile,
        new_key.clone(),
        ManagementTouchPolicy::Never,
        piv::Access::Management(external_auth(old_key)),
        exchange,
    )?;
    let mut updated = pivman;
    updated.salt = Some(new_salt.to_vec());
    write_object(
        profile,
        pivman_object_id(),
        SecretBytes::new(updated.to_value()),
        piv::Access::Management(external_auth(new_key)),
        exchange,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use canokey::compatibility::{AlgorithmConfig, DeviceObservations, PivApplicationVersion};
    use std::collections::VecDeque;
    use std::io;

    #[test]
    fn invalid_certificate_validity_never_reaches_the_device() {
        let request = SignRequest {
            slot: Slot::Authentication,
            algorithm: Algorithm::Rsa2048,
            spki_der: include_bytes!("../tests/fixtures/rsa-export-verify-openssl-pub.der"),
            subject: "CN=audit",
            hash: Some(HashAlgorithm::Sha256),
            access: Access::None,
        };
        for (start, end) in [(2, 1), (-1, 0), (0, 253_402_300_800)] {
            let result = generate_self_signed_certificate::<io::Error>(
                &profile("3.1.0"),
                &request,
                start,
                end,
                &mut |_| panic!("invalid validity must fail before SELECT or PIN verification"),
            );
            assert!(matches!(result, Err(PivError::X509(_))));
        }
    }

    /// Transcript-driven exchange, mirroring the probe tests in `lib.rs`.
    struct Script {
        transcript: VecDeque<(Vec<u8>, Vec<u8>)>,
    }

    impl Script {
        fn new(transcript: &[(&[u8], &[u8])]) -> Self {
            Script {
                transcript: transcript
                    .iter()
                    .map(|(c, r)| (c.to_vec(), r.to_vec()))
                    .collect(),
            }
        }
        fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
            let (expected, response) = self
                .transcript
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "unexpected exchange"))?;
            assert_eq!(command, expected, "command differs from transcript");
            Ok(response)
        }
    }

    fn profile(version: &str) -> DeviceProfile {
        let mut o = DeviceObservations::new(version.as_bytes().to_vec());
        o.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        o.algorithm_config = Some(
            AlgorithmConfig::parse(&[1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55, 0x56, 0x57])
                .unwrap(),
        );
        DeviceProfile::from_observations(o).unwrap()
    }

    const SELECT: &[u8] = &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8];
    const SELECT_LE: &[u8] = &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8, 0];
    const OK: &[u8] = &[0x90, 0];
    const VERIFY_123456: &[u8] = b"\0\x20\0\x80\x08123456\xff\xff";

    /// AES-192 external authentication with key 00..17 (libcanokey fixture).
    const AES_AUTH: &[(&[u8], &[u8])] = &[
        (SELECT, OK),
        (
            &[0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x81, 0],
            &[
                0x7c, 0x12, 0x81, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x90, 0,
            ],
        ),
        (
            &[
                0, 0x87, 0x0a, 0x9b, 0x14, 0x7c, 0x12, 0x82, 0x10, 0xdd, 0xa9, 0x7c, 0xa4, 0x86,
                0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
            ],
            OK,
        ),
    ];

    fn aes_access() -> piv::Access {
        piv::Access::Management(ManagementAuthentication::external(
            ManagementKey::from_bytes(
                ManagementKeyAlgorithm::Aes192,
                &(0u8..24).collect::<Vec<_>>(),
            )
            .unwrap(),
        ))
    }

    #[test]
    fn set_identifiers_310_transcripts() {
        // CHUID known-answer bytes from ykman tests/test_piv.py's
        // test_chuid_serialize; CCC layout from ykman.piv.generate_ccc.
        // PUT DATA framing and AES authentication mirror libcanokey's
        // tests/management.rs. No physical device is used.
        let commands = [
            concat!(
                "00db3fff425c035fc102533b",
                "3019d4e739da739ced39ce739d836858210842108421c84210c3eb3410",
                "78787878787878787878787878787878",
                "350832303330303130313e00fe00"
            ),
            concat!(
                "00db3fff3a5c035fc1075333",
                "f015a000000116ff02",
                "7878787878787878787878787878",
                "f10121f20121f300f40100f50110f600f700fa00fb00fc00fd00fe00"
            ),
        ];
        for (index, command) in commands.iter().enumerate() {
            for response in [OK, &[0x69, 0x82][..]] {
                let command = hex(command);
                let mut transcript = AES_AUTH.to_vec();
                transcript.push((&command, response));
                let mut script = Script::new(&transcript);
                let result = if index == 0 {
                    set_chuid(&profile("3.1.0"), [b'x'; 16], aes_access(), &mut |c| {
                        script.exchange(c)
                    })
                } else {
                    set_ccc(&profile("3.1.0"), [b'x'; 14], aes_access(), &mut |c| {
                        script.exchange(c)
                    })
                };
                if response == OK {
                    result.unwrap();
                } else {
                    assert!(matches!(result,
                        Err(PivError::Drive(DriveError::Protocol(error)))
                        if error.kind == ErrorKind::SecurityStatusNotSatisfied));
                }
                assert!(script.transcript.is_empty());
            }
        }
    }

    #[test]
    fn set_identifiers_requires_management_before_io() {
        let mut exchange = |_: &[u8]| -> io::Result<Vec<u8>> {
            panic!("missing management access must fail before I/O")
        };
        assert!(set_chuid(&profile("3.1.0"), [0; 16], piv::Access::None, &mut exchange).is_err());
        assert!(set_ccc(&profile("3.1.0"), [0; 14], piv::Access::None, &mut exchange).is_err());
    }

    #[test]
    fn pin_verify_reports_retries_and_never_retries() {
        let mut script = Script::new(&[(SELECT, OK), (VERIFY_123456, &[0x63, 0xc2])]);
        let error = verify_pin(
            &profile("3.1.0"),
            Pin::from_bytes(b"123456").unwrap(),
            &mut |c| script.exchange(c),
        )
        .unwrap_err();
        match error {
            PivError::Drive(DriveError::Protocol(error)) => {
                assert_eq!(error.kind, ErrorKind::AuthenticationFailed);
                assert_eq!(error.retries_remaining, Some(2));
                assert_eq!(error.reference, Some(canokey::SecretReference::Pin));
            }
            other => panic!("unexpected error: {other}"),
        }
        assert!(
            script.transcript.is_empty(),
            "a failed VERIFY is never retried"
        );
    }

    #[test]
    fn change_pin_pads_both_credentials() {
        let mut script = Script::new(&[
            (SELECT, OK),
            (b"\0\x24\0\x80\x10123456\xff\xff654321\xff\xff", OK),
        ]);
        change_pin(
            &profile("3.1.0"),
            Pin::from_bytes(b"123456").unwrap(),
            Pin::from_bytes(b"654321").unwrap(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn unblock_pin_uses_puk_reference() {
        let mut script = Script::new(&[
            (SELECT, OK),
            (b"\0\x2c\0\x80\x1012345678654321\xff\xff", OK),
        ]);
        unblock_pin(
            &profile("3.1.0"),
            Puk::from_bytes(b"12345678").unwrap(),
            Pin::from_bytes(b"654321").unwrap(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn management_external_auth_known_answer_tdes() {
        // Cross-checked 3DES vector from libcanokey's management tests.
        let mut script = Script::new(&[
            (SELECT_LE, OK),
            (
                &[0, 0x87, 3, 0x9b, 4, 0x7c, 2, 0x81, 0, 0],
                &[
                    0x7c, 0x0a, 0x81, 8, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x90, 0,
                ],
            ),
            (
                &[
                    0, 0x87, 3, 0x9b, 0x0c, 0x7c, 0x0a, 0x82, 8, 0x07, 0x37, 0xf6, 0xc5, 0x37,
                    0x50, 0xd4, 0xa4, 0,
                ],
                OK,
            ),
        ]);
        let key = ManagementKey::from_bytes(
            ManagementKeyAlgorithm::Tdes,
            &[
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
                0xef, 0x01, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
            ],
        )
        .unwrap();
        authenticate(
            &profile("3.0.3"),
            ManagementAuthentication::external(key),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn management_mutual_auth_known_answer_aes() {
        // AES-192 mutual authentication with an all-zero host challenge
        // (deterministic test input; production uses mutual_auth's CSPRNG).
        let key = ManagementKey::from_bytes(
            ManagementKeyAlgorithm::Aes192,
            &(0u8..24).collect::<Vec<_>>(),
        )
        .unwrap();
        let auth = ManagementAuthentication::mutual(key, &[0; 16]).unwrap();
        let mut script = Script::new(&[
            (SELECT, OK),
            (
                &[0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x80, 0],
                &[
                    0x7c, 0x12, 0x80, 0x10, 0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e,
                    0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91, 0x90, 0,
                ],
            ),
            (
                &[
                    0, 0x87, 0x0a, 0x9b, 0x26, 0x7c, 0x24, 0x80, 0x10, 0x00, 0x11, 0x22, 0x33,
                    0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x81,
                    0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                &[
                    0x7c, 0x12, 0x82, 0x10, 0x91, 0x62, 0x51, 0x82, 0x1c, 0x73, 0xa5, 0x22, 0xc3,
                    0x96, 0xd6, 0x27, 0x38, 0x01, 0x96, 0x07, 0x90, 0,
                ],
            ),
        ]);
        authenticate(&profile("3.1.0"), auth, &mut |c| script.exchange(c)).unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn generate_rsa2048_and_p256() {
        // RSA-2048 into slot 9A with default policies.
        let mut modulus = vec![0x42; 256];
        modulus[0] = 0x80;
        let mut public = vec![0x7f, 0x49, 0x82, 1, 9, 0x81, 0x82, 1, 0];
        public.extend(&modulus);
        public.extend([0x82, 3, 1, 0, 1]);
        // The 269-byte reply exceeds a short-APDU frame: the card signals
        // 61xx and libcanokey drives GET RESPONSE through the exchange.
        let mut first = public[..256].to_vec();
        first.extend([0x61, (public.len() - 256) as u8]);
        let mut rest = public[256..].to_vec();
        rest.extend(OK);
        let mut transcript = AES_AUTH.to_vec();
        let get_response = [0, 0xc0, 0, 0, (public.len() - 256) as u8];
        transcript.push((&[0, 0x47, 0, 0x9a, 5, 0xac, 3, 0x80, 1, 7], &[]));
        transcript.push((&get_response, &[]));
        let mut script = Script {
            transcript: transcript
                .into_iter()
                .map(|(c, r)| (c.to_vec(), r.to_vec()))
                .collect(),
        };
        script.transcript[3].1 = first;
        script.transcript[4].1 = rest;
        let key = generate_key(
            &profile("3.1.0"),
            KeyParameters::new(Slot::Authentication, Algorithm::Rsa2048),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(key.algorithm(), Algorithm::Rsa2048);
        let PublicKey::Rsa {
            modulus: n,
            exponent,
            ..
        } = &key
        else {
            panic!("expected RSA key")
        };
        assert_eq!(n, &modulus[..]);
        assert_eq!(exponent, &[1, 0, 1]);

        // P-256 into slot 9C with explicit PIN/touch policies.
        let mut params = KeyParameters::new(Slot::Signature, Algorithm::EccP256);
        params.pin_policy = PinPolicy::Always;
        params.touch_policy = TouchPolicy::Always;
        let point = hex(P256_POINT);
        let mut public = vec![0x7f, 0x49, 0x43, 0x86, 0x41];
        public.extend(&point);
        public.extend(OK);
        let mut transcript = AES_AUTH.to_vec();
        transcript.push((
            &[
                0, 0x47, 0, 0x9c, 0x0b, 0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 3, 0xab, 1, 2,
            ],
            &[],
        ));
        let mut script = Script {
            transcript: transcript
                .into_iter()
                .map(|(c, r)| (c.to_vec(), r.to_vec()))
                .collect(),
        };
        script.transcript.back_mut().unwrap().1 = public;
        let key = generate_key(&profile("3.1.0"), params, aes_access(), &mut |c| {
            script.exchange(c)
        })
        .unwrap();
        let PublicKey::Ec { point: p, .. } = &key else {
            panic!("expected EC key")
        };
        assert_eq!(p, &point[..]);
    }

    const P256_POINT: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn import_rsa_crt_components() {
        let component = |seed: u8| [seed; 128];
        let material = PrivateKeyMaterial::rsa_crt(
            Algorithm::Rsa2048,
            [
                &component(1),
                &component(2),
                &component(3),
                &component(4),
                &component(5),
            ],
        )
        .unwrap();
        // The 650-byte payload is chained: 255-byte fragments with CLA 10
        // (more coming) and a final CLA 00 fragment (RSA-1024 is no longer
        // offered by the pinned 3.1 evidence, hence RSA-2048 here).
        let mut data = Vec::new();
        for tag in 1u8..=5 {
            data.extend([tag, 0x81, 128]);
            data.extend([tag; 128]);
        }
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = AES_AUTH
            .iter()
            .map(|(c, r)| (c.to_vec(), r.to_vec()))
            .collect();
        let mut chunks = data.chunks(255).peekable();
        while let Some(chunk) = chunks.next() {
            let cla = if chunks.peek().is_some() { 0x10 } else { 0x00 };
            let mut frame = vec![cla, 0xfe, 7, 0x9a, chunk.len() as u8];
            frame.extend(chunk);
            transcript.push((frame, OK.to_vec()));
        }
        let mut script = Script {
            transcript: transcript.into(),
        };
        import_key(
            &profile("3.1.0"),
            KeyParameters::new(Slot::Authentication, Algorithm::Rsa2048),
            material,
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn certificate_write_and_read_roundtrip() {
        // Write (management-authenticated), then public read of the container.
        let mut transcript = AES_AUTH.to_vec();
        transcript.push((
            &[
                0, 0xdb, 0x3f, 0xff, 0x10, 0x5c, 3, 0x5f, 0xc1, 5, 0x53, 9, 0x70, 2, 0x30, 0, 0x71,
                1, 0, 0xfe, 0,
            ],
            OK,
        ));
        let mut script = Script {
            transcript: transcript
                .into_iter()
                .map(|(c, r)| (c.to_vec(), r.to_vec()))
                .collect(),
        };
        write_certificate(
            &profile("3.1.0"),
            Slot::Authentication,
            SecretBytes::new(vec![0x30, 0]),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());

        let mut script = Script::new(&[
            (SELECT, OK),
            (
                &[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5, 0],
                &[0x53, 9, 0x70, 2, 0x30, 0, 0x71, 1, 0, 0xfe, 0, 0x90, 0],
            ),
        ]);
        let certificate = read_certificate(
            &profile("3.1.0"),
            Slot::Authentication,
            piv::Access::None,
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(certificate.der(), &[0x30, 0]);
        assert!(!certificate.was_compressed());
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn firmware_310_f9_key_wrappers_generate_and_import_without_touching_certificates() {
        let mut response = hex("7f49438641");
        response.extend(hex(P256_POINT));
        response.extend(OK);
        let mut transcript = AES_AUTH.to_vec();
        transcript.push((&[0, 0x47, 0, 0xf9, 5, 0xac, 3, 0x80, 1, 0x11], &response));
        let mut script = Script::new(&transcript);
        let public = generate_attestation_key(
            &profile("3.1.0"),
            AttestationKeyParameters::default(),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(public.algorithm(), Algorithm::EccP256);
        assert!(script.transcript.is_empty());

        let mut scalar = [0; 32];
        scalar[31] = 1;
        let mut command = hex("00fe11f9220620");
        command.extend(scalar);
        let mut transcript = AES_AUTH.to_vec();
        transcript.push((&command, OK));
        let mut script = Script::new(&transcript);
        import_attestation_key(
            &profile("3.1.0"),
            AttestationKeyParameters::default(),
            PrivateKeyMaterial::ec_scalar(Algorithm::EccP256, &scalar).unwrap(),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn firmware_310_f9_certificate_storage_roundtrip_and_delete() {
        let reference = CertificateReference::Attestation;
        let mut transcript = AES_AUTH.to_vec();
        transcript.push((
            &[
                0, 0xdb, 0x3f, 0xff, 0x10, 0x5c, 3, 0x5f, 0xff, 1, 0x53, 9, 0x70, 2, 0x30, 0, 0x71,
                1, 0, 0xfe, 0,
            ],
            OK,
        ));
        let mut script = Script::new(&transcript);
        write_certificate_at(
            &profile("3.1.0"),
            reference,
            SecretBytes::new(vec![0x30, 0]),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());

        // GET DATA framing is from libcanokey's F9 attestation fixture.
        let mut script = Script::new(&[
            (SELECT, OK),
            (
                &[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xff, 1, 0],
                &[0x53, 9, 0x70, 2, 0x30, 0, 0x71, 1, 0, 0xfe, 0, 0x90, 0],
            ),
        ]);
        let cert =
            read_certificate_at(&profile("3.1.0"), reference, &mut |c| script.exchange(c)).unwrap();
        assert_eq!(cert.der(), &[0x30, 0]);
        assert!(script.transcript.is_empty());

        let mut transcript = AES_AUTH.to_vec();
        transcript.push((
            &[0, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, 0x5f, 0xff, 1, 0x53, 0],
            OK,
        ));
        let mut script = Script::new(&transcript);
        delete_certificate_at(&profile("3.1.0"), reference, aes_access(), &mut |c| {
            script.exchange(c)
        })
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn f9_storage_gates_and_invalid_access_fail_before_io() {
        let reference = CertificateReference::Attestation;
        let mut no_io =
            |_: &[u8]| -> io::Result<Vec<u8>> { panic!("invalid operation must fail before I/O") };
        for result in [
            read_certificate_object(&profile("3.0.3"), reference, &mut no_io).map(|_| ()),
            read_certificate_at(&profile("3.0.3"), reference, &mut no_io).map(|_| ()),
            write_certificate_at(
                &profile("3.0.3"),
                reference,
                SecretBytes::new(vec![0x30, 0]),
                aes_access(),
                &mut no_io,
            ),
            delete_certificate_at(&profile("3.0.3"), reference, aes_access(), &mut no_io),
        ] {
            assert!(matches!(result,
                Err(PivError::Drive(DriveError::Protocol(error)))
                    if error.kind == ErrorKind::UnsupportedFeature));
        }
        assert!(write_certificate_at(
            &profile("3.1.0"),
            reference,
            SecretBytes::default(),
            aes_access(),
            &mut no_io
        )
        .is_err());
        assert!(write_certificate_at(
            &profile("3.1.0"),
            reference,
            SecretBytes::new(vec![0x30, 0]),
            Access::None,
            &mut no_io
        )
        .is_err());
        assert!(
            delete_certificate_at(&profile("3.1.0"), reference, Access::None, &mut no_io).is_err()
        );
    }

    #[test]
    fn certificate_object_ids_cover_ordinary_and_f9_slots_only() {
        for slot in [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
        ]
        .into_iter()
        .chain((1..=20).map(|index| Slot::Retired(RetiredSlot::new(index).unwrap())))
        {
            let reference = CertificateReference::Key(slot);
            assert_eq!(
                CertificateReference::from_object_id(reference.object_id()),
                Some(reference)
            );
        }
        let reference = CertificateReference::Attestation;
        assert_eq!(
            CertificateReference::from_object_id(reference.object_id()),
            Some(reference)
        );
        assert_eq!(
            CertificateReference::from_object_id(pivman_object_id()),
            None
        );
    }

    #[test]
    fn metadata_retains_unknown_values_and_retries() {
        let mut script = Script::new(&[
            (SELECT, OK),
            (
                &[0, 0xf7, 0, 0x80, 0],
                &[
                    1, 1, 0xff, 5, 1, 2, 6, 2, 3, 9, 0x88, 1, 0xaa, 0x88, 1, 0xbb, 0x90, 0,
                ],
            ),
        ]);
        let metadata = metadata(
            &profile("3.1.0"),
            MetadataReference::Pin,
            piv::Access::None,
            &mut |c| script.exchange(c),
        )
        .unwrap();
        let fields = metadata.fields();
        assert_eq!(fields.retries, Some((3, 9)));
        assert_eq!(fields.is_default, Some(KnownOrUnknown::Unknown(2)));
        assert_eq!(fields.unknown_fields.len(), 2);
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn legacy_gated_operations_fail_before_any_io() {
        // Certificate deletion requires 3.1.0 evidence; 3.0.3 is rejected at
        // construction without touching the card.
        let mut calls = 0;
        let error = delete_certificate(
            &profile("3.0.3"),
            Slot::Authentication,
            aes_access(),
            &mut |_| -> io::Result<Vec<u8>> {
                calls += 1;
                unreachable!("capability gate must reject before any exchange")
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            PivError::Drive(DriveError::Protocol(error))
                if error.kind == ErrorKind::UnsupportedFeature
        ));
        assert_eq!(calls, 0);
    }

    #[test]
    fn pivman_data_roundtrip_and_flags() {
        let mut data = PivmanData::default();
        assert!(!data.puk_blocked());
        assert!(!data.has_stored_key());
        assert!(!data.has_derived_key());
        assert!(data.to_value().is_empty());
        data.set_stored_key(true);
        data.set_puk_blocked(true);
        data.salt = Some(vec![0x42; 16]);
        let parsed = PivmanData::from_value(&data.to_value()).unwrap();
        assert_eq!(parsed, data);
        assert!(parsed.puk_blocked());
        assert!(parsed.has_stored_key());
        assert!(parsed.has_derived_key());
        // Fixture shape: 80 { 81 flags }.
        let parsed = PivmanData::from_value(&[0x80, 3, 0x81, 1, 3]).unwrap();
        assert!(parsed.puk_blocked());
        assert!(parsed.has_stored_key());
        assert!(PivmanData::from_value(&[0x81, 3, 0x81, 1, 3]).is_err());
        assert!(PivmanData::from_value(&[0x80, 3, 0x81, 1, 3, 0]).is_err());
    }

    #[test]
    fn change_pin_synced_reads_configuration_before_mutation() {
        const GET_ADMIN: &[u8] = &[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xff, 0, 0];
        // 3.1.0, missing ADMIN DATA means an independent management key.
        let mut script = Script::new(&[
            (SELECT, OK),
            (GET_ADMIN, &[0x6a, 0x82]),
            (SELECT, OK),
            (b"\0\x24\0\x80\x10123456\xff\xff654321\xff\xff", OK),
        ]);
        change_pin_synced(&profile("3.1.0"), b"123456", b"654321", &mut |c| {
            script.exchange(c)
        })
        .unwrap();
        assert!(script.transcript.is_empty());
        // A real read failure must terminate before sending CHANGE REFERENCE DATA.
        let mut script = Script::new(&[(SELECT, OK), (GET_ADMIN, &[0x65, 0x81])]);
        assert!(
            change_pin_synced(&profile("3.1.0"), b"123456", b"654321", &mut |c| script
                .exchange(c))
            .is_err()
        );
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn derive_management_key_known_answer() {
        // PBKDF2-HMAC-SHA1(pin="123456", salt=0^16, 10000 rounds, 24 bytes),
        // a known-answer vector cross-checked against an independent tool.
        let key = derive_management_key(b"123456", &[0; 16]);
        assert_eq!(
            &key[..],
            &hex("145c883db7eed2a867efebede8c45bbb9a2d4e45a135c6c5")
        );
    }

    #[allow(clippy::vec_init_then_push)]
    fn management_key_protection_transcript() -> Vec<(Vec<u8>, Vec<u8>)> {
        // Blank device (both pivman objects missing), protect=true:
        // read ADMIN (6A82), read PRINTED with PIN (6A82), replace the key
        // (external AES auth with key 00..17), write PRINTED with the new
        // key before publishing ADMIN DATA flags (external auth; witness 0^16 → the
        // OpenSSL-computed AES-192 ciphertext 5e9c...).
        let new_key = [0x42; 24];
        let new_auth: &[(&[u8], &[u8])] = &[
            (
                &[0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x81, 0],
                &[
                    0x7c, 0x12, 0x81, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0,
                ],
            ),
            (
                &[
                    0, 0x87, 0x0a, 0x9b, 0x14, 0x7c, 0x12, 0x82, 0x10, 0x5e, 0x9c, 0x17, 0x37,
                    0x10, 0xc6, 0x46, 0x3a, 0x98, 0x2b, 0xac, 0x20, 0x48, 0xc1, 0xbd, 0x0d,
                ],
                OK,
            ),
        ];
        let not_found: &[u8] = &[0x6a, 0x82];
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // 1. read ADMIN DATA.
        transcript.push((SELECT.to_vec(), OK.to_vec()));
        transcript.push((hex("00cb3fff055c035fff0000"), not_found.to_vec()));
        // 2. read PRINTED with PIN.
        transcript.push((SELECT.to_vec(), OK.to_vec()));
        transcript.push((VERIFY_123456.to_vec(), OK.to_vec()));
        transcript.push((hex("00cb3fff055c035fc10900"), not_found.to_vec()));
        // 3. replace the management key under the current key (00..17).
        transcript.extend(AES_AUTH.iter().map(|(c, r)| (c.to_vec(), r.to_vec())));
        let mut set_key = hex("00ffffff1b0a9b18");
        set_key.extend(new_key);
        transcript.push((set_key, OK.to_vec()));
        // 4. write PRINTED under the new key, PIN verified adjacent.
        transcript.push((SELECT.to_vec(), OK.to_vec()));
        transcript.extend(new_auth.iter().map(|(c, r)| (c.to_vec(), r.to_vec())));
        transcript.push((VERIFY_123456.to_vec(), OK.to_vec()));
        let mut printed = hex("00db3fff235c035fc109531c881a8918");
        printed.extend(new_key);
        transcript.push((printed, OK.to_vec()));
        // 5. write ADMIN DATA (flags: stored key and PUK blocking).
        transcript.push((SELECT.to_vec(), OK.to_vec()));
        transcript.extend(new_auth.iter().map(|(c, r)| (c.to_vec(), r.to_vec())));
        transcript.push((hex("00db3fff0c5c035fff0053058003810103"), OK.to_vec()));
        // 6. Authenticate the stored key and confirm an already blocked PUK.
        transcript.push((SELECT.to_vec(), OK.to_vec()));
        transcript.push((VERIFY_123456.to_vec(), OK.to_vec()));
        transcript.push((hex("00cb3fff055c035fff0000"), hex("530580038101039000")));
        transcript.push((hex("00f7008100"), hex("060203009000")));
        let mut stored = hex("531c881a8918");
        stored.extend(new_key);
        stored.extend([0x90, 0]);
        transcript.push((hex("00cb3fff055c035fc10900"), stored));
        transcript.push((hex("00f7009b00"), hex("01010a9000")));
        transcript.extend(new_auth.iter().map(|(c, r)| (c.to_vec(), r.to_vec())));
        transcript
    }

    #[test]
    fn set_management_key_synced_protect_full_transcript() {
        let new_key = [0x42; 24];
        let transcript = management_key_protection_transcript();
        let mut script = Script {
            transcript: transcript.into(),
        };
        set_management_key_synced(
            &profile("3.1.0"),
            ManagementKeyUpdate {
                new_key_bytes: new_key,
                algorithm: ManagementKeyAlgorithm::Aes192,
                touch: ManagementTouchPolicy::Never,
                protect: true,
                pin: Some(Pin::from_bytes(b"123456").unwrap()),
                access: aes_access(),
            },
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn management_key_rotation_preserves_failure_stage_at_every_exchange() {
        let transcript = management_key_protection_transcript();
        assert_eq!(transcript[8].0[..8], hex("00ffffff1b0a9b18"));
        assert!(transcript[13].0.starts_with(&hex("00db3fff235c035fc109")));
        assert!(transcript[17].0.starts_with(&hex("00db3fff0c5c035fff00")));
        for fail_at in 0..transcript.len() {
            let mut calls = 0;
            let update = ManagementKeyUpdate {
                new_key_bytes: [0x42; 24],
                algorithm: ManagementKeyAlgorithm::Aes192,
                touch: ManagementTouchPolicy::Never,
                protect: true,
                pin: Some(Pin::from_bytes(b"123456").unwrap()),
                access: aes_access(),
            };
            assert!(!format!("{update:?}").contains("66, 66"));
            let error = set_management_key_synced(&profile("3.1.0"), update, &mut |command| {
                let index = calls;
                calls += 1;
                assert_eq!(command, transcript[index].0);
                // Model a lost response too: the card may have already
                // applied this command. Never issue a retry or rollback.
                if index == fail_at {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "response lost",
                    ))
                } else {
                    Ok(transcript[index].1.clone())
                }
            })
            .unwrap_err();
            assert_eq!(calls, fail_at + 1);
            let expected_stage = match fail_at {
                0..=4 => None,
                5..=8 => Some(ManagementKeyUpdateStage::ReplaceKey),
                9..=13 => Some(ManagementKeyUpdateStage::StoreProtectedKey),
                14..=17 => Some(ManagementKeyUpdateStage::UpdateMetadata),
                _ => Some(ManagementKeyUpdateStage::ProtectPuk),
            };
            match (error, expected_stage) {
                (PivError::Drive(DriveError::Transport(_)), None) => {}
                (PivError::ManagementKeyUpdate { stage, source }, Some(expected)) => {
                    assert_eq!(stage, expected);
                    assert!(matches!(source, DriveError::Transport(_)));
                }
                (error, expected) => panic!("exchange {fail_at}: {error}; expected {expected:?}"),
            }
        }
    }

    #[test]
    fn removing_protection_clears_flags_even_when_stored_record_is_missing() {
        let transcript = management_key_protection_transcript();
        let mut steps = transcript[..9].to_vec();
        // Existing stored-key flag, but no PRINTED record: a caller with
        // an explicit old key can still replace it and clear the flag.
        steps[1].1 = hex("530580038101039000");
        steps.extend_from_slice(&transcript[14..18]);
        steps.last_mut().unwrap().0 = hex("00db3fff0c5c035fff0053058003810101");
        let mut script = Script {
            transcript: steps.into(),
        };
        set_management_key_synced(
            &profile("3.1.0"),
            ManagementKeyUpdate {
                new_key_bytes: [0x42; 24],
                algorithm: ManagementKeyAlgorithm::Aes192,
                touch: ManagementTouchPolicy::Never,
                protect: false,
                pin: Some(Pin::from_bytes(b"123456").unwrap()),
                access: aes_access(),
            },
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn explicit_protection_resumes_after_stored_key_was_written() {
        // Protection flags and PRINTED are durable, but the PUK still has
        // retries. Authenticate the stored key before the explicit block.
        let key: Vec<u8> = (0..24).collect();
        let mut stored = hex("531c881a8918");
        stored.extend(&key);
        stored.extend([0x90, 0x00]);
        let mut transcript = vec![
            (SELECT.to_vec(), OK.to_vec()),
            (VERIFY_123456.to_vec(), OK.to_vec()),
            (hex("00cb3fff055c035fff0000"), hex("530580038101039000")),
            (hex("00f7008100"), hex("060203019000")),
            (hex("00cb3fff055c035fc10900"), stored),
            (hex("00f7009b00"), hex("01010a9000")),
        ];
        // pin_managed keeps the existing selection for authentication.
        transcript.extend(
            AES_AUTH
                .iter()
                .skip(1)
                .map(|(c, r)| (c.to_vec(), r.to_vec())),
        );
        let mut script = Script {
            transcript: transcript.into(),
        };
        let mut blocked = false;
        let result = complete_pin_managed_key(
            &profile("3.1.0"),
            Pin::from_bytes(b"123456").unwrap(),
            &mut |command| {
                if !script.transcript.is_empty() {
                    return script.exchange(command);
                }
                if !blocked {
                    assert_eq!(&command[..5], &hex("0024008110"));
                    assert_eq!(&command[5..13], b"00000000");
                    assert_eq!(command.len(), 21);
                    assert!(command[13..].iter().all(u8::is_ascii_digit));
                    blocked = true;
                    Ok(hex("63c0"))
                } else {
                    assert_eq!(command, &hex("00f7008100"));
                    Ok(hex("060203009000"))
                }
            },
        )
        .unwrap();
        assert!(blocked);
        assert_eq!(result.as_bytes(), key);
    }

    // --- private-key operations, RNG, batch (libcanokey fixtures) -------------

    fn tlv(tag: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut writer = TlvWriter::new(4096);
        writer.push(Tag::from_bytes(tag).unwrap(), bytes).unwrap();
        writer.into_bytes().as_bytes().to_vec()
    }

    #[test]
    fn sign_places_verify_adjacent_and_returns_der() {
        // Fixture mirrored from canokey-piv's keys.rs signing test: P-256
        // (wire id 0x11), slot 9c, VERIFY immediately before GENERAL
        // AUTHENTICATE.
        let mut ga = hex("0087119c267c2482008120");
        ga.extend([0x42; 32]);
        let mut script = Script::new(&[(SELECT, OK), (VERIFY_123456, OK), (&[], OK)]);
        script.transcript[2] = (ga, hex("7c0a820830060201010201029000"));
        let signature = sign(
            &profile("3.1.0"),
            Slot::Signature,
            Algorithm::EccP256,
            SignInput::Digest(SecretBytes::new(vec![0x42; 32])),
            piv::Access::Pin(Pin::from_bytes(b"123456").unwrap()),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(signature.as_bytes(), &hex("3006020101020102"));
        let mut fixed = vec![0; 64];
        fixed[31] = 1;
        fixed[63] = 2;
        assert_eq!(signature.to_p1363().unwrap(), fixed);
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn derive_and_decrypt_transcripts() {
        // ECDH P-256 over slot 9d (fixture from canokey-piv's keys.rs).
        let inner = tlv(
            &[0x7c],
            &[&[0x82, 0][..], &tlv(&[0x85], &hex(P256_POINT))].concat(),
        );
        let mut command = hex("0087119d");
        command.push(inner.len() as u8);
        command.extend(&inner);
        let mut response = tlv(&[0x7c], &tlv(&[0x82], &[0x43; 32]));
        response.extend(OK);
        let mut script = Script::new(&[(SELECT, OK), (&[], OK)]);
        script.transcript[1] = (command, response);
        let secret = derive(
            &profile("3.1.0"),
            Slot::KeyManagement,
            Algorithm::EccP256,
            hex(P256_POINT),
            piv::Access::None,
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(secret.as_bytes(), &[0x43; 32]);
        assert!(script.transcript.is_empty());

        // RSA-2048 decrypt chains the 266-byte command and reads the reply
        // through GET RESPONSE (mirrored from canokey-piv's keys.rs).
        let inner = tlv(
            &[0x7c],
            &[&[0x82, 0][..], &tlv(&[0x81], &[0x42; 256])].concat(),
        );
        let chunks: Vec<&[u8]> = inner.chunks(255).collect();
        let reply = tlv(&[0x7c], &tlv(&[0x82], &[0x43; 256]));
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = vec![(SELECT.to_vec(), OK.to_vec())];
        for (index, chunk) in chunks.iter().enumerate() {
            let last = index == chunks.len() - 1;
            let mut frame = vec![
                if last { 0 } else { 0x10 },
                0x87,
                0x07,
                0x9d,
                chunk.len() as u8,
            ];
            frame.extend_from_slice(chunk);
            let response = if last {
                // First 200 reply bytes with a 61 00 continuation marker.
                let mut r = reply[..200].to_vec();
                r.extend([0x61, 0]);
                r
            } else {
                OK.to_vec()
            };
            transcript.push((frame, response));
        }
        transcript.push((vec![0, 0xc0, 0, 0, 0], {
            let mut r = reply[200..].to_vec();
            r.extend(OK);
            r
        }));
        let mut script = Script::new(&[]);
        script.transcript = transcript.into();
        let plaintext = decrypt(
            &profile("3.1.0"),
            Slot::KeyManagement,
            Algorithm::Rsa2048,
            SecretBytes::new(vec![0x42; 256]),
            piv::Access::None,
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(plaintext.as_bytes(), &[0x43; 256]);
        assert!(script.transcript.is_empty());
    }

    fn profile_4_0() -> DeviceProfile {
        let mut observed = DeviceObservations::new(b"4.0.0".to_vec());
        observed.piv_version = Some(PivApplicationVersion([6, 1, 0]));
        observed.algorithm_config = Some(
            AlgorithmConfig::parse(&[
                1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x15, 0x54, 0xe3, 0xe6, 0xe2, 0xe5, 0xe8, 0xe9, 0xe4,
                0xe7,
            ])
            .unwrap(),
        );
        DeviceProfile::from_observations(observed).unwrap()
    }

    // Virtual-card 4.0.0 metadata/GA framing with synthetic payloads, using
    // the continuation convention of canokey's tests/piv/streaming.rs.
    fn chained(script: &mut Script, mut command: Vec<u8>, value: Vec<u8>) {
        let mut chunks = value.chunks(256).peekable();
        while let Some(chunk) = chunks.next() {
            let mut response = chunk.to_vec();
            response.extend(if chunks.peek().is_some() {
                &[0x61, 0]
            } else {
                OK
            });
            script.transcript.push_back((command, response));
            command = vec![0, 0xc0, 0, 0, 0];
        }
    }

    #[test]
    fn ssh_rsa4096_legacy_default_uses_one_extended_command() {
        use crate::ssh::{Identity, IdentitySlots};
        let mut obs = DeviceObservations::new(b"2.0.1".to_vec());
        obs.piv_version = Some(PivApplicationVersion([5, 0, 0]));
        let profile = DeviceProfile::from_observations(obs).unwrap();
        let mut metadata = hex("010151020201010301010482020981820200");
        metadata.extend([0xa5; 512]);
        metadata.extend(hex("8203010001"));
        let mut script = Script::new(&[]);
        for _ in 0..2 {
            script
                .transcript
                .push_back((SELECT_LE.to_vec(), OK.to_vec()));
            chained(&mut script, hex("00f7009a00"), metadata.clone());
        }
        script
            .transcript
            .push_back((SELECT_LE.to_vec(), OK.to_vec()));
        // Match the single extended GA in libcanokey tests/piv/legacy.rs.
        let mut command = hex("0087519a00020a7c820206820081820200");
        command
            .extend(crate::x509::rsa_pkcs1v15_encode(HashAlgorithm::Sha256, b"abc", 512).unwrap());
        command.extend([1, 0]);
        let mut reply = hex("7c82020482820200");
        reply.extend([0x42; 512]);
        chained(&mut script, command, reply);
        let mut exchange = |cmd: &[u8]| script.exchange(cmd);
        let id = Identity::read(
            &profile,
            IdentitySlots::Single(Slot::Authentication),
            &mut exchange,
        )
        .unwrap();
        let signature = id.sign(&profile, b"abc", 2, None, &mut exchange).unwrap();
        assert!(signature.ends_with(&[0x42; 512]));
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn ssh_legacy_ed25519_with_protected_map_requires_pin_and_logs_out() {
        use crate::ssh::{Identity, IdentitySlots};
        // 3.0.3 default ID and GA framing from libcanokey tests/piv/legacy.rs.
        let mut obs = DeviceObservations::new(b"3.0.3".to_vec());
        obs.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        let profile = DeviceProfile::from_observations(obs).unwrap();
        let mut metadata = hex("0101e00202030103010104228620");
        metadata.extend([0x22; 32]);
        metadata.extend(OK);
        let get = (&[0, 0xf7, 0, 0x9a, 0][..], metadata.as_slice());
        let mut signature = hex("7c428240");
        signature.extend([0x42; 64]);
        signature.extend(OK);
        let mut script = Script::new(&[
            (SELECT_LE, OK),
            get,
            (SELECT_LE, OK),
            get,
            (SELECT_LE, OK),
            (&hex("0020008008313233343536ffff00"), OK),
            (&hex("0087e09a097c078200810361626300"), &signature),
            (SELECT_LE, OK),
            (&hex("0020ff8000"), OK),
        ]);
        let mut exchange = |cmd: &[u8]| script.exchange(cmd);
        let identity = Identity::read(
            &profile,
            IdentitySlots::Single(Slot::Authentication),
            &mut exchange,
        )
        .unwrap();
        let result = identity
            .sign(
                &profile,
                b"abc",
                0,
                Some(Pin::from_bytes(b"123456").unwrap()),
                &mut exchange,
            )
            .unwrap();
        assert_eq!(
            result,
            [b"\0\0\0\x0bssh-ed25519\0\0\0\x40".as_slice(), &[0x42; 64]].concat()
        );
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn ssh_p256_on_2_0_uses_explicit_le_without_extension_config() {
        use crate::ssh::{Identity, IdentitySlots};
        let mut obs = DeviceObservations::new(b"2.0.0".to_vec());
        obs.piv_version = Some(PivApplicationVersion([5, 0, 0]));
        let profile = DeviceProfile::from_observations(obs).unwrap();
        let mut metadata = hex("0101110202030103010104438641");
        metadata.extend(hex(P256_POINT));
        metadata.extend(OK);
        let get = (&[0, 0xf7, 0, 0x9a, 0][..], metadata.as_slice());
        // RFC 5656 signs SHA-256 for nistp256. This is SHA-256("abc").
        let sign = hex(concat!(
            "0087119a267c2482008120",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad00"
        ));
        let mut script = Script::new(&[
            (SELECT_LE, OK),
            get,
            (SELECT_LE, OK),
            get,
            (SELECT_LE, OK),
            (&hex("0020008008313233343536ffff00"), OK),
            (&sign, &hex("7c0a820830060201010201029000")),
            (&hex("0020ff8000"), OK),
        ]);
        let mut exchange = |cmd: &[u8]| script.exchange(cmd);
        let identity = Identity::read(
            &profile,
            IdentitySlots::Single(Slot::Authentication),
            &mut exchange,
        )
        .unwrap();
        let signature = identity
            .sign(
                &profile,
                b"abc",
                0,
                Some(Pin::from_bytes(b"123456").unwrap()),
                &mut exchange,
            )
            .unwrap();
        assert_eq!(
            signature,
            b"\0\0\0\x13ecdsa-sha2-nistp256\0\0\0\x0a\0\0\0\x01\x01\0\0\0\x01\x02"
        );
        assert!(script.transcript.is_empty());
    }

    const SHA512_ABC: &str = concat!(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    #[test]
    fn ssh_mldsa87_p384_firmware_4_0_composite_signature() {
        let profile = profile_4_0();
        // The NIST P-384 generator in SEC1 format and a synthetic ML-DSA key.
        // Fingerprint and composite digests cross-checked with Python hashlib.
        let mut pq = hex("0101e40202030103010104820a2487820a20");
        pq.extend([0x42; 2592]);
        let ec = hex(concat!(
            "010114020202010301010463866104",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38",
            "5502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc2",
            "9f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f9000"
        ));
        let mut script = Script::new(&[(SELECT, OK), (&hex("00f7009a00"), &ec), (SELECT, OK)]);
        chained(&mut script, hex("00f7009c00"), pq.clone());
        let key = crate::ssh::Identity::read(
            &profile,
            crate::ssh::IdentitySlots::Pair([Slot::Authentication, Slot::Signature]),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(
            key.fingerprint(),
            "SHA256:GLkArnHZLyZndwg/r1LmQftOxduhcKsJSTQwvOhzAyU"
        );

        script.transcript.push_back((SELECT.to_vec(), OK.to_vec()));
        chained(&mut script, hex("00f7009c00"), pq);
        script.transcript.extend(
            Script::new(&[
                (SELECT, OK),
                (&hex("00f7009a00"), &ec),
                (SELECT, OK),
                (VERIFY_123456, OK),
            ])
            .transcript,
        );
        let mut sign = hex("0087e49cad7c81aa82008721");
        sign.extend(b"COMPSIG-MLDSA87-ECDSA-P384-SHA512\x81\x81\x82");
        sign.extend(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\0");
        sign.extend(hex(SHA512_ABC));
        let mut reply = hex("7c82121782821213");
        reply.extend([0x77; 4627]);
        chained(&mut script, sign, reply);
        // The second slot is PIN-once. Its DER r needs a sign octet, s does not.
        script.transcript.push_back((
            hex(concat!(
                "0087149a367c3482008130",
                "d557bef8e655c64290de2ec4d4a464e6be670c9647b90269",
                "c945e35accd4224a93d70098b4e4800185f5ddd73c7d262f"
            )),
            hex("7c0b820930070202008002017f9000"),
        ));
        script
            .transcript
            .push_back((hex("0020ff8000"), OK.to_vec()));
        let signature = key
            .sign(
                &profile,
                b"abc",
                0,
                Some(Pin::from_bytes(b"123456").unwrap()),
                &mut |c| script.exchange(c),
            )
            .unwrap();
        let mut expected = b"\0\0\0\x10ssh-mldsa87-p384\0\0\x12\x1e".to_vec();
        expected.extend([0x77; 4627]);
        expected.extend(hex("000000020080000000017f"));
        assert_eq!(signature, expected);
        assert!(script.transcript.is_empty());
    }

    fn ssh_keys(ed_byte: u8) -> Script {
        let mut script = Script::new(&[(SELECT, OK)]);
        let mut pq = hex("0101e2020203010301010482052487820520");
        pq.extend([0x42; 1312]);
        chained(&mut script, hex("00f7009c00"), pq);
        script.transcript.push_back((SELECT.to_vec(), OK.to_vec()));
        let mut ed = hex("0101e00202030103010104228620");
        ed.extend([ed_byte; 32]);
        chained(&mut script, hex("00f7009a00"), ed);
        script
    }

    #[test]
    fn ssh_pair_rechecks_keys_and_never_replays_a_partial_signature() {
        use crate::ssh::{Identity, IdentityError};
        let profile = profile_4_0();
        let mut setup = ssh_keys(0x22);
        let identity = Identity::read(
            &profile,
            crate::ssh::IdentitySlots::Pair([Slot::Signature, Slot::Authentication]),
            &mut |c| setup.exchange(c),
        )
        .unwrap();
        let sign = |script: &mut Script| {
            identity.sign(
                &profile,
                b"abc",
                0,
                Some(Pin::from_bytes(b"123456").unwrap()),
                &mut |c| script.exchange(c),
            )
        };

        // A changed classical key on the same device must fail before VERIFY.
        assert!(matches!(
            sign(&mut ssh_keys(0x23)),
            Err(IdentityError::Changed)
        ));

        let mut script = ssh_keys(0x22);
        script
            .transcript
            .extend(Script::new(&[(SELECT, OK), (VERIFY_123456, OK)]).transcript);
        let mut message =
            b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\0".to_vec();
        message.extend(hex(SHA512_ABC));
        let mut pq = hex("0087e29ca67c81a38200871e");
        pq.extend(b"COMPSIG-MLDSA44-Ed25519-SHA512\x81\x7f");
        pq.extend(&message);
        chained(&mut script, pq, tlv(&[0x7c], &tlv(&[0x82], &[0x77; 2420])));
        let mut ed = hex("0087e09a867c81838200817f");
        ed.extend(message);
        script.transcript.extend(
            Script::new(&[
                (VERIFY_123456, OK),
                (&ed, &[0x69, 0x85]),
                (SELECT, OK),
                (&[0, 0x20, 0xff, 0x80, 0], OK),
            ])
            .transcript,
        );
        assert!(matches!(sign(&mut script),
            Err(IdentityError::Piv(PivError::Drive(DriveError::Protocol(e))))
            if e.kind == ErrorKind::ConditionsNotSatisfied));
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn decapsulation_uses_the_firmware_ciphertext_tag() {
        let firmware_4 = profile_4_0();
        // IDs and ciphertext tags from canokey-piv's decapsulation fixtures.
        for (profile, algorithm, id, tag, len) in [
            (profile("3.1.0"), Algorithm::MlKem768, 0x57, 0x81, 1088),
            (firmware_4, Algorithm::MlKem512, 0xe5, 0x86, 768),
        ] {
            let ciphertext = vec![0x42; len];
            let mut fields = tlv(&[0x82], &[]);
            fields.extend(tlv(&[tag], &ciphertext));
            let payload = tlv(&[0x7c], &fields);
            let mut script = Script::new(&[(SELECT, OK)]);
            let mut chunks = payload.chunks(255).peekable();
            while let Some(chunk) = chunks.next() {
                let last = chunks.peek().is_none();
                let mut command = vec![
                    if last { 0 } else { 0x10 },
                    0x87,
                    id,
                    0x9d,
                    chunk.len() as u8,
                ];
                command.extend_from_slice(chunk);
                let mut response = if last {
                    tlv(&[0x7c], &tlv(&[0x82], &[0x24; 32]))
                } else {
                    Vec::new()
                };
                response.extend(OK);
                script.transcript.push_back((command, response));
            }
            let ciphertext = SecretBytes::new(ciphertext);
            let mut exchange = |command: &[u8]| script.exchange(command);
            let shared = if algorithm == Algorithm::MlKem768 {
                decapsulate(
                    &profile,
                    Slot::KeyManagement,
                    ciphertext,
                    Access::None,
                    &mut exchange,
                )
            } else {
                decapsulate_with_algorithm(
                    &profile,
                    Slot::KeyManagement,
                    algorithm,
                    ciphertext,
                    Access::None,
                    &mut exchange,
                )
            }
            .unwrap();
            assert_eq!(shared.as_bytes(), &[0x24; 32]);
            assert!(script.transcript.is_empty());
        }
    }

    #[test]
    fn agree_sm2_responder_transcript() {
        // Mirrored from canokey-piv's sm2_agreement.rs: the responder's single
        // GENERAL AUTHENTICATE with both peer points and key length 16.
        const SM2_POINT: &str = concat!(
            "04",
            "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
            "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"
        );
        let mut command = hex("0087559d927c818f820085818a8641");
        command.extend(hex(SM2_POINT));
        command.extend([0x87, 65]);
        command.extend(hex(SM2_POINT));
        command.extend([0x89, 2, 0, 16]);
        let mut response = hex("7c558241");
        response.extend(hex(SM2_POINT));
        response.extend([0x85, 16]);
        response.extend([0x42; 16]);
        response.extend(OK);
        let mut script = Script::new(&[(SELECT, OK), (&[], OK)]);
        script.transcript[1] = (command, response);
        let agreement = agree_sm2(
            &profile("3.1.0"),
            Slot::KeyManagement,
            Sm2AgreementInput {
                role: Sm2Role::Responder,
                peer_static: hex(SM2_POINT),
                peer_ephemeral: hex(SM2_POINT),
                user_id: None,
                peer_id: None,
                key_len: 16,
            },
            piv::Access::None,
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(agreement.key.as_bytes(), &[0x42; 16]);
        assert_eq!(agreement.ephemeral_public, hex(SM2_POINT));
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn random_transcript_and_version_gate() {
        // Fixture mirrored from canokey-piv's discovery.rs: GET VERSION, then
        // chunked GET RESPONSE-style RNG reads (Le = remaining).
        let mut script = Script::new(&[
            (SELECT, OK),
            (&[0, 0xfd, 0, 0, 0], &[6, 0, 0, 0x90, 0]),
            (&[0, 0x84, 0, 0, 3], &[1, 2, 3, 0x90, 0]),
        ]);
        let bytes = random(&profile("3.1.0"), 3, &mut |c| script.exchange(c)).unwrap();
        assert_eq!(bytes.as_bytes(), &[1, 2, 3]);
        assert!(script.transcript.is_empty());

        // PIV application versions below 6 have no RNG command.
        let mut script = Script::new(&[(SELECT, OK), (&[0, 0xfd, 0, 0, 0], &[5, 7, 0, 0x90, 0])]);
        let error = random(&profile("3.1.0"), 1, &mut |c| script.exchange(c)).unwrap_err();
        match error {
            PivError::Drive(DriveError::Protocol(error)) => {
                assert_eq!(error.kind, ErrorKind::UnsupportedFeature)
            }
            other => panic!("unexpected error: {other}"),
        }
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn logout_clears_pin_verification() {
        let mut script = Script::new(&[(SELECT, OK), (&[0, 0x20, 0xff, 0x80, 0], OK)]);
        logout(&profile("3.1.0"), &mut |c| script.exchange(c)).unwrap();
        assert!(script.transcript.is_empty());
    }

    fn batch_generation_fixture() -> (Script, ManagementAuthentication) {
        // Fixture mirrored from canokey-piv's batch.rs: one AES-192 external
        // authentication, then one GENERATE per slot.
        let mut public = hex("7f49438641");
        public.extend(hex(P256_POINT));
        public.extend(OK);
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = AES_AUTH
            .iter()
            .map(|(c, r)| (c.to_vec(), r.to_vec()))
            .collect();
        transcript.push((hex("0047009a05ac03800111"), public.clone()));
        transcript.push((hex("0047009c05ac03800111"), public));
        let mut script = Script::new(&[]);
        script.transcript = transcript.into();
        let auth = ManagementAuthentication::external(
            ManagementKey::from_bytes(
                ManagementKeyAlgorithm::Aes192,
                &(0u8..24).collect::<Vec<_>>(),
            )
            .unwrap(),
        );
        (script, auth)
    }

    #[test]
    fn batch_generate_reports_progress_per_key() {
        let (mut script, auth) = batch_generation_fixture();
        let mut progress = Vec::new();
        let keys = generate_keys(
            &profile("3.1.0"),
            vec![
                KeyParameters::new(Slot::Authentication, Algorithm::EccP256),
                KeyParameters::new(Slot::Signature, Algorithm::EccP256),
            ],
            auth,
            &mut |c| script.exchange(c),
            &mut |done| progress.push(done),
        )
        .unwrap();
        assert_eq!(keys.len(), 2);
        assert!(matches!(keys[0], PublicKey::Ec { .. }));
        assert_eq!(progress, [1, 2]);
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn batch_generation_rejects_empty_and_duplicate_slots_before_io() {
        for slots in [vec![], vec![Slot::Authentication; 2]] {
            let error = generate_keys(
                &profile("3.1.0"),
                slots
                    .into_iter()
                    .map(|slot| KeyParameters::new(slot, Algorithm::EccP256))
                    .collect(),
                batch_generation_fixture().1,
                &mut |_| -> io::Result<Vec<u8>> { panic!("invalid batch caused I/O") },
                &mut |_| panic!("invalid batch reported progress"),
            )
            .unwrap_err();
            assert!(matches!(error, PivError::Drive(DriveError::Protocol(error))
                if error.kind == ErrorKind::InvalidArgument));
        }
    }

    #[test]
    fn batch_generation_delivers_public_key_before_a_later_failure() {
        let (mut script, auth) = batch_generation_fixture();
        script.transcript.back_mut().unwrap().1 = vec![0x69, 0x85];
        let saved = std::cell::Cell::new(0);
        let error = generate_keys_with_progress(
            &profile("3.1.0"),
            vec![
                KeyParameters::new(Slot::Authentication, Algorithm::EccP256),
                KeyParameters::new(Slot::Signature, Algorithm::EccP256),
            ],
            auth,
            &mut |command| {
                if command == hex("0047009c05ac03800111") {
                    assert_eq!(saved.get(), 1, "save first public key before next GENERATE");
                }
                script.exchange(command)
            },
            &mut |done, public| {
                assert!(public.to_spki_der().is_ok());
                saved.set(done);
                Ok::<_, io::Error>(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(error, GenerateKeysError::Operation(PivError::Drive(DriveError::Protocol(error)))
            if error.kind == ErrorKind::ConditionsNotSatisfied)
        );
        assert_eq!(saved.get(), 1);
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn batch_generation_stops_before_next_slot_when_saving_fails() {
        let (mut script, auth) = batch_generation_fixture();
        let error = generate_keys_with_progress(
            &profile("3.1.0"),
            vec![
                KeyParameters::new(Slot::Authentication, Algorithm::EccP256),
                KeyParameters::new(Slot::Signature, Algorithm::EccP256),
            ],
            auth,
            &mut |command| script.exchange(command),
            &mut |done, _| {
                assert_eq!(done, 1);
                Err::<(), _>("disk full")
            },
        )
        .unwrap_err();
        assert!(matches!(error, GenerateKeysError::Callback("disk full")));
        assert_eq!(
            script.transcript.len(),
            1,
            "second key must not be replaced"
        );
    }
}

#[cfg(test)]
mod extended_algorithm_tests {
    use super::*;
    use canokey::compatibility::{AlgorithmConfig, DeviceObservations, PivApplicationVersion};
    use std::collections::VecDeque;
    use std::io;

    struct Script {
        transcript: VecDeque<(Vec<u8>, Vec<u8>)>,
    }
    impl Script {
        fn new(transcript: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
            Script {
                transcript: transcript.into(),
            }
        }
        fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
            let (expected, response) = self
                .transcript
                .pop_front()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "unexpected exchange"))?;
            assert_eq!(command, &expected[..], "command differs from transcript");
            Ok(response)
        }
    }

    /// 3.1.0 profile with the ML-DSA/ML-KEM extension IDs observed enabled.
    fn profile() -> DeviceProfile {
        let mut o = DeviceObservations::new(b"3.1.0".to_vec());
        o.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        o.algorithm_config = Some(
            AlgorithmConfig::parse(&[1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55, 0x56, 0x57])
                .unwrap(),
        );
        DeviceProfile::from_observations(o).unwrap()
    }

    /// 3.1.0 profile without the ML extension IDs (disabled mapping).
    fn profile_without_ml() -> DeviceProfile {
        let mut o = DeviceObservations::new(b"3.1.0".to_vec());
        o.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        o.algorithm_config =
            Some(AlgorithmConfig::parse(&[1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55]).unwrap());
        DeviceProfile::from_observations(o).unwrap()
    }

    const SELECT: &[u8] = &[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8];
    const OK: &[u8] = &[0x90, 0];
    const AES_AUTH: &[(&[u8], &[u8])] = &[
        (SELECT, OK),
        (
            &[0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x81, 0],
            &[
                0x7c, 0x12, 0x81, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x90, 0,
            ],
        ),
        (
            &[
                0, 0x87, 0x0a, 0x9b, 0x14, 0x7c, 0x12, 0x82, 0x10, 0xdd, 0xa9, 0x7c, 0xa4, 0x86,
                0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
            ],
            OK,
        ),
    ];

    fn aes_access() -> Access {
        Access::Management(ManagementAuthentication::external(
            ManagementKey::from_bytes(
                ManagementKeyAlgorithm::Aes192,
                &(0u8..24).collect::<Vec<_>>(),
            )
            .unwrap(),
        ))
    }

    #[test]
    fn mldsa65_seed_import_fixture() {
        // Mirrors canokey-piv's mldsa65_seed_import_writes_seed_and_policy_tlvs.
        let seed: Vec<u8> = (0..32).collect();
        let material = PrivateKeyMaterial::mldsa65_seed(&seed).unwrap();
        let mut expected = vec![0, 0xfe, 0x56, 0x9c, 34, 9, 0x20];
        expected.extend(0..32);
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = AES_AUTH
            .iter()
            .map(|(c, r)| (c.to_vec(), r.to_vec()))
            .collect();
        transcript.push((expected, OK.to_vec()));
        let mut script = Script::new(transcript);
        import_key(
            &profile(),
            KeyParameters::new(Slot::Signature, Algorithm::MlDsa65),
            material,
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn mlkem768_seed_import_fixture() {
        // Mirrors canokey-piv's mlkem768_seed_import_writes_seed_tlv.
        let seed: Vec<u8> = (0..64).collect();
        let material = PrivateKeyMaterial::mlkem768_seed(&seed).unwrap();
        let mut expected = vec![0, 0xfe, 0x57, 0x9d, 0x42, 0x0a, 0x40];
        expected.extend(0..64);
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = AES_AUTH
            .iter()
            .map(|(c, r)| (c.to_vec(), r.to_vec()))
            .collect();
        transcript.push((expected, OK.to_vec()));
        let mut script = Script::new(transcript);
        import_key(
            &profile(),
            KeyParameters::new(Slot::KeyManagement, Algorithm::MlKem768),
            material,
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn sm2_generate_fixture() {
        // SM2 key generation in slot 9A; the public point comes back in 7F49.
        let mut point = vec![4];
        point.extend([7; 64]);
        let mut public = vec![0x7f, 0x49, 0x43, 0x86, 0x41];
        public.extend(&point);
        public.extend(OK);
        let mut transcript: Vec<(Vec<u8>, Vec<u8>)> = AES_AUTH
            .iter()
            .map(|(c, r)| (c.to_vec(), r.to_vec()))
            .collect();
        transcript.push((vec![0, 0x47, 0, 0x9a, 5, 0xac, 3, 0x80, 1, 0x55], public));
        let mut script = Script::new(transcript);
        let key = generate_key(
            &profile(),
            KeyParameters::new(Slot::Authentication, Algorithm::Sm2),
            aes_access(),
            &mut |c| script.exchange(c),
        )
        .unwrap();
        assert_eq!(key.algorithm(), Algorithm::Sm2);
        assert!(script.transcript.is_empty());
    }

    #[test]
    fn ml_import_gate_fails_before_any_io_without_observed_ids() {
        // Mirrors canokey-piv's ml_seed_import_requires_observed_wire_ids.
        let mut calls = 0;
        let error = import_key(
            &profile_without_ml(),
            KeyParameters::new(Slot::Signature, Algorithm::MlDsa65),
            PrivateKeyMaterial::mldsa65_seed(&[0; 32]).unwrap(),
            aes_access(),
            &mut |_| -> io::Result<Vec<u8>> {
                calls += 1;
                unreachable!("the wire-id gate must reject before any exchange")
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            PivError::Drive(DriveError::Protocol(error))
                if error.kind == ErrorKind::CapabilityUnknown
        ));
        assert_eq!(calls, 0);
    }

    #[test]
    fn kem_and_key_agreement_cannot_sign_certificates() {
        assert!(matches!(
            crate::x509::signature_algorithm(Algorithm::MlKem768, None),
            Err(crate::x509::X509Error::NotSigning("ML-KEM-768"))
        ));
        assert!(matches!(
            crate::x509::signature_algorithm(Algorithm::X25519, None),
            Err(crate::x509::X509Error::NotSigning("X25519"))
        ));
        assert_eq!(
            crate::x509::signature_algorithm(Algorithm::Sm2, None)
                .unwrap()
                .oid
                .to_string(),
            "1.2.156.10197.1.501"
        );
        assert_eq!(
            crate::x509::signature_algorithm(Algorithm::MlDsa65, None)
                .unwrap()
                .oid
                .to_string(),
            "2.16.840.1.101.3.4.3.18"
        );
    }
}
