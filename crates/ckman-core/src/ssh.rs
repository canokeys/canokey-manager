//! SSH identities backed by one or two slots on a single PIV application.
//! Public keys and signatures follow RFCs 4253, 5656, 8332 and 8709.
//! Composite signatures follow OpenSSH 10.7's ssh-mldsa-{ecdsa,eddsa}.c.

mod cache;
pub mod verify;
use crate::piv::{
    self, Access, Algorithm, BatchRequest, HashAlgorithm, KnownOrUnknown::Known, MetadataReference,
    Pin, PinPolicy, PivError, PublicKey, SignInput, Slot, StreamingSignInput, TouchPolicy,
};
use crate::Exchange;
use base64ct::{Base64Unpadded, Encoding};
use canokey::{DeviceProfile, SecretBytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Scheme {
    MlDsa87P384,
    MlDsa44Ed25519,
}

impl Scheme {
    fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
        }
    }

    fn name(self) -> &'static [u8] {
        match self {
            Self::MlDsa87P384 => b"ssh-mldsa87-p384",
            Self::MlDsa44Ed25519 => b"ssh-mldsa44-ed25519",
        }
    }

    fn message(self, data: &[u8]) -> Vec<u8> {
        // The outer context is empty. The inner FIPS 204 context is the label.
        let mut m = b"CompositeAlgorithmSignatures2025".to_vec();
        m.extend(self.label());
        m.push(0);
        m.extend(Sha512::digest(data));
        m
    }
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

fn put_mpint(out: &mut Vec<u8>, value: &[u8]) {
    let start = value.iter().position(|&x| x != 0).unwrap_or(value.len());
    let value = &value[start..];
    if value.first().is_some_and(|&x| x >= 0x80) {
        out.extend((value.len() as u32 + 1).to_be_bytes());
        out.push(0);
        out.extend(value);
    } else {
        put_string(out, value);
    }
}

fn blob(name: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    put_string(&mut blob, name);
    put_string(&mut blob, payload);
    blob
}

/// OpenSSH SHA-256 fingerprint of a public key or certificate blob.
pub fn fingerprint(blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        Base64Unpadded::encode_string(&Sha256::digest(blob))
    )
}

/// One explicit identity on the selected device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentitySlots {
    Single(Slot),
    Pair([Slot; 2]),
}

impl IdentitySlots {
    pub fn slots(&self) -> &[Slot] {
        match self {
            Self::Single(slot) => std::slice::from_ref(slot),
            Self::Pair(pair) => pair,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Component {
    #[serde(with = "cache::slot")]
    slot: Slot,
    #[serde(with = "cache::algorithm")]
    algorithm: Algorithm,
    #[serde(with = "cache::Pin")]
    pin: PinPolicy,
    #[serde(with = "cache::Touch")]
    touch: TouchPolicy,
    key_id: [u8; 32],
}

/// The public snapshot pinned at agent startup. A composite always has
/// exactly one classical component and one ML-DSA component.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    serial: Option<Vec<u8>>,
    pq: Option<(Scheme, Component)>,
    classic: Component,
    #[serde(with = "cache::blob")]
    blob: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError<E> {
    #[error(transparent)]
    Piv(#[from] PivError<E>),
    #[error("composite signatures require CanoKey 4.0.x with enabled PIV algorithms")]
    Unsupported,
    #[error("slot {0:02x} does not support this SSH signing algorithm or it is disabled")]
    Algorithm(u8),
    #[error("invalid SSH signature flags (RSA requires SHA-256 or SHA-512)")]
    Flags,
    #[error("unsupported Ed25519 message length for this firmware")]
    Length,
    #[error("slot {0:02x} has no usable public key or unknown PIN/touch policies")]
    Metadata(u8),
    #[error("select two distinct PIV slots containing ML-DSA-87 + P-384 or ML-DSA-44 + Ed25519")]
    InvalidPair,
    #[error("device, public keys or policies changed since agent startup")]
    Changed,
    #[error("PIV PIN required")]
    PinRequired,
}

fn read_key<E>(
    profile: &DeviceProfile,
    slot: Slot,
    exchange: &mut Exchange<E>,
) -> Result<(Component, PublicKey), IdentityError<E>> {
    let metadata = piv::metadata(
        profile,
        MetadataReference::Key(slot),
        Access::None,
        exchange,
    )?;
    let fields = metadata.fields();
    let (Some(key), Some(Known(pin)), Some(Known(touch))) =
        (&fields.public_key, fields.pin_policy, fields.touch_policy)
    else {
        return Err(IdentityError::Metadata(slot.reference()));
    };
    let algorithm = key.algorithm();
    profile
        .piv_sign_decrypt_algorithm_support(algorithm)
        .require()
        .map_err(|_| IdentityError::Algorithm(slot.reference()))?;
    let key_id = Sha256::digest(
        key.to_spki_der()
            .map_err(|_| IdentityError::Metadata(slot.reference()))?,
    )
    .into();
    Ok((
        Component {
            slot,
            algorithm,
            pin,
            touch,
            key_id,
        },
        key.clone(),
    ))
}

fn ecdsa(algorithm: Algorithm) -> Option<(&'static [u8], &'static [u8], HashAlgorithm)> {
    match algorithm {
        Algorithm::EccP256 => Some((b"ecdsa-sha2-nistp256", b"nistp256", HashAlgorithm::Sha256)),
        Algorithm::EccP384 => Some((b"ecdsa-sha2-nistp384", b"nistp384", HashAlgorithm::Sha384)),
        Algorithm::EccP521 => Some((b"ecdsa-sha2-nistp521", b"nistp521", HashAlgorithm::Sha512)),
        _ => None,
    }
}

fn single_blob<E>(slot: Slot, key: &PublicKey) -> Result<Vec<u8>, IdentityError<E>> {
    let invalid = || IdentityError::Algorithm(slot.reference());
    match key {
        PublicKey::Raw {
            algorithm: Algorithm::Ed25519,
            bytes,
        } => Ok(blob(b"ssh-ed25519", bytes)),
        PublicKey::Ec { algorithm, point } => {
            let (name, curve, _) = ecdsa(*algorithm).ok_or_else(invalid)?;
            let valid = match algorithm {
                Algorithm::EccP256 => p256::PublicKey::from_sec1_bytes(point).is_ok(),
                Algorithm::EccP384 => p384::PublicKey::from_sec1_bytes(point).is_ok(),
                Algorithm::EccP521 => p521::PublicKey::from_sec1_bytes(point).is_ok(),
                _ => false,
            };
            if !valid {
                return Err(IdentityError::Metadata(slot.reference()));
            }
            let mut key = blob(name, curve);
            put_string(&mut key, point);
            Ok(key)
        }
        PublicKey::Rsa {
            modulus, exponent, ..
        } if modulus.len() >= 256 => {
            // RFC 8332 keeps the public blob's ssh-rsa name for both SHA-2 variants.
            let mut key = Vec::new();
            put_string(&mut key, b"ssh-rsa");
            put_mpint(&mut key, exponent);
            put_mpint(&mut key, modulus);
            Ok(key)
        }
        _ => Err(invalid()),
    }
}

impl Identity {
    /// Read public metadata without authentication. Pair order is immaterial.
    pub fn read<E>(
        profile: &DeviceProfile,
        slots: IdentitySlots,
        exchange: &mut Exchange<E>,
    ) -> Result<Self, IdentityError<E>> {
        let serial = profile.info().serial().map(Vec::from);
        let slots = match slots {
            IdentitySlots::Single(slot) => {
                let (classic, key) = read_key(profile, slot, exchange)?;
                let blob = single_blob(slot, &key)?;
                return Ok(Self {
                    serial,
                    pq: None,
                    classic,
                    blob,
                });
            }
            IdentitySlots::Pair(slots) => slots,
        };
        if slots[0] == slots[1] {
            return Err(IdentityError::InvalidPair);
        }
        if !profile.piv_uses_new_pqc_tags() {
            return Err(IdentityError::Unsupported);
        }
        let mut first = read_key(profile, slots[0], exchange)?;
        let mut second = read_key(profile, slots[1], exchange)?;
        if matches!(second.0.algorithm, Algorithm::MlDsa44 | Algorithm::MlDsa87) {
            std::mem::swap(&mut first, &mut second);
        }
        let (
            pq,
            PublicKey::Raw {
                bytes: mut payload, ..
            },
        ) = first
        else {
            return Err(IdentityError::InvalidPair);
        };
        let (classic, key) = second;
        let scheme = match (pq.algorithm, key) {
            (
                Algorithm::MlDsa87,
                PublicKey::Ec {
                    algorithm: Algorithm::EccP384,
                    point,
                },
            ) => {
                p384::PublicKey::from_sec1_bytes(&point).map_err(|_| IdentityError::InvalidPair)?;
                put_string(&mut payload, &point);
                Scheme::MlDsa87P384
            }
            (
                Algorithm::MlDsa44,
                PublicKey::Raw {
                    algorithm: Algorithm::Ed25519,
                    bytes,
                },
            ) => {
                payload.extend(bytes);
                Scheme::MlDsa44Ed25519
            }
            _ => return Err(IdentityError::InvalidPair),
        };
        profile
            .streaming_signing_support(pq.algorithm)
            .require()
            .map_err(|_| IdentityError::Unsupported)?;
        Ok(Self {
            serial,
            pq: Some((scheme, pq)),
            classic,
            blob: blob(scheme.name(), &payload),
        })
    }

    /// Canonical slot order for rechecking the live card.
    pub fn slots(&self) -> IdentitySlots {
        match &self.pq {
            Some((_, pq)) => IdentitySlots::Pair([pq.slot, self.classic.slot]),
            None => IdentitySlots::Single(self.classic.slot),
        }
    }

    /// Device serial observed during enrollment, if available.
    pub fn serial(&self) -> Option<&[u8]> {
        self.serial.as_deref()
    }

    pub fn public_blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }

    pub fn comment(&self) -> String {
        let slot = self.classic.slot.reference();
        match &self.pq {
            Some((scheme, pq)) => {
                let (a, b) = match scheme {
                    Scheme::MlDsa87P384 => ("ML-DSA-87", "P-384"),
                    Scheme::MlDsa44Ed25519 => ("ML-DSA-44", "Ed25519"),
                };
                format!("CanoKey PIV {a}@{:02x}+{b}@{slot:02x}", pq.slot.reference())
            }
            None => format!("CanoKey PIV {slot:02x}"),
        }
    }

    /// Detect a reused component even if the same material was imported in two slots.
    pub fn shares_key(&self, other: &Self) -> bool {
        self.classic.key_id == other.classic.key_id
            || matches!((&self.pq, &other.pq), (Some((_, a)), Some((_, b))) if a.key_id == b.key_id)
    }

    pub fn needs_pin(&self) -> bool {
        self.classic.pin != PinPolicy::Never
            || self
                .pq
                .as_ref()
                .is_some_and(|(_, pq)| pq.pin != PinPolicy::Never)
    }

    /// SSH_AGENT_RSA_SHA2_256 and SSH_AGENT_RSA_SHA2_512 are mutually exclusive.
    /// A zero RSA flag would request SHA-1.
    pub fn accepts_flags(&self, flags: u32) -> bool {
        if canokey::key::rsa_len(self.classic.algorithm).is_some() {
            matches!(flags, RSA_SHA2_256 | RSA_SHA2_512)
        } else {
            flags == 0
        }
    }

    /// Recheck the selected snapshot under the same exclusive lease used for
    /// signing. Return a complete SSH signature or fail without replay.
    pub fn sign<E>(
        &self,
        profile: &DeviceProfile,
        data: &[u8],
        flags: u32,
        pin: Option<Pin>,
        exchange: &mut Exchange<E>,
    ) -> Result<Vec<u8>, IdentityError<E>> {
        if !self.accepts_flags(flags) {
            return Err(IdentityError::Flags);
        }
        let slots = self.slots();
        if self.serial.as_deref() != profile.info().serial()
            || Self::read(profile, slots, exchange)? != *self
        {
            return Err(IdentityError::Changed);
        }
        let mut requests = Vec::new();
        let mut verified = false;
        let mut add = |key: &Component, request| -> Result<(), IdentityError<E>> {
            // A firmware default may require a fresh grant.
            if key.pin != PinPolicy::Never && (!verified || key.pin != PinPolicy::Once) {
                requests.push(BatchRequest::VerifyPin(
                    pin.clone().ok_or(IdentityError::PinRequired)?,
                ));
                verified = true;
            }
            requests.push(request);
            Ok(())
        };
        let composite;
        let message = if let Some((scheme, pq)) = &self.pq {
            composite = scheme.message(data);
            add(
                pq,
                BatchRequest::SignStreaming {
                    slot: pq.slot,
                    input: StreamingSignInput::MlDsaWithContext {
                        algorithm: pq.algorithm,
                        message: SecretBytes::new(composite.clone()),
                        context: scheme.label().to_vec(),
                    },
                },
            )?;
            &composite[..]
        } else {
            data
        };
        let (name, request) = self.classic.request(profile, message, flags)?;
        // Batch only permits observed IDs. A single legacy key with readable
        // metadata can use the library's one-attempt default ID policy.
        let results = if self.pq.is_none()
            && profile
                .key_algorithm_support(self.classic.algorithm)
                .support
                == canokey::compatibility::Support::Unknown
        {
            let BatchRequest::Sign {
                slot,
                algorithm,
                input,
            } = request
            else {
                return Err(IdentityError::Algorithm(self.classic.slot.reference()));
            };
            let access = if self.needs_pin() {
                Access::Pin(pin.ok_or(IdentityError::PinRequired)?)
            } else {
                Access::None
            };
            vec![piv::sign_legacy(
                profile, slot, algorithm, input, access, exchange,
            )?]
        } else {
            add(&self.classic, request)?;
            piv::sign_batch(profile, requests, verified, exchange)?
        };
        let (name, mut payload, signature) = match (&self.pq, results.as_slice()) {
            (Some((scheme, _)), [pq, sig]) => (scheme.name(), pq.as_bytes().to_vec(), sig),
            (None, [sig]) => (name, Vec::new(), sig),
            _ => return Err(PivError::protocol(canokey::ErrorKind::InvalidResponse).into()),
        };
        if ecdsa(self.classic.algorithm).is_some() {
            let rs = signature
                .to_p1363()
                .map_err(crate::DriveError::from)
                .map_err(PivError::from)?;
            for value in rs.chunks_exact(rs.len() / 2) {
                put_mpint(&mut payload, value);
            }
        } else {
            payload.extend(signature.as_bytes());
        }
        Ok(blob(name, &payload))
    }
}

impl Component {
    fn request<E>(
        &self,
        profile: &DeviceProfile,
        message: &[u8],
        flags: u32,
    ) -> Result<(&'static [u8], BatchRequest), IdentityError<E>> {
        let algorithm = self.algorithm;
        let slot = self.slot;
        let (name, input): (&[u8], _) = if let Some((name, _, hash)) = ecdsa(algorithm) {
            (
                name,
                SignInput::Digest(SecretBytes::new(hash.hash(message))),
            )
        } else if let Some(width) = canokey::key::rsa_len(algorithm) {
            let (name, hash): (&[u8], _) = match flags {
                RSA_SHA2_256 => (b"rsa-sha2-256", HashAlgorithm::Sha256),
                RSA_SHA2_512 => (b"rsa-sha2-512", HashAlgorithm::Sha512),
                _ => return Err(IdentityError::Flags),
            };
            let block =
                crate::x509::rsa_pkcs1v15_encode(hash, message, width).map_err(PivError::from)?;
            (name, SignInput::RsaEncodedBlock(SecretBytes::new(block)))
        } else if algorithm == Algorithm::Ed25519 {
            if !profile.piv_classic_eddsa_lengths().contains(&message.len()) {
                if message.len() > canokey::piv::MAX_STREAMING_MESSAGE
                    || profile
                        .streaming_signing_support(algorithm)
                        .require()
                        .is_err()
                {
                    return Err(IdentityError::Length);
                }
                return Ok((
                    b"ssh-ed25519",
                    BatchRequest::SignStreaming {
                        slot,
                        input: StreamingSignInput::Ed25519Randomized(SecretBytes::new(
                            message.to_vec(),
                        )),
                    },
                ));
            }
            (
                b"ssh-ed25519",
                SignInput::Message(SecretBytes::new(message.to_vec())),
            )
        } else {
            return Err(IdentityError::Algorithm(slot.reference()));
        };
        Ok((
            name,
            BatchRequest::Sign {
                slot,
                algorithm,
                input,
            },
        ))
    }
}
