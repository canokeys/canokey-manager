//! Native age recipients and the piv-p256 stanza used by age-plugin-yubikey.
//! CanoKey identities bind these public keys to a serial number and slots.

use age_core::{
    format::{FileKey, Stanza, FILE_KEY_BYTES},
    primitives::{aead_decrypt, aead_encrypt, bech32_encode, hkdf},
    secrecy::ExposeSecret,
};
use base64ct::{Base64Unpadded as Base64, Encoding};
use bech32::Hrp;
use canokey::piv::{Algorithm, PublicKey, Slot};
use fips203::{
    ml_kem_768::{EncapsKey, CT_LEN, EK_LEN},
    traits::{Encaps, SerDes},
};
use p256::elliptic_curve::{rand_core::OsRng, sec1::ToEncodedPoint};
use sha2::{Digest, Sha256};
use x25519_dalek as x25519;
use zeroize::Zeroizing;

use super::{hybrid::Suite, parse_slot};

#[derive(PartialEq, Eq)]
enum Curve {
    X25519([u8; 32]),
    P256(p256::PublicKey),
}

#[derive(PartialEq, Eq)]
pub(super) struct Recipient {
    curve: Curve,
    mlkem: Option<Box<[u8; EK_LEN]>>,
}

pub(super) struct Identity {
    pub serial: u32,
    pub slot: Slot,
    pub mlkem_slot: Option<Slot>,
    pub recipient: Recipient,
}

impl Identity {
    // Version 1: version, big-endian serial, PIV reference, public key.
    // Version 2 adds the ML-KEM slot after the curve slot, then the native
    // hybrid recipient bytes. Never interpret a truncated v2 as a v1 key.
    pub fn encode(&self) -> String {
        let mut bytes = vec![if self.mlkem_slot.is_some() { 2 } else { 1 }];
        bytes.extend(self.serial.to_be_bytes());
        bytes.push(self.slot.reference());
        if let Some(slot) = self.mlkem_slot {
            bytes.push(slot.reference());
        }
        bytes.extend(self.recipient.bytes());
        bech32_encode(Hrp::parse_unchecked("age-plugin-canokey-"), &bytes).to_ascii_uppercase()
    }

    pub fn parse(name: &str, bytes: &[u8]) -> Option<Self> {
        let [version, a, b, c, d, slot, rest @ ..] = bytes else {
            return None;
        };
        let slot = parse_slot(&format!("{slot:02x}")).ok()?;
        let (mlkem_slot, key) = match (version, rest) {
            (1, key) => (None, key),
            (2, [kem, key @ ..]) => (Some(parse_slot(&format!("{kem:02x}")).ok()?), key),
            _ => return None,
        };
        let recipient = Recipient::parse(name, key)?;
        if mlkem_slot == Some(slot) || mlkem_slot.is_some() != recipient.is_hybrid() {
            return None;
        }
        Some(Self {
            serial: u32::from_be_bytes([*a, *b, *c, *d]),
            slot,
            mlkem_slot,
            recipient,
        })
    }
}

impl Curve {
    fn x25519(bytes: &[u8]) -> Option<Self> {
        let key = bytes.try_into().ok()?;
        // Reject low-order inputs before exporting a recipient or prompting.
        (x25519::x25519([0; 32], key) != [0; 32]).then_some(Self::X25519(key))
    }

    fn bytes(&self, compressed: bool) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.to_vec(),
            Self::P256(key) => key.to_encoded_point(compressed).as_bytes().to_vec(),
        }
    }

    fn encapsulate(&self, compressed: bool) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        match self {
            Self::X25519(public) => {
                let secret = x25519::EphemeralSecret::random_from_rng(OsRng);
                let peer = x25519::PublicKey::from(&secret);
                let shared = secret.diffie_hellman(&(*public).into());
                (peer.as_bytes().to_vec(), Zeroizing::new(shared.to_bytes()))
            }
            Self::P256(public) => {
                let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
                let peer = secret.public_key().to_encoded_point(compressed);
                let shared = secret.diffie_hellman(public);
                (
                    peer.as_bytes().to_vec(),
                    Zeroizing::new((*shared.raw_secret_bytes()).into()),
                )
            }
        }
    }
}

impl Recipient {
    pub fn from_curve(public: &PublicKey) -> Result<Self, String> {
        let curve = match public {
            PublicKey::Raw {
                algorithm: Algorithm::X25519,
                bytes,
            } => Curve::x25519(bytes).ok_or("invalid X25519 public key")?,
            PublicKey::Ec {
                algorithm: Algorithm::EccP256,
                point,
            } => Curve::P256(
                p256::PublicKey::from_sec1_bytes(point).map_err(|_| "invalid P-256 public key")?,
            ),
            _ => {
                return Err(format!(
                    "expected X25519 or P-256, found {}",
                    super::algorithm_name(public.algorithm())
                ))
            }
        };
        Ok(Self { curve, mlkem: None })
    }

    pub fn with_mlkem(mut self, public: &PublicKey) -> Result<Self, String> {
        let PublicKey::Raw {
            algorithm: Algorithm::MlKem768,
            bytes,
        } = public
        else {
            return Err(format!(
                "expected ML-KEM-768, found {}",
                super::algorithm_name(public.algorithm())
            ));
        };
        self.mlkem = Some(Self::validated_kem(bytes).ok_or("invalid ML-KEM-768 public key")?);
        Ok(self)
    }

    pub fn same_curve_key(&self, other: &Self) -> bool {
        self.curve == other.curve
    }

    fn validated_kem(bytes: &[u8]) -> Option<Box<[u8; EK_LEN]>> {
        let key = EncapsKey::try_from_bytes(bytes.try_into().ok()?).ok()?;
        Some(Box::new(key.into_bytes()))
    }

    pub fn parse(name: &str, bytes: &[u8]) -> Option<Self> {
        if name != "canokey" {
            return None;
        }
        let (mlkem, point) = if bytes.len() >= EK_LEN {
            (
                Some(Self::validated_kem(&bytes[..EK_LEN])?),
                &bytes[EK_LEN..],
            )
        } else {
            (None, bytes)
        };
        let curve = match (mlkem.is_some(), point.len()) {
            (_, 32) => Curve::x25519(point)?,
            (false, 33) | (true, 65) => Curve::P256(p256::PublicKey::from_sec1_bytes(point).ok()?),
            _ => return None,
        };
        Some(Self { curve, mlkem })
    }

    pub fn is_hybrid(&self) -> bool {
        self.mlkem.is_some()
    }

    pub fn algorithm(&self) -> Algorithm {
        match self.curve {
            Curve::X25519(_) => Algorithm::X25519,
            Curve::P256(_) => Algorithm::EccP256,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = self
            .mlkem
            .as_ref()
            .map_or_else(Vec::new, |key| key.to_vec());
        bytes.extend(self.curve.bytes(!self.is_hybrid()));
        bytes
    }

    pub fn encode(&self) -> String {
        let hrp = match (&self.curve, self.is_hybrid()) {
            (Curve::X25519(_), false) => "age",
            (Curve::P256(_), false) => "age1canokey",
            (Curve::X25519(_), true) => "age1pq",
            (Curve::P256(_), true) => "age1tagpq",
        };
        bech32_encode(Hrp::parse_unchecked(hrp), &self.bytes())
    }

    fn fingerprint(&self) -> [u8; 4] {
        Sha256::digest(self.bytes())[..4]
            .try_into()
            .expect("four hash bytes")
    }

    fn wrapping_key(&self, ephemeral: &[u8], shared: &[u8]) -> Zeroizing<[u8; 32]> {
        let label: &[u8] = match self.curve {
            Curve::X25519(_) => b"age-encryption.org/v1/X25519",
            Curve::P256(_) => b"piv-p256",
        };
        let mut salt = ephemeral.to_vec();
        salt.extend(self.bytes());
        Zeroizing::new(hkdf(&salt, label, shared))
    }

    pub fn wrap(&self, file_key: &FileKey) -> Result<Stanza, &'static str> {
        let (ephemeral, dh) = self.curve.encapsulate(!self.is_hybrid());
        if let Some(public) = &self.mlkem {
            let suite = match self.curve {
                Curve::X25519(_) => Suite::XWing,
                Curve::P256(_) => Suite::Tagged,
            };
            let (shared, ciphertext) =
                EncapsKey::try_from_bytes(**public)?.try_encaps_with_rng(&mut OsRng)?;
            let pq = Zeroizing::new(shared.into_bytes());
            let context = suite.context(&*pq, &*dh, &ephemeral, &self.curve.bytes(false));
            let mut enc = ciphertext.into_bytes().to_vec();
            enc.extend(ephemeral);
            let mut args = Vec::new();
            if let Some(tag) = suite.fingerprint(&self.bytes(), &enc) {
                args.push(Base64::encode_string(&tag));
            }
            args.push(Base64::encode_string(&enc));
            return Ok(Stanza {
                tag: suite.tag().into(),
                args,
                body: context.seal(file_key.expose_secret())?,
            });
        }
        let ephemeral_b64 = Base64::encode_string(&ephemeral);
        let (tag, args) = match self.curve {
            Curve::X25519(_) => ("X25519", vec![ephemeral_b64]),
            Curve::P256(_) => (
                "piv-p256",
                vec![Base64::encode_string(&self.fingerprint()), ephemeral_b64],
            ),
        };
        let key = self.wrapping_key(&ephemeral, &*dh);
        Ok(Stanza {
            tag: tag.into(),
            args,
            body: aead_encrypt(&key, file_key.expose_secret()),
        })
    }

    /// Ignore other recipients. Validate a candidate before touching the card.
    pub fn candidate(&self, stanza: &Stanza) -> Result<Option<Peer>, &'static str> {
        let invalid = "invalid age recipient stanza";
        let suite = match (&self.curve, self.is_hybrid(), stanza.tag.as_str()) {
            (Curve::X25519(_), false, "X25519") | (Curve::P256(_), false, "piv-p256") => None,
            (Curve::X25519(_), true, "mlkem768x25519") => Some(Suite::XWing),
            (Curve::P256(_), true, "mlkem768p256tagv2") => Some(Suite::Tagged),
            (Curve::P256(_), true, "mlkem768p256tag") => Some(Suite::LegacyTagged),
            _ => return Ok(None),
        };
        let (tag, encoded, point_len) = match (&self.curve, stanza.args.as_slice()) {
            (Curve::X25519(_), [key]) => (None, key, 32),
            (Curve::P256(_), [tag, key]) => (Some(tag), key, if suite.is_some() { 65 } else { 33 }),
            _ => return Err(invalid),
        };
        if stanza.body.len() != FILE_KEY_BYTES + 16 {
            return Err(invalid);
        }
        // The largest supported encapsulation is ML-KEM-768 plus uncompressed P-256.
        let kem_len = if suite.is_some() { CT_LEN } else { 0 };
        let mut buffer = [0u8; CT_LEN + 65];
        let enc = Base64::decode(encoded, &mut buffer).map_err(|_| invalid)?;
        if enc.len() != kem_len + point_len {
            return Err(invalid);
        }
        let (ciphertext, ephemeral) = enc.split_at(kem_len);
        let card_input = match tag {
            None => {
                Curve::x25519(ephemeral).ok_or(invalid)?;
                ephemeral.to_vec()
            }
            Some(tag) => {
                let mut bytes = [0u8; 4];
                let tag = Base64::decode(tag, &mut bytes).map_err(|_| invalid)?;
                if tag.len() != 4 {
                    return Err(invalid);
                }
                let expected = match suite {
                    Some(s) => s.fingerprint(&self.bytes(), enc).ok_or(invalid)?,
                    None => self.fingerprint(),
                };
                if tag != expected {
                    return Ok(None);
                }
                let point = p256::PublicKey::from_sec1_bytes(ephemeral).map_err(|_| invalid)?;
                point.to_encoded_point(false).as_bytes().to_vec()
            }
        };
        Ok(Some(Peer {
            ephemeral: ephemeral.to_vec(),
            card_input,
            kem: suite.map(|s| (s, ciphertext.to_vec())),
        }))
    }

    pub fn unwrap(
        &self,
        peer: &Peer,
        dh: &[u8],
        pq: Option<&[u8]>,
        body: &[u8],
    ) -> Option<FileKey> {
        let plaintext = Zeroizing::new(match (&peer.kem, pq) {
            (Some((suite, _)), Some(pq)) => suite
                .context(pq, dh, &peer.ephemeral, &self.curve.bytes(false))
                .open(body)?,
            (None, None) if !self.is_hybrid() => {
                let key = self.wrapping_key(&peer.ephemeral, dh);
                aead_decrypt(&key, FILE_KEY_BYTES, body).ok()?
            }
            _ => return None,
        });
        Some(FileKey::init_with_mut(|key| {
            key.copy_from_slice(&plaintext)
        }))
    }
}

pub(super) struct Peer {
    ephemeral: Vec<u8>,
    pub card_input: Vec<u8>,
    pub kem: Option<(Suite, Vec<u8>)>,
}
