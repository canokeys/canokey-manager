//! Only public slot observations are serializable. Use stable names instead
//! of firmware wire IDs, which can vary across devices and releases.
use super::*;
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

#[derive(Serialize, Deserialize)]
#[serde(remote = "PinPolicy")]
pub(super) enum Pin {
    Default,
    Never,
    Once,
    Always,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "TouchPolicy")]
pub(super) enum Touch {
    Default,
    Never,
    Always,
    Cached,
}

pub(super) mod slot {
    use super::*;
    pub fn serialize<S: Serializer>(slot: &Slot, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{:02x}", slot.reference()))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Slot, D::Error> {
        let value = String::deserialize(de)?;
        match u8::from_str_radix(&value, 16) {
            Ok(0x9a) => Ok(Slot::Authentication),
            Ok(0x9c) => Ok(Slot::Signature),
            Ok(0x9d) => Ok(Slot::KeyManagement),
            Ok(0x9e) => Ok(Slot::CardAuthentication),
            Ok(n @ 0x82..=0x95) => piv::RetiredSlot::new(n - 0x81)
                .map(Slot::Retired)
                .map_err(D::Error::custom),
            _ => Err(D::Error::custom("invalid cached PIV slot")),
        }
    }
}

pub(super) mod algorithm {
    use super::*;
    const NAMES: &[(Algorithm, &str)] = &[
        (Algorithm::Ed25519, "ed25519"),
        (Algorithm::EccP256, "p256"),
        (Algorithm::EccP384, "p384"),
        (Algorithm::EccP521, "p521"),
        (Algorithm::Rsa2048, "rsa2048"),
        (Algorithm::Rsa3072, "rsa3072"),
        (Algorithm::Rsa4096, "rsa4096"),
        (Algorithm::MlDsa44, "ml-dsa44"),
        (Algorithm::MlDsa87, "ml-dsa87"),
    ];
    pub fn serialize<S: Serializer>(
        algorithm: &Algorithm,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let (_, name) = NAMES
            .iter()
            .find(|(alg, _)| alg == algorithm)
            .ok_or_else(|| serde::ser::Error::custom("unsupported SSH algorithm"))?;
        serializer.serialize_str(name)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Algorithm, D::Error> {
        let value = String::deserialize(de)?;
        NAMES
            .iter()
            .find(|(_, name)| *name == value)
            .map(|(alg, _)| *alg)
            .ok_or_else(|| D::Error::custom("unknown cached SSH algorithm"))
    }
}

pub(super) mod blob {
    use super::*;
    use base64ct::Base64;
    pub fn serialize<S: Serializer>(blob: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base64::encode_string(blob))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let value = String::deserialize(de)?;
        if value.len() > 4096 {
            return Err(D::Error::custom("oversized cached public key"));
        }
        let blob = Base64::decode_vec(&value).map_err(D::Error::custom)?;
        // Reject malformed blobs before listing their key type or exporting them.
        let mut input = blob.as_slice();
        let valid = verify::string(&mut input)
            .and_then(|kind| std::str::from_utf8(kind).ok())
            .and_then(|kind| verify::key_fields(kind, &mut input));
        if valid.is_none() || !input.is_empty() {
            return Err(D::Error::custom("invalid cached SSH public key"));
        }
        Ok(blob)
    }
}
