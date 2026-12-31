//! Native age hybrid stanzas. The PIV applet supplies the two independent
//! shared secrets, so the host performs the HPKE-PQ combiner and key schedule.

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use hkdf::{Hkdf, HkdfExtract};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) enum Suite {
    XWing,
    Tagged,
    LegacyTagged,
}

impl Suite {
    pub fn tag(self) -> &'static str {
        match self {
            Self::XWing => "mlkem768x25519",
            Self::Tagged => "mlkem768p256tagv2",
            Self::LegacyTagged => "mlkem768p256tag",
        }
    }

    fn info(self) -> String {
        format!("age-encryption.org/{}", self.tag())
    }

    // age 1.4 hashes the entire hybrid recipient. The original tagged
    // format used only the first four hash bytes of the P-256 component.
    pub fn fingerprint(self, recipient: &[u8], enc: &[u8]) -> Option<[u8; 4]> {
        let (key, len) = match self {
            Self::XWing => return None,
            Self::Tagged => (recipient, 32),
            Self::LegacyTagged => (&recipient[fips203::ml_kem_768::EK_LEN..], 4),
        };
        let mut extract = HkdfExtract::<Sha256>::new(Some(self.info().as_bytes()));
        extract.input_ikm(enc);
        extract.input_ikm(&Sha256::digest(key)[..len]);
        let (tag, _) = extract.finalize();
        Some(tag[..4].try_into().expect("four hash bytes"))
    }

    /// draft-ietf-hpke-pq hybrid KEMs, followed by RFC 9180 §5.1 in
    /// Base mode, HKDF-SHA256 (0x0001), ChaCha20Poly1305 (0x0003).
    /// age seals one file key with sequence number zero and empty AAD.
    pub fn context(self, pq: &[u8], dh: &[u8], ephemeral: &[u8], public: &[u8]) -> Context {
        let (kem, label): (u16, &[u8]) = match self {
            Self::XWing => (0x647a, b"\\.//^\\"),
            Self::Tagged | Self::LegacyTagged => (0x0050, b"MLKEM768-P256"),
        };
        let mut shared = Zeroizing::new([0u8; 32]);
        Sha3_256::new()
            .chain_update(pq)
            .chain_update(dh)
            .chain_update(ephemeral)
            .chain_update(public)
            .chain_update(label)
            .finalize_into((&mut *shared).into());

        let prefix = [b"HPKE-v1HPKE".as_slice(), &kem.to_be_bytes(), &[0, 1, 0, 3]].concat();
        let extract = |label: &[u8], input: &[u8]| {
            Hkdf::<Sha256>::extract(None, &[&prefix[..], label, input].concat()).0
        };
        let psk_id_hash = extract(b"psk_id_hash", &[]);
        let info_hash = extract(b"info_hash", self.info().as_bytes());
        let secret = Hkdf::<Sha256>::new(Some(&*shared), &[&prefix[..], b"secret"].concat());
        let expand = |label: &[u8], out: &mut [u8]| {
            secret
                .expand_multi_info(
                    &[
                        &(out.len() as u16).to_be_bytes(),
                        &prefix,
                        label,
                        &[0],
                        &psk_id_hash,
                        &info_hash,
                    ],
                    out,
                )
                .expect("fixed HPKE key and nonce lengths")
        };
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = Zeroizing::new([0u8; 12]);
        expand(b"key", &mut *key);
        expand(b"base_nonce", &mut *nonce);
        Context {
            cipher: ChaCha20Poly1305::new((&*key).into()),
            nonce,
        }
    }
}

pub(super) struct Context {
    cipher: ChaCha20Poly1305,
    nonce: Zeroizing<[u8; 12]>,
}

impl Context {
    pub fn seal(self, key: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.cipher
            .encrypt((&*self.nonce).into(), key)
            .map_err(|_| "HPKE encryption failed")
    }

    pub fn open(self, body: &[u8]) -> Option<Vec<u8>> {
        self.cipher.decrypt((&*self.nonce).into(), body).ok()
    }
}
