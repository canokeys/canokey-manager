//! Strict verification of SSH session signatures and OpenSSH certificates.
//! Certificate signature validity and trust in its issuer are separate checks.
use super::{put_string, Scheme};
use fips204::{
    ml_dsa_44, ml_dsa_87,
    traits::{SerDes, Verifier as _},
};
use rsa::signature::Verifier;
use std::time::{SystemTime, UNIX_EPOCH};

fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (v, rest) = s.split_at_checked(n)?;
    *s = rest;
    Some(v)
}

fn number(s: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(take(s, 4)?.try_into().ok()?))
}

fn long(s: &mut &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(take(s, 8)?.try_into().ok()?))
}

/// Consume a single length-prefixed SSH string.
pub fn string<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = number(s)? as usize;
    take(s, n)
}

/// Public blob type, including any certificate suffix.
pub fn name(mut blob: &[u8]) -> Option<&str> {
    std::str::from_utf8(string(&mut blob)?).ok()
}

fn positive<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    match string(s)? {
        [0, rest @ ..] if *rest.first()? >= 128 => Some(rest),
        bytes @ [1..=127, ..] => Some(bytes),
        _ => None,
    }
}

fn ecdsa(mut sig: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut out = vec![0; 2 * width];
    for field in out.chunks_mut(width) {
        let value = positive(&mut sig)?;
        field[width.checked_sub(value.len())?..].copy_from_slice(value);
    }
    sig.is_empty().then_some(out)
}

fn ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().ok()?).ok()?;
    key.verify_strict(msg, &ed25519_dalek::Signature::from_slice(sig).ok()?)
        .ok()
}

fn p384(point: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()?;
    key.verify(
        msg,
        &p384::ecdsa::Signature::from_slice(&ecdsa(sig, 48)?).ok()?,
    )
    .ok()
}

/// Verify the complete signature, including both components of a hybrid.
/// Accept only plain verification keys. Never recurse through a CA chain.
pub fn signature(mut key: &[u8], msg: &[u8], mut encoded: &[u8]) -> Option<()> {
    let alg = string(&mut key)?;
    let kind = string(&mut encoded)?;
    let sig = string(&mut encoded)?;
    if !encoded.is_empty() || (alg != kind && alg != b"ssh-rsa") {
        return None;
    }
    match alg {
        b"ssh-ed25519" => ed25519(string(&mut key)?, msg, sig)?,
        b"ssh-rsa" => {
            let exponent = positive(&mut key)?;
            let modulus = positive(&mut key)?;
            if exponent.len() > 5
                || !(256..=1024).contains(&modulus.len())
                || sig.len() != modulus.len()
            {
                return None;
            }
            let rsa = rsa::RsaPublicKey::new_with_max_size(
                rsa::BigUint::from_bytes_be(modulus),
                rsa::BigUint::from_bytes_be(exponent),
                8192,
            )
            .ok()?;
            let sig = rsa::pkcs1v15::Signature::try_from(sig).ok()?;
            match kind {
                b"rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(rsa)
                    .verify(msg, &sig)
                    .ok()?,
                b"rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(rsa)
                    .verify(msg, &sig)
                    .ok()?,
                _ => return None,
            }
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let curve = string(&mut key)?;
            if alg.strip_prefix(b"ecdsa-sha2-")? != curve {
                return None;
            }
            let point = string(&mut key)?;
            match curve {
                b"nistp256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .ok()?
                    .verify(
                        msg,
                        &p256::ecdsa::Signature::from_slice(&ecdsa(sig, 32)?).ok()?,
                    )
                    .ok()?,
                b"nistp384" => p384(point, msg, sig)?,
                b"nistp521" => p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .ok()?
                    .verify(
                        msg,
                        &p521::ecdsa::Signature::from_slice(&ecdsa(sig, 66)?).ok()?,
                    )
                    .ok()?,
                _ => return None,
            }
        }
        b"ssh-mldsa44-ed25519" => {
            let scheme = Scheme::MlDsa44Ed25519;
            let m = scheme.message(msg);
            let (pk, ed) = string(&mut key)?.split_at_checked(ml_dsa_44::PK_LEN)?;
            let (pq, classic) = sig.split_at_checked(ml_dsa_44::SIG_LEN)?;
            ed25519(ed, &m, classic)?;
            let pk = ml_dsa_44::PublicKey::try_from_bytes(pk.try_into().ok()?).ok()?;
            pk.verify(&m, pq.try_into().ok()?, scheme.label())
                .then_some(())?;
        }
        b"ssh-mldsa87-p384" => {
            let scheme = Scheme::MlDsa87P384;
            let m = scheme.message(msg);
            let (pk, mut ec) = string(&mut key)?.split_at_checked(ml_dsa_87::PK_LEN)?;
            let (pq, classic) = sig.split_at_checked(ml_dsa_87::SIG_LEN)?;
            p384(string(&mut ec)?, &m, classic)?;
            if !ec.is_empty() {
                return None;
            }
            let pk = ml_dsa_87::PublicKey::try_from_bytes(pk.try_into().ok()?).ok()?;
            pk.verify(&m, pq.try_into().ok()?, scheme.label())
                .then_some(())?;
        }
        _ => return None,
    }
    key.is_empty().then_some(())
}

pub struct Certificate<'a> {
    pub public: Vec<u8>,
    pub issuer: &'a [u8],
    pub principals: Vec<&'a str>,
    pub after: u64,
    pub before: u64,
}

pub fn current(after: u64, before: u64) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .is_ok_and(|now| (after..before).contains(&now.as_secs()))
}

// The same key fields occur in a plain blob and after a certificate's nonce.
pub(super) fn key_fields(kind: &str, input: &mut &[u8]) -> Option<()> {
    let count = match kind {
        "ssh-ed25519" | "ssh-mldsa44-ed25519" | "ssh-mldsa87-p384" => 1,
        "ssh-rsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => 2,
        _ => return None,
    };
    for _ in 0..count {
        if string(input)?.is_empty() {
            return None;
        }
    }
    Some(())
}

/// Parse and verify a v01 or composite certificate. Check validity separately
/// so an expired user certificate can still be replaced or removed offline.
pub fn certificate(blob: &[u8], host: bool) -> Option<Certificate<'_>> {
    let mut s = blob;
    let typ = std::str::from_utf8(string(&mut s)?).ok()?;
    let plain = match typ {
        "ssh-mldsa44-ed25519-cert" | "ssh-mldsa87-p384-cert" => typ.strip_suffix("-cert")?,
        _ if !typ.starts_with("ssh-mldsa") => typ.strip_suffix("-cert-v01@openssh.com")?,
        _ => return None,
    };
    string(&mut s)?; // nonce
    let fields = s;
    key_fields(plain, &mut s)?;
    let mut public = Vec::new();
    put_string(&mut public, plain.as_bytes());
    public.extend_from_slice(&fields[..fields.len() - s.len()]);
    long(&mut s)?; // serial
    if number(&mut s)? != if host { 2 } else { 1 } {
        return None;
    }
    if string(&mut s)?.contains(&0) {
        return None;
    }
    let mut names = string(&mut s)?;
    let mut principals = Vec::new();
    while !names.is_empty() {
        let principal = std::str::from_utf8(string(&mut names)?).ok()?;
        if principal.contains('\0') || principals.len() >= 256 {
            return None;
        }
        principals.push(principal);
    }
    let after = long(&mut s)?;
    let before = long(&mut s)?;
    if after >= before {
        return None;
    }
    for critical in [true, false] {
        let mut entries = string(&mut s)?;
        if host && critical && !entries.is_empty() {
            return None;
        }
        while !entries.is_empty() {
            string(&mut entries)?;
            string(&mut entries)?;
        }
    }
    string(&mut s)?; // reserved
    let issuer = string(&mut s)?;
    let signed = &blob[..blob.len() - s.len()];
    let sig = string(&mut s)?;
    if !s.is_empty() {
        return None;
    }
    signature(issuer, signed, sig)?;
    Some(Certificate {
        public,
        issuer,
        principals,
        after,
        before,
    })
}
