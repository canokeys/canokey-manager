//! Session state lives on one client connection only. A failed bind poisons
//! the entire chain, including later attempts to sign as an unbound client.
use super::policy::{safe_name, Host, Route, Rules};
use ckman_core::ssh::{
    fingerprint,
    verify::{self, string},
};

/// Only a verified session can supply login details to the approval UI.
pub enum Request<'a> {
    Unbound,
    Login {
        user: &'a str,
        route: Option<&'a Route>,
        fingerprint: &'a str,
    },
}

/// A PIN prompt and a missing card can outlast the certificates checked
/// when the client first requested a signature.
pub struct Authorization<'a> {
    pub request: Request<'a>,
    valid_before: u64,
}

impl Authorization<'_> {
    pub fn current(&self) -> bool {
        verify::current(0, self.valid_before)
    }
}

#[derive(Default)]
pub struct Session {
    failed: bool,
    hops: Vec<Binding>,
}

struct Binding {
    key: Vec<u8>,
    id: Vec<u8>,
    forwarded: bool,
    fingerprint: String,
    ca: Option<HostCertificate>,
}

struct HostCertificate {
    issuer: String,
    principals: Vec<String>,
    after: u64,
    before: u64,
}

impl Binding {
    fn matches(&self, host: &Host) -> bool {
        if let Some(cert) = &self.ca {
            let name = host
                .name
                .strip_prefix('[')
                .and_then(|s| s.split_once("]:"))
                .map_or(host.name.as_str(), |(h, _)| h);
            if host.cas.contains(&cert.issuer)
                && cert.principals.iter().any(|p| p.eq_ignore_ascii_case(name))
            {
                return true;
            }
        }
        host.keys.contains(&self.fingerprint)
    }
}

impl Session {
    pub fn bind(&mut self, mut input: &[u8]) -> Option<()> {
        if self.failed {
            return None;
        }
        self.failed = true;
        if self.hops.len() >= 16 || self.hops.last().is_some_and(|h| !h.forwarded) {
            return None;
        }
        let key = string(&mut input)?;
        let id = string(&mut input)?;
        let sig = string(&mut input)?;
        let forwarded = match input {
            [0] => false,
            [1] => true,
            _ => return None,
        };
        if key.len() > 32768
            || !(16..=128).contains(&id.len())
            || self.hops.iter().any(|h| h.id == id)
        {
            return None;
        }
        let ca = if verify::name(key)?.contains("-cert") {
            let cert = verify::certificate(key, true)?;
            if !verify::current(cert.after, cert.before) {
                return None;
            }
            verify::signature(&cert.public, id, sig)?;
            Some(HostCertificate {
                issuer: fingerprint(cert.issuer),
                principals: cert.principals.into_iter().map(str::to_owned).collect(),
                after: cert.after,
                before: cert.before,
            })
        } else {
            verify::signature(key, id, sig)?;
            None
        };
        self.hops.push(Binding {
            key: key.into(),
            id: id.into(),
            forwarded,
            fingerprint: fingerprint(key),
            ca,
        });
        self.failed = false;
        Some(())
    }

    fn path<'a>(&self, rules: &'a Rules, user: Option<&str>) -> Option<&'a Route> {
        let last = self.hops.last()?;
        rules.destinations.iter().find(|path| {
            let eligible = if last.forwarded {
                path.hops.len() > self.hops.len()
            } else {
                path.hops.len() == self.hops.len()
            };
            eligible
                && self
                    .hops
                    .iter()
                    .zip(&path.hops)
                    .all(|(binding, host)| binding.matches(host))
                && user.is_none_or(|u| path.user.as_deref().is_none_or(|expected| u == expected))
        })
    }

    pub fn visible(&self, rules: &Rules) -> bool {
        !self.failed
            && self.hops.iter().all(|h| {
                h.ca.as_ref()
                    .is_none_or(|c| verify::current(c.after, c.before))
            })
            && (self.hops.is_empty()
                || self.path(rules, None).is_some()
                || (rules.destinations.is_empty()
                    && self.hops.len() == 1
                    && !self.hops[0].forwarded))
    }

    pub fn authorize<'a>(
        &'a self,
        rules: &'a Rules,
        requested: &[u8],
        mut data: &'a [u8],
        flags: u32,
    ) -> Option<Authorization<'a>> {
        if !self.visible(rules) {
            return None;
        }
        let mut valid_before = self
            .hops
            .iter()
            .filter_map(|h| h.ca.as_ref().map(|ca| ca.before))
            .min()
            .unwrap_or(u64::MAX);
        let certificate = |blob: &[u8]| rules.certificates.iter().find(|c| c.blob == blob);
        if let Some(cert) = certificate(requested) {
            valid_before = valid_before.min(cert.before);
        }
        let Some(last) = self.hops.last() else {
            return rules.destinations.is_empty().then_some(Authorization {
                request: Request::Unbound,
                valid_before,
            });
        };
        if last.forwarded || string(&mut data)? != last.id || *data.first()? != 50 {
            return None;
        }
        data = &data[1..];
        let user = std::str::from_utf8(string(&mut data)?).ok()?;
        if !safe_name(user) || string(&mut data)? != b"ssh-connection" {
            return None;
        }
        let method = string(&mut data)?;
        if *data.first()? != 1 {
            return None;
        }
        data = &data[1..];
        let alg = std::str::from_utf8(string(&mut data)?).ok()?;
        let signed_key = string(&mut data)?;
        // CertificateFile with a plain IdentityFile can ask the agent for
        // the plain key while the signed userauth message carries its cert.
        if signed_key != requested {
            let cert = certificate(signed_key)?;
            if cert.public != requested || !cert.valid() {
                return None;
            }
            valid_before = valid_before.min(cert.before);
        }
        let name = verify::name(signed_key)?;
        let expected = match (name, flags) {
            ("ssh-rsa", 2) => "rsa-sha2-256",
            ("ssh-rsa", 4) => "rsa-sha2-512",
            ("ssh-rsa-cert-v01@openssh.com", 2) => "rsa-sha2-256-cert-v01@openssh.com",
            ("ssh-rsa-cert-v01@openssh.com", 4) => "rsa-sha2-512-cert-v01@openssh.com",
            (_, 0) => name,
            _ => return None,
        };
        if alg != expected {
            return None;
        }
        match method {
            b"publickey-hostbound-v00@openssh.com" if string(&mut data)? == last.key => {}
            b"publickey" if self.hops.len() == 1 => {}
            _ => return None,
        }
        if !data.is_empty() {
            return None;
        }
        let route = if rules.destinations.is_empty() {
            None
        } else {
            Some(self.path(rules, Some(user))?)
        };
        Some(Authorization {
            request: Request::Login {
                user,
                route,
                fingerprint: &last.fingerprint,
            },
            valid_before,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    fn put(buf: &mut Vec<u8>, data: &[u8]) {
        buf.extend((data.len() as u32).to_be_bytes());
        buf.extend(data);
    }

    // Sign an exchange hash with a disposable host key. A valid signature
    // must be checked independently for every hop, including forwarders.
    fn binding(id: &[u8], forwarded: bool) -> (Vec<u8>, Vec<u8>) {
        let sk = SigningKey::from_slice(&[7; 32]).unwrap();
        let mut key = vec![];
        let kind = b"ecdsa-sha2-nistp256";
        put(&mut key, kind);
        put(&mut key, b"nistp256");
        put(
            &mut key,
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        );
        let sig: Signature = sk.sign(id);
        let mut rs = vec![];
        for bytes in sig.to_bytes().chunks_exact(32) {
            let n = bytes.iter().position(|v| *v != 0).unwrap();
            let mut v = bytes[n..].to_vec();
            if v[0] >= 128 {
                v.insert(0, 0);
            }
            put(&mut rs, &v);
        }
        let mut signature = vec![];
        put(&mut signature, kind);
        put(&mut signature, &rs);
        let mut input = vec![];
        put(&mut input, &key);
        put(&mut input, id);
        put(&mut input, &signature);
        input.push(forwarded.into());
        (key, input)
    }

    #[test]
    fn failed_or_repeated_binding_cannot_fall_back_to_unbound_signing() {
        let (_, mut input) = binding(&[1; 32], true);
        let mut session = Session::default();
        session.bind(&input).unwrap();
        assert!(session.bind(&input).is_none());
        let mut session = Session::default();
        let pos = input.len() - 2;
        input[pos] ^= 1;
        assert!(session.bind(&input).is_none());
        let rules = Rules::default();
        assert!(session.authorize(&rules, b"key", b"arbitrary", 0).is_none());
        assert!(session.bind(&binding(&[2; 32], false).1).is_none());
    }

    #[test]
    fn bound_userauth_requires_the_original_exchange_and_host() {
        let mut session = Session::default();
        let id = [3; 32];
        let (key, input) = binding(&id, false);
        session.bind(&input).unwrap();
        let mut data = vec![];
        put(&mut data, &id);
        data.push(50);
        put(&mut data, b"alice");
        put(&mut data, b"ssh-connection");
        put(&mut data, b"publickey-hostbound-v00@openssh.com");
        data.push(1);
        put(&mut data, b"ecdsa-sha2-nistp256");
        put(&mut data, &key);
        put(&mut data, &key);
        let rules = Rules::default();
        assert!(session.authorize(&rules, &key, &data, 0).is_some());
        data[4] ^= 1;
        assert!(session.authorize(&rules, &key, &data, 0).is_none());
        data[4] ^= 1;
        *data.last_mut().unwrap() ^= 1;
        assert!(session.authorize(&rules, &key, &data, 0).is_none());
        assert!(session.bind(&binding(&[4; 32], false).1).is_none());
    }
}
