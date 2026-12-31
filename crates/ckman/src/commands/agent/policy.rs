//! Certificates and complete, explicitly enrolled host-key paths.
use super::{CliResult, Identity};
use base64ct::{Base64, Base64Unpadded, Encoding};
use ckman_core::ssh::{fingerprint, verify};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn decode(s: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(s)
        .or_else(|_| Base64Unpadded::decode_vec(s))
        .ok()
}

fn public_blob(kind: &str, encoded: &str) -> CliResult<Vec<u8>> {
    let blob = decode(encoded).ok_or("invalid SSH public key encoding")?;
    if verify::name(&blob) != Some(kind) {
        return Err("SSH key type and blob disagree".into());
    }
    Ok(blob)
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
pub struct Cert {
    pub blob: Vec<u8>,
    pub public: Vec<u8>,
    after: u64,
    pub before: u64,
}

impl Serialize for Cert {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base64::encode_string(&self.blob))
    }
}

impl TryFrom<String> for Cert {
    type Error = &'static str;
    fn try_from(encoded: String) -> Result<Self, Self::Error> {
        let blob = decode(&encoded).ok_or("invalid certificate encoding")?;
        let cert = verify::certificate(&blob, false)
            .ok_or("invalid SSH user certificate or CA signature")?;
        Ok(Self {
            public: cert.public,
            after: cert.after,
            before: cert.before,
            blob,
        })
    }
}
impl Cert {
    pub fn valid(&self) -> bool {
        verify::current(self.after, self.before)
    }
    fn load(path: &Path) -> CliResult<Self> {
        let data = fs::read_to_string(path)?;
        let mut fields = data.split_whitespace();
        let kind = fields.next().ok_or("empty certificate")?;
        let cert = Self::try_from(fields.next().ok_or("missing certificate body")?.to_owned())?;
        if verify::name(&cert.blob) != Some(kind) || data.trim().lines().count() != 1 {
            return Err("expected one OpenSSH user certificate".into());
        }
        if !cert.valid() {
            return Err("certificate is expired or not yet valid".into());
        }
        Ok(cert)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub hops: Vec<Host>,
    pub user: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub name: String,
    pub keys: Vec<String>,
    pub cas: Vec<String>,
}

pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_[]:%+".contains(&c))
}

fn matches_host(field: &str, name: &str) -> bool {
    if let Some(hash) = field.strip_prefix("|1|") {
        let Some((salt, tag)) = hash.split_once('|') else {
            return false;
        };
        let (Some(salt), Some(tag)) = (decode(salt), decode(tag)) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<sha1::Sha1>::new_from_slice(&salt) else {
            return false;
        };
        mac.update(name.as_bytes());
        return mac.verify_slice(&tag).is_ok();
    }
    !field.contains(['!', '*', '?']) && field.split(',').any(|host| host.eq_ignore_ascii_case(name))
}

impl Host {
    fn lookup(name: &str, known: &str) -> CliResult<Self> {
        if !safe_name(name) {
            return Err("use an exact host name, IP address or [host]:port".into());
        }
        let mut host = Host {
            name: name.into(),
            keys: vec![],
            cas: vec![],
        };
        for line in known.lines() {
            let mut words = line.split_whitespace();
            let Some(first) = words.next() else { continue };
            if first.starts_with('#') {
                continue;
            }
            let (marker, names) = if first.starts_with('@') {
                (first, words.next().unwrap_or(""))
            } else {
                ("", first)
            };
            if marker == "@revoked" && names.contains(['!', '*', '?']) {
                return Err("cannot evaluate wildcard revocations. Use a dedicated known_hosts file with exact entries".into());
            }
            if !matches_host(names, name) {
                continue;
            }
            let key = public_blob(
                words.next().ok_or("missing host key type")?,
                words.next().ok_or("missing host key")?,
            )?;
            let list = match marker {
                "" => &mut host.keys,
                "@cert-authority" => &mut host.cas,
                _ => return Err(format!("revoked or unsupported entry for {name}").into()),
            };
            list.push(fingerprint(&key));
        }
        if host.keys.is_empty() && host.cas.is_empty() {
            return Err(format!("no pinned key for {name} in known_hosts").into());
        }
        Ok(host)
    }
}

impl Route {
    fn parse(text: &str, known: &str) -> CliResult<Self> {
        let mut hops = Vec::new();
        let mut user = None;
        for part in text.split('>') {
            if user.is_some() || hops.len() >= 16 {
                return Err("only the last of up to 16 hosts may specify a user".into());
            }
            let host = if let Some((login, host)) = part.split_once('@') {
                if !safe_name(login) {
                    return Err("invalid destination user".into());
                }
                user = Some(login.into());
                host
            } else {
                part
            };
            hops.push(Host::lookup(host, known)?);
        }
        Ok(Self { hops, user })
    }
    pub fn label(&self) -> String {
        let mut names = self.hops.iter().map(|h| h.name.clone()).collect::<Vec<_>>();
        if let (Some(user), Some(last)) = (&self.user, names.last_mut()) {
            *last = format!("{user}@{last}");
        }
        names.join(" > ")
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub certificates: Vec<Cert>,
    pub destinations: Vec<Route>,
}

#[derive(Default, clap::Args)]
pub struct Options {
    /// OpenSSH user certificate matching an enrolled key. Repeat for other keys.
    #[arg(long, value_name = "FILE")]
    pub certificate: Vec<PathBuf>,
    /// Allow an exact [user@]host or jump>[user@]host path. Repeat for alternatives.
    #[arg(long, value_name = "PATH")]
    pub destination: Vec<String>,
    /// Source of trusted host keys for --destination. Defaults to ~/.ssh/known_hosts.
    #[arg(long, requires = "destination", value_name = "FILE")]
    pub known_hosts: Option<PathBuf>,
}

impl Rules {
    pub fn empty(&self) -> bool {
        self.certificates.is_empty() && self.destinations.is_empty()
    }

    // Older workers must reject caches whose restrictions they cannot enforce.
    pub fn cache_version(&self) -> u8 {
        if self.empty() {
            1
        } else {
            2
        }
    }

    pub fn validate(&self, keys: &[Identity]) -> CliResult<()> {
        let mut total = 0;
        for (i, c) in self.certificates.iter().enumerate() {
            total += c.blob.len();
            if !keys.iter().any(|k| k.public_blob() == c.public)
                || self.certificates[..i]
                    .iter()
                    .any(|prev| prev.public == c.public)
            {
                return Err("certificate must match exactly one enrolled key without a duplicate certificate".into());
            }
        }
        if total > 128 * 1024 {
            return Err("certificate payload too large".into());
        }
        for path in &self.destinations {
            if path.hops.is_empty()
                || path.hops.len() > 16
                || path.user.as_ref().is_some_and(|u| !safe_name(u))
                || path
                    .hops
                    .iter()
                    .any(|h| !safe_name(&h.name) || (h.keys.is_empty() && h.cas.is_empty()))
            {
                return Err("invalid cached destination path".into());
            }
        }
        Ok(())
    }
    pub fn apply(&mut self, options: &Options, keys: &[Identity], replace: bool) -> CliResult<()> {
        let mut seen = Vec::new();
        for path in &options.certificate {
            let cert = Cert::load(path)?;
            if seen.contains(&cert.public) {
                return Err("multiple certificates for the same key".into());
            }
            seen.push(cert.public.clone());
            self.certificates.retain(|c| c.public != cert.public);
            self.certificates.push(cert);
        }
        if !options.destination.is_empty() {
            if !replace && !self.destinations.is_empty() {
                return Err(
                    "cannot override cached destination constraints. Use agent update or re-enroll"
                        .into(),
                );
            }
            let path = match &options.known_hosts {
                Some(p) => p.clone(),
                None => PathBuf::from(std::env::var_os("HOME").ok_or("missing HOME")?)
                    .join(".ssh/known_hosts"),
            };
            let known = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            self.destinations = options
                .destination
                .iter()
                .map(|s| Route::parse(s, &known))
                .collect::<CliResult<_>>()?;
        }
        self.validate(keys)
    }

    pub fn cert(&self, key: &Identity) -> Option<&Cert> {
        self.certificates
            .iter()
            .find(|c| c.public == key.public_blob() && c.valid())
    }
}
