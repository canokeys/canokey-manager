//! Explicit, versioned public enrollment. No prompts, PINs or executable paths.
use super::policy::Rules;
use super::{check_slots, single_target, snapshot, CliResult, Identity, IdentitySlots, Selection};
use canokey::ConnectionMedium;
use ckman_transport::pcsc::Pcsc;
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(remote = "ConnectionMedium")]
enum Link {
    Unknown,
    Usb,
    Nfc,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    version: u8,
    device: Option<u32>,
    reader: Option<String>,
    #[serde(with = "Link")]
    medium: ConnectionMedium,
    pub identities: Vec<Identity>,
    #[serde(default, skip_serializing_if = "Rules::empty")]
    pub rules: Rules,
}

impl Enrollment {
    pub fn read_card(selection: Selection<'_>, slots: &[IdentitySlots]) -> CliResult<Self> {
        check_slots(slots)?;
        if selection.reader.is_some_and(|name| name.trim().is_empty()) {
            return Err("expected a non-empty reader name".into());
        }
        let mut target = single_target(&Pcsc::establish()?, selection)?;
        let identities = snapshot(&mut target, slots)?;
        Ok(Self {
            version: 1,
            rules: Rules::default(),
            // Prefer the enrolled serial for automatic selection, even if
            // another device is attached later. Explicit readers stay pinned.
            device: if selection.reader.is_none() {
                target.serial().or(selection.device)
            } else {
                None
            },
            reader: selection.reader.map(str::to_owned),
            medium: selection.medium,
            identities,
        })
    }

    pub fn selection(&self) -> Selection<'_> {
        Selection {
            device: self.device,
            reader: self.reader.as_deref(),
            medium: self.medium,
        }
    }

    pub fn load(path: &Path) -> CliResult<Self> {
        let bytes = read_private(path)?;
        let cache: Self = serde_json::from_slice(&bytes)?;
        cache.validate()?;
        Ok(cache)
    }

    fn validate(&self) -> CliResult<()> {
        self.rules.validate(&self.identities)?;
        if self.version != self.rules.cache_version()
            || self.identities.is_empty()
            || self.identities.len() > 24
            || (self.device.is_some() && self.reader.is_some())
            || self.reader.as_ref().is_some_and(|s| s.trim().is_empty())
        {
            return Err("invalid or unsupported agent cache".into());
        }
        let slots: Vec<_> = self.identities.iter().map(Identity::slots).collect();
        check_slots(&slots)?;
        for (i, key) in self.identities.iter().enumerate() {
            if key.serial() != self.identities[0].serial()
                || self
                    .device
                    .is_some_and(|n| key.serial() != Some(n.to_be_bytes().as_slice()))
                || self.identities[..i]
                    .iter()
                    .any(|other| key.shares_key(other) || key.public_blob() == other.public_blob())
            {
                return Err("inconsistent cached identities".into());
            }
        }
        Ok(())
    }

    pub fn encode(&mut self) -> CliResult<Vec<u8>> {
        self.version = self.rules.cache_version();
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)?;
        if data.len() > LIMIT as usize {
            return Err("oversized agent cache".into());
        }
        Ok(data)
    }

    pub fn save(&mut self, path: &Path) -> CliResult<()> {
        create_private(path, &self.encode()?)
    }

    pub fn report(&self) {
        for identity in &self.identities {
            eprintln!("{} {}", identity.comment(), identity.fingerprint());
        }
    }
}

pub(super) fn create_private(path: &Path, data: &[u8]) -> CliResult<()> {
    write_private(path, data, false)
}

pub(super) fn write_private(path: &Path, data: &[u8], replace: bool) -> CliResult<()> {
    let parent = std::path::absolute(path)?;
    let mut file = tempfile::NamedTempFile::new_in(parent.parent().ok_or("missing parent")?)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .map_err(|e| format!("cannot create {}: {}", path.display(), e.error))?;
    Ok(())
}

const LIMIT: u64 = 256 * 1024;
pub(super) fn read_private(path: &Path) -> CliResult<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != Uid::effective().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "expected a private regular file owned by you: {}",
            path.display()
        )
        .into());
    }

    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() > LIMIT as usize {
        return Err("oversized agent file".into());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn enrollment_never_replaces_files_or_follows_links() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("identity");
        let link = dir.path().join("alias");
        create_private(&file, b"existing").unwrap();
        symlink(&file, &link).unwrap();
        assert!(create_private(&file, b"changed").is_err());
        assert!(create_private(&link, b"changed").is_err());
        assert!(read_private(&link).is_err());
        assert_eq!(read_private(&file).unwrap(), b"existing");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private(&file).is_err());
    }
}
