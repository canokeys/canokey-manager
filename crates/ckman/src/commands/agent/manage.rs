//! Offline enrollment edits and explicit live-card refreshes.
use super::{
    cache::write_private, check_slots, policy, service, AgentCommand, CliResult, Enrollment,
    Identity, IdentitySlots,
};
use base64ct::{Base64, Encoding};
use ckman_core::ssh::verify;
use std::path::Path;

fn index(keys: &[Identity], slots: IdentitySlots) -> CliResult<usize> {
    let reversed = match slots {
        IdentitySlots::Pair([a, b]) => IdentitySlots::Pair([b, a]),
        _ => slots,
    };
    keys.iter()
        .position(|key| [slots, reversed].contains(&key.slots()))
        .ok_or_else(|| "identity is not enrolled".into())
}

pub fn list(cache: &Enrollment) {
    for key in &cache.identities {
        println!(
            "{} {} {}",
            key.comment(),
            verify::name(key.public_blob()).unwrap_or("unknown"),
            key.fingerprint()
        );
        for cert in cache
            .rules
            .certificates
            .iter()
            .filter(|c| c.public == key.public_blob())
        {
            println!(
                "  {} {} ({} until Unix time {})",
                verify::name(&cert.blob).unwrap_or("certificate"),
                ckman_core::ssh::fingerprint(&cert.blob),
                if cert.valid() { "valid" } else { "inactive" },
                cert.before
            );
        }
    }
    for path in &cache.rules.destinations {
        println!("Destination: {}", path.label());
    }
}

fn export(cache: &Enrollment, slots: IdentitySlots, certificate: bool) -> CliResult<()> {
    let key = &cache.identities[index(&cache.identities, slots)?];
    let blob = if certificate {
        cache
            .rules
            .cert(key)
            .ok_or("no current certificate for this identity")?
            .blob
            .as_slice()
    } else {
        key.public_blob()
    };
    println!(
        "{} {} {}",
        verify::name(blob).ok_or("invalid public key")?,
        Base64::encode_string(blob),
        key.comment()
    );
    Ok(())
}

pub fn execute(command: &AgentCommand, standalone: Option<&Path>) -> CliResult<()> {
    let managed = service::cache_path();
    let path = match standalone {
        Some(path) => path,
        None => managed.as_deref().map_err(|e| e.to_string())?,
    };
    let editing = !matches!(
        command,
        AgentCommand::List { .. } | AgentCommand::Export { .. }
    );
    let _lock = if editing {
        if let (Some(file), Ok(installed)) = (standalone, managed.as_deref()) {
            if installed.try_exists()? && installed.canonicalize()? == file.canonicalize()? {
                return Err("omit --cache to update the installed agent and reload it".into());
            }
        }
        Some(service::lock(path)?)
    } else {
        None
    };
    let mut cache = Enrollment::load(path)?;
    let defaults = service::Changes::default();
    let mut changes = &defaults;
    match command {
        AgentCommand::List { .. } => {
            list(&cache);
            return Ok(());
        }
        AgentCommand::Export {
            identity,
            certificate,
            ..
        } => return export(&cache, *identity, *certificate),
        AgentCommand::Remove { identity, .. } => {
            check_slots(identity)?;
            for &slots in identity {
                let key = cache.identities.remove(index(&cache.identities, slots)?);
                cache
                    .rules
                    .certificates
                    .retain(|c| c.public != key.public_blob());
            }
            if cache.identities.is_empty() {
                return Err("cannot remove the last identity. Uninstall the agent or delete the standalone cache".into());
            }
        }
        AgentCommand::Add {
            identity,
            certificate,
            ..
        } => {
            let mut slots = cache
                .identities
                .iter()
                .map(Identity::slots)
                .collect::<Vec<_>>();
            slots.extend(identity);
            let fresh = Enrollment::read_card(cache.selection(), &slots)?;
            if !fresh.identities.starts_with(&cache.identities) {
                return Err("existing enrollment changed. Check the card and refresh changed slots explicitly".into());
            }
            cache.identities = fresh.identities;
            let options = policy::Options {
                certificate: certificate.clone(),
                ..Default::default()
            };
            cache.rules.apply(&options, &cache.identities, false)?;
        }
        AgentCommand::Update {
            identity,
            options,
            clear_certificates,
            clear_destinations,
            settings,
            ..
        } => {
            changes = settings;
            if !identity.is_empty() {
                let indices = identity
                    .iter()
                    .map(|&s| index(&cache.identities, s))
                    .collect::<CliResult<Vec<_>>>()?;
                let fresh = Enrollment::read_card(cache.selection(), identity)?;
                for (i, k) in indices.into_iter().zip(fresh.identities) {
                    if k.serial() != cache.identities[i].serial() {
                        return Err("device serial changed. Re-enroll the card".into());
                    }
                    cache.identities[i] = k;
                }
            }
            if *clear_certificates {
                cache.rules.certificates.clear();
            }
            if *clear_destinations {
                cache.rules.destinations.clear();
            }
            cache
                .rules
                .certificates
                .retain(|c| cache.identities.iter().any(|k| k.public_blob() == c.public));
            cache.rules.apply(options, &cache.identities, true)?;
        }
        _ => unreachable!(),
    }
    let data = cache.encode()?;
    if standalone.is_some() {
        write_private(path, &data, true)?;
    } else {
        service::update(&data, changes)?;
    }
    list(&cache);
    Ok(())
}
