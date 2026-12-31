//! The read-only subset of RFC 9987 needed by OpenSSH.
use super::{
    policy::Rules,
    session::{Authorization, Session},
};
use ckman_core::ssh::{verify::string, Identity};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 256 * 1024;
const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

fn put(out: &mut Vec<u8>, value: &[u8]) {
    out.extend((value.len() as u32).to_be_bytes());
    out.extend(value);
}

fn reply(
    frame: &[u8],
    keys: &[Identity],
    rules: &Rules,
    session: &mut Session,
    sign: &mut impl FnMut(&Identity, &[u8], u32, &Authorization<'_>) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match frame {
        [REQUEST_IDENTITIES] => {
            out.push(IDENTITIES_ANSWER);
            if !session.visible(rules) {
                return Some(vec![IDENTITIES_ANSWER, 0, 0, 0, 0]);
            }
            let mut count = keys.len() as u32;
            out.extend(0u32.to_be_bytes());
            for key in keys {
                if let Some(cert) = rules.cert(key) {
                    count += 1;
                    put(&mut out, &cert.blob);
                    put(
                        &mut out,
                        format!("{} certificate", key.comment()).as_bytes(),
                    );
                }
                put(&mut out, key.public_blob());
                put(&mut out, key.comment().as_bytes());
            }
            out[1..5].copy_from_slice(&count.to_be_bytes());
        }
        [SIGN_REQUEST, rest @ ..] => {
            let mut input = rest;
            let requested = string(&mut input)?;
            let data = string(&mut input)?;
            // Require exactly one flags word and an advertised identity before prompting.
            let flags = u32::from_be_bytes(input.try_into().ok()?);
            let key = keys.iter().find(|key| {
                key.public_blob() == requested
                    || rules.cert(key).is_some_and(|c| c.blob == requested)
            })?;
            if !key.accepts_flags(flags) {
                return None;
            }
            let context = session.authorize(rules, requested, data, flags)?;
            out.push(SIGN_RESPONSE);
            put(&mut out, &sign(key, data, flags, &context)?);
        }
        [27, rest @ ..] => {
            let mut input = rest;
            if string(&mut input)? != b"session-bind@openssh.com" {
                return None;
            }
            session.bind(input)?;
            out.push(6);
        }
        _ => return None,
    }
    (out.len() <= MAX_FRAME).then_some(out)
}

pub(super) fn handle(
    mut stream: impl Read + Write,
    keys: &[Identity],
    rules: &Rules,
    mut sign: impl FnMut(&Identity, &[u8], u32, &Authorization<'_>) -> Option<Vec<u8>>,
) -> io::Result<()> {
    let mut session = Session::default();
    loop {
        let mut header = [0; 4];
        stream.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Unsupported add-identity requests may contain private material.
        let mut frame = Zeroizing::new(vec![0; len]);
        stream.read_exact(&mut frame)?;
        let out =
            reply(&frame, keys, rules, &mut session, &mut sign).unwrap_or_else(|| vec![FAILURE]);
        stream.write_all(&(out.len() as u32).to_be_bytes())?;
        stream.write_all(&out)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    use canokey::compatibility::{
        AlgorithmConfig, DeviceObservations, DeviceProfile, PivApplicationVersion,
    };
    use ckman_core::{piv::Slot, ssh::IdentitySlots};

    // Firmware 3.1.0 GET METADATA transcripts with synthetic public keys.
    fn keys() -> [Identity; 2] {
        let mut obs = DeviceObservations::new(b"3.1.0".to_vec());
        obs.piv_version = Some(PivApplicationVersion([5, 7, 0]));
        obs.algorithm_config = Some(
            AlgorithmConfig::parse(&[1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55, 0x56, 0x57])
                .unwrap(),
        );
        let profile = DeviceProfile::from_observations(obs).unwrap();
        let mut ed = vec![1, 1, 0xe0, 2, 2, 2, 1, 4, 34, 0x86, 32];
        ed.extend([0x42; 32]);
        let mut rsa = vec![1, 1, 7, 2, 2, 3, 1, 4, 0x82, 1, 9, 0x81, 0x82, 1, 0];
        rsa.extend([0xd3; 256]);
        rsa.extend([0x82, 3, 1, 0, 1]);
        [(Slot::Authentication, ed), (Slot::Signature, rsa)].map(|(slot, mut response)| {
            let mut script = vec![(vec![0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], vec![0x90, 0])];
            let mut command = vec![0, 0xf7, 0, slot.reference(), 0];
            if response.len() > 256 {
                let tail = response.split_off(256);
                response.extend([0x61, 0]);
                script.push((command, response));
                command = vec![0, 0xc0, 0, 0, 0];
                response = tail;
            }
            response.extend([0x90, 0]);
            script.push((command, response));
            let mut script = script.into_iter();
            Identity::read(&profile, IdentitySlots::Single(slot), &mut |cmd| {
                let (expected, response) = script.next().unwrap();
                assert_eq!(cmd, expected);
                Ok::<_, io::Error>(response)
            })
            .unwrap()
        })
    }

    fn reply(
        frame: &[u8],
        keys: &[Identity],
        sign: &mut impl FnMut(&Identity, &[u8], u32, &Authorization<'_>) -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        super::reply(
            frame,
            keys,
            &Rules::default(),
            &mut Session::default(),
            sign,
        )
    }

    fn request(key: &Identity, flags: u32) -> Vec<u8> {
        let mut request = vec![SIGN_REQUEST];
        put(&mut request, key.public_blob());
        put(&mut request, b"data");
        request.extend(flags.to_be_bytes());
        request
    }

    #[test]
    fn reject_unmatched_and_malformed_requests_before_authorization() {
        let keys = keys();
        let mut frame = request(&keys[0], 0);
        let mut never = |_: &Identity, _: &[u8], _: u32, _: &Authorization<'_>| {
            panic!("must not prompt or sign")
        };
        assert!(reply(&frame, &keys[1..], &mut never).is_none());
        for end in 0..frame.len() {
            assert!(reply(&frame[..end], &keys, &mut never).is_none());
        }
        frame.push(0);
        assert!(reply(&frame, &keys, &mut never).is_none());
        assert!(reply(&request(&keys[0], 2), &keys, &mut never).is_none());
        for flags in [0, 1, 6, 8] {
            assert!(reply(&request(&keys[1], flags), &keys, &mut never).is_none());
        }
    }

    #[test]
    fn route_rsa_sha2_to_the_matching_identity() {
        let keys = keys();
        for flags in [2, 4] {
            let response = reply(
                &request(&keys[1], flags),
                &keys,
                &mut |identity, data, selected, _| {
                    assert_eq!(identity, &keys[1]);
                    assert_eq!(data, b"data");
                    assert_eq!(selected, flags);
                    Some(b"sig".to_vec())
                },
            )
            .unwrap();
            assert_eq!(response, b"\x0e\0\0\0\x03sig");
        }
    }

    #[test]
    fn unknown_extension_keeps_the_connection_usable() {
        let keys = keys();
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut input = Vec::new();
        let mut extension = vec![27];
        put(&mut extension, b"unknown@example.com");
        put(&mut input, &extension);
        put(&mut input, &[REQUEST_IDENTITIES]);
        input.extend(u32::MAX.to_be_bytes());
        client.write_all(&input).unwrap();
        let error = handle(server, &keys, &Rules::default(), |_, _, _, _| {
            panic!("unexpected sign")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let mut replies = Vec::new();
        client.read_to_end(&mut replies).unwrap();
        let mut input = replies.as_slice();
        assert_eq!(string(&mut input).unwrap(), [FAILURE]);
        let mut list = string(&mut input).unwrap();
        assert_eq!(&list[..5], &[IDENTITIES_ANSWER, 0, 0, 0, 2]);
        list = &list[5..];
        for key in keys {
            assert_eq!(string(&mut list).unwrap(), key.public_blob());
            assert_eq!(string(&mut list).unwrap(), key.comment().as_bytes());
        }
        assert!(list.is_empty());
    }
}
