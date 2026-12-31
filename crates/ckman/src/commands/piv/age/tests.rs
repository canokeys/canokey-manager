use super::*;
use base64ct::{Base64Unpadded as Base64, Encoding};
use canokey::compatibility::{AlgorithmConfig, DeviceObservations, PivApplicationVersion};

fn decode(text: &str) -> Vec<u8> {
    Base64::decode_vec(text).unwrap()
}

fn identity(slot: Slot, public: &str) -> Identity {
    Identity {
        serial: 16909060,
        slot,
        mlkem_slot: None,
        recipient: Recipient::parse("canokey", &decode(public)).unwrap(),
    }
}

#[test]
fn native_age_x25519_with_piv_pin_3_1_0() {
    // Native stanza from Go age 1.4.0. Shared secret and file key checked
    // independently with OpenSSL via Python cryptography (scalar 2a || 00*31).
    let identity = identity(
        Slot::KeyManagement,
        "h1WFQru//w+TkC/6hDS0QjXaqDDM/7GmtTALPNpwHQU",
    );
    let stanza = Stanza {
        tag: "X25519".into(),
        args: vec!["8soJWee9Ime056HjRLliBRQdEpvS0L0QxOdu1i5tmF4".into()],
        body: decode("4atXNA8iYyMc4T3rtBcRYPVHxr5s54B/DNUtTKHIUbc"),
    };
    let mut obs = DeviceObservations::new(b"3.1.0".to_vec());
    obs.piv_version = Some(PivApplicationVersion([5, 7, 0]));
    obs.algorithm_config = Some(
        AlgorithmConfig::parse(&[1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55, 0x56, 0x57]).unwrap(),
    );
    let profile = DeviceProfile::from_observations(obs).unwrap();

    let mut command = vec![0, 0x87, 0xe1, 0x9d, 38, 0x7c, 36, 0x82, 0, 0x85, 32];
    command.extend(decode(&stanza.args[0]));
    let mut response = vec![0x7c, 34, 0x82, 32];
    response.extend(decode("z9QSYfhWccotjeUFbJ6Xi35Q/d6BPrkfSAmLyH/jPDQ"));
    response.extend([0x90, 0]);
    let mut script = [
        (command.as_slice(), &[0x69, 0x82][..]),
        (&[0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8], &[0x90, 0]),
        (b"\0\x20\0\x80\x08123456\xff\xff", &[0x90, 0]),
        (&command, &response),
    ]
    .into_iter();
    let mut exchange = |apdu: &[u8]| {
        let (expected, reply) = script.next().expect("unexpected APDU");
        assert_eq!(apdu, expected);
        Ok(reply.to_vec())
    };
    let key = identity
        .unwrap_file(0, 0, &[stanza], |peer| {
            peer.derive(&profile, &mut exchange, || Ok("123456".to_owned().into()))
        })
        .ok()
        .flatten()
        .expect("age stanza must unwrap");
    assert_eq!(
        key.expose_secret().as_slice(),
        decode("xNYohmKA6JvE+efEtYeXHQ")
    );
    assert!(script.next().is_none());
}

#[test]
fn piv_p256_filters_before_card_io_and_authenticates_file_key() {
    // OpenSSL-checked piv-p256 fixture. The card needs uncompressed SEC1,
    // while age uses the compressed encoding in both the stanza and HKDF.
    let identity = identity(
        parse_slot("82").unwrap(),
        "A72C3Zk9jcKNQYRiwv2MZxeE8QAuBlESlgqpEz3pGgaA",
    );
    let mut file = [Stanza {
        tag: "piv-p256".into(),
        args: vec![
            "AAAAAA".into(),
            "A76IHO4iAfPcYtXsT5FivSGGD8I3OgZpjyJo+o5WZ9Im".into(),
        ],
        body: decode("hsbOnZuzlw7Thica8v52hE4urJ1D76CV/nftiqnNL1s"),
    }];
    assert!(matches!(
        identity.unwrap_file(0, 0, &file, |_| panic!("wrong fingerprint")),
        Ok(None)
    ));
    file[0].args[0] = "/4CVJg".into();
    let derive = |peer: CardInput<'_>| {
        assert_eq!(peer.data, decode("BL6IHO4iAfPcYtXsT5FivSGGD8I3OgZpjyJo+o5WZ9ImCxvjNagxZ9KKcuFq039Fxz3E3R3y+ymgOAyBx2NzP50"));
        Ok(SecretBytes::new(decode(
            "gvC/4ojFaeetDq92lVArfIsClaNFmlFNKFYf9ow7yWY",
        )))
    };
    let key = identity
        .unwrap_file(0, 0, &file, derive)
        .ok()
        .flatten()
        .expect("valid stanza");
    assert_eq!(
        key.expose_secret().as_slice(),
        decode("usFgt/58tvCdZ7lsyyn22g")
    );
    file[0].body[0] ^= 1;
    assert!(matches!(
        identity.unwrap_file(0, 0, &file, derive),
        Ok(None)
    ));
    file[0].body.pop();
    assert!(matches!(
        identity.unwrap_file(0, 0, &file, |_| panic!("wrong size")),
        Err(identity::Error::Stanza { .. })
    ));
}

#[test]
fn go_age_hybrid_stanzas_require_both_slots() {
    use age_core::format::read::age_stanza;
    use fips203::{
        ml_kem_768::{CipherText, KG},
        traits::{Decaps, KeyGen, SerDes},
    };
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    // Go age 1.4.0 Recipient.Wrap([0x23; 16]) with the two public keys
    // derived by filippo.io/hpke v0.4.0 from the test seed 00..1f.
    let mut seed = [0; 96];
    sha3::Shake256::default()
        .chain((0..32).collect::<Vec<_>>())
        .finalize_xof()
        .read(&mut seed);
    let (ek, dk) = KG::keygen_from_seed(
        seed[..32].try_into().unwrap(),
        seed[32..64].try_into().unwrap(),
    );
    let scalar: [u8; 32] = seed[64..].try_into().unwrap();
    let p256 = p256::SecretKey::from_slice(&scalar).unwrap();
    let kem_slot = parse_slot("82").unwrap();
    let kem = PublicKey::Raw {
        algorithm: Algorithm::MlKem768,
        bytes: ek.into_bytes().to_vec(),
    };
    for (public, fixture) in [
        (
            PublicKey::Raw {
                algorithm: Algorithm::X25519,
                bytes: x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec(),
            },
            include_str!("../../../../tests/fixtures/mlkem768x25519.stanza"),
        ),
        (
            PublicKey::Ec {
                algorithm: Algorithm::EccP256,
                point: p256
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            },
            include_str!("../../../../tests/fixtures/mlkem768p256tagv2.stanza"),
        ),
    ] {
        let identity = Identity {
            serial: 16909060,
            slot: Slot::KeyManagement,
            mlkem_slot: Some(kem_slot),
            recipient: Recipient::from_card(&public, Some(&kem)).unwrap(),
        };
        let fixture = fixture.replace("\r\n", "\n");
        let stanza: Stanza = age_stanza(fixture.as_bytes()).unwrap().1.into();
        let derive = |input: CardInput<'_>| {
            let shared = match (input.slot, input.algorithm) {
                (Slot::KeyManagement, Algorithm::X25519) => {
                    x25519_dalek::x25519(scalar, input.data.try_into().unwrap()).to_vec()
                }
                (Slot::KeyManagement, Algorithm::EccP256) => {
                    let point = p256::PublicKey::from_sec1_bytes(input.data).unwrap();
                    p256::ecdh::diffie_hellman(p256.to_nonzero_scalar(), point.as_affine())
                        .raw_secret_bytes()
                        .to_vec()
                }
                (slot, Algorithm::MlKem768) if slot == kem_slot => {
                    let ct = CipherText::try_from_bytes(input.data.try_into().unwrap()).unwrap();
                    dk.try_decaps(&ct).unwrap().into_bytes().to_vec()
                }
                _ => panic!("wrong slot or algorithm"),
            };
            Ok(SecretBytes::new(shared))
        };
        let file = [stanza];
        let key = identity
            .unwrap_file(0, 0, &file, derive)
            .ok()
            .flatten()
            .expect("Go age stanza");
        assert_eq!(key.expose_secret(), &[0x23; 16]);
        let wrong_kem = |input: CardInput<'_>| {
            if input.slot == kem_slot {
                Ok(SecretBytes::new(vec![0x55; 32]))
            } else {
                derive(input)
            }
        };
        assert!(matches!(
            identity.unwrap_file(0, 0, &file, wrong_kem),
            Ok(None)
        ));
    }
}
