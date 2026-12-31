//! Exercise the plugin over age's stdin/stdout protocol with no device.

use std::path::Path;

use age_core::{
    plugin::{Connection, RECIPIENT_V1},
    primitives::{aead_decrypt, hkdf},
};
use base64ct::{Base64Unpadded as Base64, Encoding};
use p256::elliptic_curve::sec1::ToEncodedPoint;

// Encodings exported for test keys with private bytes 2a || 00*31.
const P256_RECIPIENT: &str =
    "age1canokey1qw7c9hve8kxu9r2ps33v9lvvvutcfugq9cr9zy5kp253x00frgrgq6pumm7";
const PLUGIN: &str = env!("CARGO_BIN_EXE_age-plugin-canokey");

#[test]
fn offline_encryption_to_recipient_and_identity() -> std::io::Result<()> {
    let identity =
        "AGE-PLUGIN-CANOKEY-1QYQSYQCYNKR4TP2ZHWLL7RUNJQHL4PP5K3PRTK4GXRX0LVDXK5CQK0X6WQWS2TLRAVE";
    let mut plugin = Connection::open(Path::new(PLUGIN), RECIPIENT_V1)?;
    let file_key = [0x23; 16];
    plugin.unidir_send(|mut phase| {
        phase.send("add-recipient", &[P256_RECIPIENT], &[])?;
        phase.send("add-identity", &[identity], &[])?;
        phase.send("wrap-file-key", &[], &file_key)
    })?;

    let mut private = [0; 32];
    private[0] = 42;
    let mut tags = Vec::new();
    plugin.bidir_receive(&["recipient-stanza", "error"], |stanza, reply| {
        assert_eq!(stanza.tag, "recipient-stanza");
        assert_eq!(stanza.args[0], "0");
        let peer = Base64::decode_vec(stanza.args.last().unwrap()).unwrap();
        let key = match stanza.args[1].as_str() {
            "X25519" => {
                let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
                let shared = x25519_dalek::x25519(private, peer.as_slice().try_into().unwrap());
                let salt = [peer.as_slice(), &public].concat();
                hkdf(&salt, b"age-encryption.org/v1/X25519", &shared)
            }
            "piv-p256" => {
                assert_eq!(stanza.args[2], "/4CVJg");
                let secret = p256::SecretKey::from_slice(&private).unwrap();
                let public = secret.public_key().to_encoded_point(true);
                let ephemeral = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
                let shared =
                    p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), ephemeral.as_affine());
                let salt = [peer.as_slice(), public.as_bytes()].concat();
                hkdf(&salt, b"piv-p256", shared.raw_secret_bytes())
            }
            other => panic!("unexpected stanza {other}"),
        };
        assert_eq!(aead_decrypt(&key, 16, &stanza.body).unwrap(), file_key);
        tags.push(stanza.args[1].clone());
        reply.ok(None)
    })?;
    tags.sort();
    assert_eq!(tags, ["X25519", "piv-p256"]);
    Ok(())
}

#[test]
fn hybrid_encryption_enforces_postquantum_labels() -> std::io::Result<()> {
    use age_core::primitives::bech32_encode;
    use bech32::Hrp;
    use fips203::{
        ml_kem_768::KG,
        traits::{KeyGen, SerDes},
    };

    let (ek, _) = KG::keygen_from_seed([1; 32], [2; 32]);
    let mut bytes = vec![2, 1, 2, 3, 4, 0x9d, 0x82];
    bytes.extend(ek.into_bytes());
    bytes.extend(x25519_dalek::x25519(
        [42; 32],
        x25519_dalek::X25519_BASEPOINT_BYTES,
    ));
    let identity =
        bech32_encode(Hrp::parse_unchecked("age-plugin-canokey-"), &bytes).to_ascii_uppercase();
    for mixed in [false, true] {
        let mut plugin = Connection::open(Path::new(PLUGIN), RECIPIENT_V1)?;
        plugin.unidir_send(|mut phase| {
            phase.send("extension-labels", &[], &[])?;
            phase.send("add-identity", &[&identity], &[])?;
            if mixed {
                phase.send("add-recipient", &[P256_RECIPIENT], &[])?;
            }
            phase.send("wrap-file-key", &[], &[0x23; 16])
        })?;
        let mut labels = Vec::new();
        let mut wrapped = false;
        let mut rejected = false;
        plugin.bidir_receive(&["labels", "recipient-stanza", "error"], |stanza, reply| {
            match stanza.tag.as_str() {
                "labels" => labels = stanza.args,
                "recipient-stanza" => {
                    assert_eq!(stanza.args[1], "mlkem768x25519");
                    wrapped = true;
                }
                "error" => rejected = true,
                _ => unreachable!(),
            }
            reply.ok(None)
        })?;
        assert_eq!(labels, ["postquantum"]);
        assert_eq!((wrapped, rejected), (!mixed, mixed));
    }
    Ok(())
}
