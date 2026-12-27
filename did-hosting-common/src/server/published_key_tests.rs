use super::*;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::json;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn multikey_of(secret: &Secret) -> String {
    super::super::revocation::canonical(&secret.get_public_keymultibase().unwrap())
}

fn read(method: Value) -> (Vec<String>, Vec<&'static str>) {
    published_keys(method.as_object().unwrap())
}

fn okp(crv: &str, x: &[u8]) -> Value {
    json!({ "kty": "OKP", "crv": crv, "x": b64(x) })
}

fn akp(alg: &str, public: &[u8]) -> Value {
    json!({ "kty": "AKP", "alg": alg, "pub": b64(public) })
}

fn ec(crv: &str, point: &[u8]) -> Value {
    let half = (point.len() - 1) / 2;
    json!({ "kty": "EC", "crv": crv, "x": b64(&point[1..=half]), "y": b64(&point[1 + half..]) })
}

/// Every key type the service can hold, one key each, as the JWK that
/// publishes it.
fn held() -> Vec<(&'static str, Secret, Value)> {
    let ed = Secret::generate_ed25519(None, None);
    let x = Secret::generate_x25519(None, None).unwrap();
    let p256 = Secret::generate_p256(None, None).unwrap();
    let d44 = Secret::generate_ml_dsa_44(None, None);
    let d65 = Secret::generate_ml_dsa_65(None, None);
    let d87 = Secret::generate_ml_dsa_87(None, None);
    let k1024 = Secret::generate_ml_kem_1024(None, None);
    let xwing = Secret::generate_mlkem768_x25519(None, None);
    let jwks = [
        okp("Ed25519", ed.get_public_bytes()),
        okp("X25519", x.get_public_bytes()),
        ec("P-256", p256.get_public_bytes()),
        akp("ML-DSA-44", d44.get_public_bytes()),
        akp("ML-DSA-65", d65.get_public_bytes()),
        akp("ML-DSA-87", d87.get_public_bytes()),
        akp("ML-KEM-1024", k1024.get_public_bytes()),
        akp("MLKEM768-X25519", xwing.get_public_bytes()),
    ];
    let names = [
        "Ed25519",
        "X25519",
        "P-256",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "ML-KEM-1024",
        "MLKEM768-X25519",
    ];
    names
        .into_iter()
        .zip([ed, x, p256, d44, d65, d87, k1024, xwing])
        .zip(jwks)
        .map(|((name, secret), jwk)| (name, secret, jwk))
        .collect()
}

/// A key is the same key as a JWK, in either multikey encoding, and, for an
/// elliptic curve key, with its point uncompressed.
#[test]
fn every_held_key_type_reads_the_same_from_every_form() {
    for (name, secret, mut jwk) in held() {
        let expected = vec![multikey_of(&secret)];
        let given = secret.get_public_keymultibase().unwrap();
        let (codec, bytes) = affinidi_encoding::decode_multikey_with_codec(&given).unwrap();
        let whole = secret.get_public_bytes();
        for multibase in [
            given.clone(),
            affinidi_encoding::encode_multikey(codec, &bytes),
            affinidi_encoding::encode_multikey_canonical(codec, &bytes),
            affinidi_encoding::encode_multikey(codec, whole),
        ] {
            let (keys, why) = read(json!({ "publicKeyMultibase": multibase }));
            assert_eq!((keys, why.len()), (expected.clone(), 0), "{name}");
        }
        assert_eq!(
            read(json!({ "publicKeyJwk": jwk })),
            (expected.clone(), vec![]),
            "{name}"
        );
        // What a publisher may add beside the key does not hide it, its
        // private half included.
        for (member, value) in [
            ("kid", "k"),
            ("use", "sig"),
            ("d", "AAAA"),
            ("priv", "AAAA"),
        ] {
            jwk[member] = json!(value);
        }
        assert_eq!(
            read(json!({ "publicKeyJwk": jwk })),
            (expected, vec![]),
            "{name}"
        );
    }
}

/// The older raw forms, typed by the method.
#[test]
fn older_raw_forms_are_read_by_the_methods_type() {
    let ed = Secret::generate_ed25519(None, None);
    let x = Secret::generate_x25519(None, None).unwrap();
    let raw58 = |s: &Secret| affinidi_encoding::encode_base58btc(s.get_public_bytes())[1..].into();
    let hexed = |s: &Secret| hex::encode(s.get_public_bytes());
    for (kind, secret) in [
        ("Ed25519VerificationKey2018", &ed),
        ("X25519KeyAgreementKey2019", &x),
    ] {
        let raw: String = raw58(secret);
        for (property, text) in [
            ("publicKeyBase58", raw.clone()),
            ("publicKeyHex", hexed(secret)),
        ] {
            assert_eq!(
                read(json!({ "type": kind, property: text })),
                (vec![multikey_of(secret)], vec![]),
                "{kind} {property}"
            );
            let (keys, why) = read(json!({ "type": "Unknown", property: text }));
            assert!(keys.is_empty() && why.len() == 1, "{property} of no type");
        }
    }
    // As affinidi-did-common reads it: a multikey under the older name.
    let multikey = ed.get_public_keymultibase().unwrap();
    assert_eq!(
        read(json!({ "publicKeyBase58": multikey })).0,
        vec![multikey_of(&ed)]
    );
}

/// Every form a method gives is read: one that reads does not hide another
/// that names a different key, or one that cannot be read.
#[test]
fn a_method_with_two_forms_is_read_by_both() {
    let a = Secret::generate_ed25519(None, None);
    let b = Secret::generate_x25519(None, None).unwrap();
    let multibase = a.get_public_keymultibase().unwrap();
    let (keys, why) = read(json!({
        "publicKeyMultibase": multibase, "publicKeyJwk": okp("X25519", b.get_public_bytes()),
    }));
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&multikey_of(&a)) && keys.contains(&multikey_of(&b)));
    assert!(why.is_empty());
    let (keys, why) = read(json!({ "publicKeyMultibase": multibase, "publicKeyJwk": {} }));
    assert_eq!((keys, why.len()), (vec![multikey_of(&a)], 1));
}

/// Nothing that is not a public key passes for one, or for a method that
/// names no key.
#[test]
fn what_is_not_a_public_key_is_reported() {
    let p256 = Secret::generate_p256(None, None).unwrap();
    let ed = Secret::generate_ed25519(None, None);
    let mut off_curve = ec("P-256", p256.get_public_bytes());
    off_curve["y"] = json!(b64(&[7; 32]));
    let jwks = [
        json!(null),
        json!("text"),
        json!({}),
        json!({ "kty": "OKP", "crv": "Ed25519" }),
        json!({ "kty": "OKP", "crv": "Ed25519", "x": "not base64!" }),
        json!({ "kty": "OKP", "crv": "Ed25519", "x": 7 }),
        okp("Ed25519", &[1; 31]),
        okp("X25519", &[]),
        okp("P-256", &[1; 32]),
        json!({ "kty": "EC", "crv": "P-256", "x": b64(&[1; 32]) }),
        off_curve,
        akp("ML-DSA-65", &[1; 1312]),
        akp("ML-KEM-1024", &[1; 5]),
        akp("HPKE-10-KE", &[1; 5]),
        json!({ "kty": "AKP", "pub": b64(&[1; 1312]) }),
        json!({ "kty": "oct", "k": "AAAA" }),
        json!({ "kty": "RSA" }),
    ];
    for jwk in jwks {
        let (keys, why) = read(json!({ "publicKeyJwk": jwk }));
        assert!(keys.is_empty() && why.len() == 1, "{jwk}: {keys:?} {why:?}");
    }
    let private = ed.get_private_keymultibase().unwrap();
    let raw = affinidi_encoding::encode_base58btc(ed.get_public_bytes());
    let short = affinidi_encoding::encode_multikey(affinidi_encoding::ED25519_PUB, &[1; 31]);
    for method in [
        json!({ "publicKeyMultibase": private }),
        json!({ "publicKeyMultibase": raw }),
        json!({ "publicKeyMultibase": short }),
        json!({ "publicKeyMultibase": "" }),
        json!({ "publicKeyMultibase": 7 }),
        json!({ "publicKeyHex": "00", "type": "Ed25519VerificationKey2018" }),
        json!({ "publicKeyBase58": "z".repeat(100_000), "type": "Ed25519VerificationKey2018" }),
        json!({ "publicKeyPem": "-----BEGIN PUBLIC KEY-----" }),
        json!({ "id": "#key-0", "type": "Multikey" }),
    ] {
        let (keys, why) = read(method.clone());
        assert!(keys.is_empty() && why.len() == 1, "{method}: {why:?}");
    }
}

/// A well-formed key of a type the service cannot hold is neither a key to
/// compare nor a fault.
#[test]
fn a_key_type_never_held_is_no_fault() {
    let mut hpke = vec![4; 97];
    hpke.extend_from_slice(&[1; 1568]);
    for method in [
        json!({ "publicKeyJwk": { "kty": "RSA", "n": b64(&[1; 256]), "e": "AQAB" } }),
        json!({ "publicKeyJwk": okp("Ed448", &[1; 57]) }),
        json!({ "publicKeyJwk": akp("HPKE-10-KE", &hpke) }),
        json!({ "blockchainAccountId": "eip155:1:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb" }),
    ] {
        assert_eq!(read(method.clone()), (vec![], vec![]), "{method}");
    }
}

/// The JWKs a did:webs document gives a role's keys and a revoked key name
/// the keys the service holds.
#[cfg(feature = "method-webs")]
#[test]
fn a_did_webs_role_key_reads_as_the_held_multikey() {
    use crate::server::revocation::RevokedSet;
    use affinidi_did_webs::document::derive_key_role_document;
    use affinidi_did_webs::identifier::DidWebs;
    use affinidi_did_webs::key_roles::{KeyRole, RevokedKey};
    const AID: &str = "ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";

    // CESR: a one-character code over a leading zero byte, a four-character
    // one before a 33-byte point.
    let cesr = |code: &str, raw: &[u8]| match raw.len() {
        32 => format!("{code}{}", &b64(&[&[0], raw].concat())[1..]),
        _ => format!("{code}{}", b64(raw)),
    };
    let ed = Secret::generate_ed25519(None, None);
    let x = Secret::generate_x25519(None, None).unwrap();
    let p256 = Secret::generate_p256(None, None).unwrap();
    let point = compressed(
        affinidi_encoding::P256_PUB,
        p256.get_public_bytes().to_vec(),
    );
    let held = [
        (KeyRole::Operational, cesr("D", ed.get_public_bytes()), &ed),
        (KeyRole::Messaging, cesr("C", x.get_public_bytes()), &x),
        (KeyRole::Attestation, cesr("1AAJ", &point), &p256),
    ];
    let did = format!("did:webs:example.com:{AID}");
    let parsed = DidWebs::parse(&did).unwrap();

    let roles: Vec<_> = held
        .iter()
        .map(|(role, key, _)| (*role, vec![key.clone()]))
        .collect();
    let standing = derive_key_role_document(&parsed, &roles, &[], &[], &[]).unwrap();
    assert!(RevokedSet::in_document(Some(&did), Some(&standing)).is_empty());

    let revoked: Vec<_> = held
        .iter()
        .map(|(_, key, _)| RevokedKey::new(key.clone(), "2026-12-26T00:00:00Z"))
        .collect();
    let document = derive_key_role_document(&parsed, &[], &revoked, &[], &[]).unwrap();
    let set = RevokedSet::in_document(Some(&did), Some(&document));
    set.require_readable().unwrap();
    assert_eq!(set.keys().len(), 3);
    for (_, _, secret) in &held {
        assert!(set.destroyable().contains_secret(secret));
    }
    // The same document under a DID with no validated history only suspends.
    let set = RevokedSet::in_document(Some("did:web:example.com"), Some(&document));
    assert_eq!((set.keys().len(), set.suspended().len()), (0, 3));
}
