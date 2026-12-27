//! The public keys a verification method publishes, read by key material.
//!
//! One key has several published forms: a multikey (`publicKeyMultibase`, in
//! base58btc or base64url), a `publicKeyJwk`, and the older
//! `publicKeyBase58` and `publicKeyHex`. A did:webs document gives every key
//! as a JWK, while this service holds and compares multikeys, so each form is
//! read here into the one canonical multikey ([`super::revocation::canonical`]).
//!
//! A form that cannot be read is reported, never skipped: what that means is
//! the caller's decision ([`super::revocation::RevokedSet::in_document`]).

use affinidi_encoding::Codec;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

/// What one published form gives.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// A public key, as a canonical multikey.
    Key(String),
    /// A well-formed public key with no multikey form (RSA, Ed448, X448,
    /// `HPKE-10-KE`, SLH-DSA), or an account address instead of a key: no
    /// key this service can hold, so nothing to compare.
    NeverHeld,
}

/// The public keys `method` publishes, canonical and without duplicates, and
/// why each published form that cannot be read cannot be. Every form is read:
/// a method giving two is not trusted to give the same key twice. The reasons
/// carry no value of the document but property names from a fixed list.
pub(crate) fn published_keys(method: &Map<String, Value>) -> (Vec<String>, Vec<&'static str>) {
    let kind = method.get("type").and_then(Value::as_str).unwrap_or("");
    let mut keys = Vec::new();
    let mut unreadable = Vec::new();
    let mut forms = 0;
    for (property, value) in method {
        let read = match property.as_str() {
            "publicKeyMultibase" => value
                .as_str()
                .and_then(multikey)
                .ok_or("its publicKeyMultibase is not a public multikey"),
            "publicKeyJwk" => jwk(value).ok_or("its publicKeyJwk is not a public key"),
            "publicKeyBase58" => value
                .as_str()
                .and_then(|text| base58(kind, text))
                .ok_or("its publicKeyBase58 is not a public key of its type"),
            "publicKeyHex" => value
                .as_str()
                .and_then(|text| hex_key(kind, text))
                .ok_or("its publicKeyHex is not a public key of its type"),
            "blockchainAccountId" | "ethereumAddress" => Ok(Read::NeverHeld),
            other if other.starts_with("publicKey") => {
                Err("it gives its public key in a form this service does not read")
            }
            _ => continue,
        };
        forms += 1;
        match read {
            Ok(Read::Key(key)) if !keys.contains(&key) => keys.push(key),
            Ok(_) => {}
            Err(why) => unreadable.push(why),
        }
    }
    if forms == 0 {
        unreadable.push("it gives no public key");
    }
    (keys, unreadable)
}

/// A public multikey of a known key type, with that type's key length. An
/// unknown multicodec is not read as a key: an older raw key in multibase
/// decodes as one.
fn multikey(text: &str) -> Option<Read> {
    let (codec, bytes) = affinidi_encoding::decode_multikey_with_codec(text).ok()?;
    key(codec, bytes)
}

fn key(codec: u64, bytes: Vec<u8>) -> Option<Read> {
    let bytes = compressed(codec, bytes);
    let known = Codec::from_u64(codec);
    let length = if known.is_public() {
        known.expected_key_length()
    } else {
        KEMS.iter().find(|(c, _)| *c == codec).map(|(_, len)| *len)
    };
    (length == Some(bytes.len()))
        .then(|| Read::Key(affinidi_encoding::encode_multikey_canonical(codec, &bytes)))
}

/// The key-encapsulation keys, whose multicodecs [`Codec`] does not name:
/// (multicodec, public key length). The lengths differ, so a JWK's `pub` is
/// told apart by its length whichever of the draft JOSE names `alg` uses.
const KEMS: [(u64, usize); 4] = [
    (
        affinidi_encoding::ML_KEM_512_PUB,
        affinidi_encoding::ML_KEM_512_PUB_LEN,
    ),
    (
        affinidi_encoding::ML_KEM_768_PUB,
        affinidi_encoding::ML_KEM_768_PUB_LEN,
    ),
    (
        affinidi_encoding::ML_KEM_1024_PUB,
        affinidi_encoding::ML_KEM_1024_PUB_LEN,
    ),
    // ML-KEM-768 and X25519, one after the other.
    (
        affinidi_crypto::mlkem768_x25519::MULTICODEC_PUB,
        affinidi_encoding::ML_KEM_768_PUB_LEN + 32,
    ),
];

/// The compressed SEC1 form of an uncompressed elliptic curve point of
/// `codec`, which is how a multikey and this service's own keys give it. Any
/// other key is returned as it is.
pub(crate) fn compressed(codec: u64, bytes: Vec<u8>) -> Vec<u8> {
    let coordinate = match Codec::from_u64(codec) {
        Codec::P256Pub | Codec::Secp256k1Pub => 32,
        Codec::P384Pub => 48,
        Codec::P521Pub => 66,
        _ => return bytes,
    };
    if bytes.len() != 1 + 2 * coordinate || bytes[0] != 0x04 {
        return bytes;
    }
    let mut out = vec![0x02 | (bytes[2 * coordinate] & 1)];
    out.extend_from_slice(&bytes[1..=coordinate]);
    out
}

/// A `publicKeyJwk`. A private member it may carry is ignored: the public
/// half still names the key.
fn jwk(jwk: &Value) -> Option<Read> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let bytes = |name: &str| URL_SAFE_NO_PAD.decode(text(name)?).ok();
    match text("kty")? {
        "OKP" => {
            let x = bytes("x")?;
            match text("crv")? {
                "Ed25519" => key(affinidi_encoding::ED25519_PUB, x),
                "X25519" => key(affinidi_encoding::X25519_PUB, x),
                "Ed448" => (x.len() == 57).then_some(Read::NeverHeld),
                "X448" => (x.len() == 56).then_some(Read::NeverHeld),
                _ => None,
            }
        }
        // affinidi-did-common decodes it, and checks the point is on the curve.
        "EC" => {
            let method: affinidi_did_common::verification_method::VerificationMethod =
                serde_json::from_value(serde_json::json!({
                    "id": "did:example:method#key",
                    "type": "JsonWebKey",
                    "controller": "did:example:method",
                    "publicKeyJwk": {
                        "kty": "EC", "crv": text("crv")?, "x": text("x")?, "y": text("y")?,
                    },
                }))
                .ok()?;
            let (codec, point) = method.decode_public_key().ok()?;
            key(codec, point)
        }
        "AKP" => {
            let public = bytes("pub")?;
            match text("alg")? {
                "ML-DSA-44" => key(affinidi_encoding::ML_DSA_44_PUB, public),
                "ML-DSA-65" => key(affinidi_encoding::ML_DSA_65_PUB, public),
                "ML-DSA-87" => key(affinidi_encoding::ML_DSA_87_PUB, public),
                // A P-384 point and an ML-KEM-1024 key; it has no multikey form.
                "HPKE-10-KE" => (public.len() == 97 + affinidi_encoding::ML_KEM_1024_PUB_LEN)
                    .then_some(Read::NeverHeld),
                alg if alg.starts_with("SLH-DSA-") => Some(Read::NeverHeld),
                _ => {
                    let (codec, _) = KEMS.iter().find(|(_, len)| *len == public.len())?;
                    key(*codec, public)
                }
            }
        }
        "RSA" => (bytes("n").is_some() && bytes("e").is_some()).then_some(Read::NeverHeld),
        _ => None,
    }
}

/// The longest raw key [`base58`] and [`hex_key`] read: an uncompressed
/// 256-bit point. Base58 decoding is quadratic, and the text is the
/// document's.
const MAX_RAW_LEN: usize = 65;

/// `publicKeyBase58`: a raw key whose type is the method's, or, as
/// affinidi-did-common reads it, a multikey.
fn base58(kind: &str, text: &str) -> Option<Read> {
    if let Some(read) = multikey(text) {
        return Some(read);
    }
    if text.len() > MAX_RAW_LEN * 3 / 2 {
        return None;
    }
    raw(
        kind,
        affinidi_encoding::decode_base58btc(&format!("z{text}")).ok()?,
    )
}

/// `publicKeyHex`: a raw key whose type is the method's.
fn hex_key(kind: &str, text: &str) -> Option<Read> {
    if text.len() > MAX_RAW_LEN * 2 {
        return None;
    }
    raw(kind, hex::decode(text).ok()?)
}

/// A raw key, by the suite the method's `type` names
/// (`Ed25519VerificationKey2018`, `X25519KeyAgreementKey2019`, …).
fn raw(kind: &str, bytes: Vec<u8>) -> Option<Read> {
    let codec = [
        ("Ed25519", affinidi_encoding::ED25519_PUB),
        ("X25519", affinidi_encoding::X25519_PUB),
        ("EcdsaSecp256k1", affinidi_encoding::SECP256K1_PUB),
        ("EcdsaSecp256r1", affinidi_encoding::P256_PUB),
    ]
    .iter()
    .find(|(suite, _)| kind.starts_with(suite))?
    .1;
    key(codec, bytes)
}

#[cfg(test)]
#[path = "published_key_tests.rs"]
mod tests;
