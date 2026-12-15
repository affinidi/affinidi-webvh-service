//! ML-DSA and did:webvh: a log may publish ML-DSA-44/65/87 verification
//! methods in its documents, and is registered and served with them, but its
//! own proofs, update keys and witnesses stay Ed25519 (did:webvh 1.0 signs
//! with `eddsa-jcs-2022` only).

use std::sync::Arc;
use std::time::Duration;

use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::witness::{Witness, Witnesses};
use didwebvh_rs::{DIDWebVHState, Multibase, parameters::Parameters};
use serde_json::{Value, json};

use super::{servable_did_log, verify_did_log_and_witness_proofs, verify_did_log_for_publish};

/// The ML-DSA parameter sets, each with the multicodec its Multikey carries
/// and the size of its public key.
fn ml_dsa_keys(seed: u8) -> [(&'static str, Secret, u64, usize); 3] {
    [
        (
            "ML-DSA-44",
            Secret::generate_ml_dsa_44(None, Some(&[seed; 32])),
            affinidi_encoding::ML_DSA_44_PUB,
            1312,
        ),
        (
            "ML-DSA-65",
            Secret::generate_ml_dsa_65(None, Some(&[seed; 32])),
            affinidi_encoding::ML_DSA_65_PUB,
            1952,
        ),
        (
            "ML-DSA-87",
            Secret::generate_ml_dsa_87(None, Some(&[seed; 32])),
            affinidi_encoding::ML_DSA_87_PUB,
            2592,
        ),
    ]
}

/// A key whose `id` is the did:key verification method a log entry's proof
/// names: `did:key:z…#z…` for Ed25519, `did:key:u…#vm` for ML-DSA
/// (w3c-ccg/did-key-spec#78).
fn as_did_key(mut key: Secret) -> Secret {
    let did = format!("did:key:{}", key.get_public_multikey().unwrap());
    key.id = affinidi_encoding::did_key::vm_id(&did).unwrap();
    key
}

fn ed25519_key() -> Secret {
    as_did_key(Secret::generate_ed25519(None, None))
}

fn update_keys(keys: &[&Secret]) -> Option<Arc<Vec<Multibase>>> {
    Some(Arc::new(
        keys.iter()
            .map(|k| Multibase::new(k.get_public_keymultibase().unwrap()))
            .collect(),
    ))
}

/// A DID document with the Ed25519 key `signer` as `#key-0` and each of
/// `published` as a further Multikey listed under `authentication` and
/// `assertionMethod`.
fn document(signer: &Secret, published: &[(&str, String)]) -> Value {
    let did = "did:webvh:{SCID}:example.com";
    let mut methods = vec![json!({
        "id": format!("{did}#key-0"),
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": signer.get_public_keymultibase().unwrap(),
    })];
    let mut refs = vec![json!(format!("{did}#key-0"))];
    for (fragment, multikey) in published {
        methods.push(json!({
            "id": format!("{did}#{fragment}"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey,
        }));
        refs.push(json!(format!("{did}#{fragment}")));
    }
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": methods,
        "authentication": refs,
        "assertionMethod": refs,
    })
}

fn to_jsonl(state: &DIDWebVHState) -> String {
    state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// For each parameter set, a log whose document publishes an ML-DSA
/// Multikey — signed, as did:webvh requires, by an Ed25519 update key — is
/// accepted on the write path, passes the edge's whole-log check, and is
/// served byte for byte, the key's encoding intact.
#[tokio::test]
async fn a_document_publishing_an_ml_dsa_key_is_registered_and_served() {
    for (name, ml_dsa, codec, key_len) in ml_dsa_keys(11) {
        let multikey = ml_dsa.get_public_keymultibase().unwrap();
        let (decoded_codec, decoded) =
            affinidi_encoding::decode_multikey_with_codec(&multikey).unwrap();
        assert_eq!(decoded_codec, codec, "{name} multicodec");
        assert_eq!(decoded.len(), key_len, "{name} key length");

        let signer = ed25519_key();
        let params = Parameters {
            update_keys: update_keys(&[&signer]),
            ..Default::default()
        };
        let doc = document(&signer, &[("pq-1", multikey.clone())]);
        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &doc, &params, &signer)
            .await
            .unwrap_or_else(|e| panic!("{name}: genesis entry: {e}"));
        let jsonl = to_jsonl(&state);

        verify_did_log_for_publish(&jsonl, None, 0)
            .unwrap_or_else(|e| panic!("{name}: a document may publish an ML-DSA key: {e}"));
        verify_did_log_and_witness_proofs(&jsonl, None)
            .unwrap_or_else(|e| panic!("{name}: an edge accepts the log: {e}"));
        assert_eq!(
            servable_did_log(&jsonl, None).as_deref(),
            Some(jsonl.as_str()),
            "{name}: the log is served as registered"
        );
        assert!(
            jsonl.contains(&multikey),
            "{name}: the key is served intact"
        );
    }
}

/// The ML-DSA refusal below holds only while the linked `didwebvh-rs` is
/// built without `experimental-pqc`: with it, a `did:webvh:1.1` log may carry
/// ML-DSA proofs. Cargo unifies features across the graph, so any dependency
/// turning the feature on would silently widen what this service accepts.
/// This fails instead: the `did:webvh:1.1` method parses only with the feature.
#[test]
fn didwebvh_is_built_without_experimental_pqc() {
    assert!(
        didwebvh_rs::Version::try_from("did:webvh:1.1").is_err(),
        "didwebvh-rs was built with `experimental-pqc` (feature unification?): \
         did:webvh 1.1 logs, and their ML-DSA proofs, would be accepted"
    );
    assert!(didwebvh_rs::Version::try_from("did:webvh:1.0").is_ok());
}

/// A log entry proof made with an ML-DSA key (`mldsa44-jcs-2024`) is
/// refused, even when that key is one of the entry's own update keys:
/// did:webvh 1.0 log proofs are `eddsa-jcs-2022`, and this service builds
/// `didwebvh-rs` without `experimental-pqc`. didwebvh-rs 0.11 also refuses
/// to create such an entry, so the test signs with Ed25519 and replaces the
/// proof with a genuine ML-DSA one, as a hostile or foreign writer would.
#[tokio::test]
async fn an_ml_dsa_log_entry_proof_is_refused() {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};

    let [(_, ml_dsa_44, ..), ..] = ml_dsa_keys(12);
    let ml_dsa = as_did_key(ml_dsa_44);
    let ed25519 = ed25519_key();
    let doc = document(&ed25519_key(), &[]);

    // The library itself refuses an ML-DSA signer for a did:webvh 1.0 entry.
    let params = Parameters {
        update_keys: update_keys(&[&ml_dsa]),
        ..Default::default()
    };
    DIDWebVHState::default()
        .create_log_entry(None, &doc, &params, &ml_dsa)
        .await
        .expect_err("didwebvh-rs refuses an ML-DSA signer under did:webvh 1.0");

    let params = Parameters {
        update_keys: update_keys(&[&ed25519, &ml_dsa]),
        ..Default::default()
    };
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(None, &doc, &params, &ed25519)
        .await
        .expect("genesis entry");
    let mut entry: Value = serde_json::from_str(&to_jsonl(&state)).unwrap();
    let mut unsigned = entry.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let proof = DataIntegrityProof::sign(&unsigned, &ml_dsa, SignOptions::new())
        .await
        .expect("sign with ML-DSA");
    entry["proof"] = json!([proof]);
    let jsonl = entry.to_string();
    assert!(
        jsonl.contains("mldsa44-jcs-2024"),
        "the entry carries an ML-DSA proof: {jsonl}"
    );

    let err = verify_did_log_for_publish(&jsonl, None, 0)
        .expect_err("an ML-DSA log proof must be refused");
    assert!(err.contains("Invalid cryptosuite"), "{err}");
    assert!(verify_did_log_and_witness_proofs(&jsonl, None).is_err());
}

/// An entry signed by a valid Ed25519 key may still name an ML-DSA key as an
/// update key — which could never sign a later entry — for each parameter
/// set, at genesis or at a later version. Refused at the version that names
/// it.
#[tokio::test]
async fn an_ml_dsa_update_key_is_refused() {
    let base = affinidi_time::now() - Duration::from_secs(10);
    for (name, ml_dsa, ..) in ml_dsa_keys(13) {
        let ml_dsa = as_did_key(ml_dsa);
        let signer = ed25519_key();
        let doc = document(&signer, &[]);

        // At genesis, beside the Ed25519 key that signs it.
        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(
                Some(base),
                &doc,
                &Parameters {
                    update_keys: update_keys(&[&signer, &ml_dsa]),
                    ..Default::default()
                },
                &signer,
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: genesis entry: {e}"));
        let err = verify_did_log_for_publish(&to_jsonl(&state), None, 0)
            .expect_err("an ML-DSA update key must be refused");
        assert!(
            err.contains("update key that is not an Ed25519"),
            "{name}: {err}"
        );

        // Rotated to at version 2, by an entry the Ed25519 key signs.
        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(
                Some(base),
                &doc,
                &Parameters {
                    update_keys: update_keys(&[&signer]),
                    ..Default::default()
                },
                &signer,
            )
            .await
            .unwrap();
        let current = state.log_entries().last().unwrap().get_state().clone();
        state
            .create_log_entry(
                Some(base + Duration::from_secs(1)),
                &current,
                &Parameters {
                    update_keys: update_keys(&[&ml_dsa]),
                    ..Default::default()
                },
                &signer,
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: version 2: {e}"));
        let jsonl = to_jsonl(&state);
        let err = verify_did_log_for_publish(&jsonl, None, 0)
            .expect_err("rotating to an ML-DSA update key must be refused");
        assert!(err.contains("entry 2-"), "{name}: names the version: {err}");
        // The same log already stored is still served: the rule is the
        // write path's.
        assert!(servable_did_log(&jsonl, None).is_some());
    }
}

/// A witness named by an ML-DSA `did:key` could never make the
/// `eddsa-jcs-2022` proof its threshold needs. Refused, for each parameter
/// set.
#[tokio::test]
async fn an_ml_dsa_witness_is_refused() {
    for (name, ml_dsa, ..) in ml_dsa_keys(14) {
        let witness = format!("did:key:{}", ml_dsa.get_public_keymultibase().unwrap());
        let signer = ed25519_key();
        let params = Parameters {
            update_keys: update_keys(&[&signer]),
            witness: Some(Arc::new(Witnesses::Value {
                threshold: 1,
                witnesses: vec![Witness {
                    id: Multibase::new(witness),
                }],
            })),
            ..Default::default()
        };
        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &document(&signer, &[]), &params, &signer)
            .await
            .unwrap_or_else(|e| panic!("{name}: genesis entry: {e}"));
        let err = verify_did_log_for_publish(&to_jsonl(&state), None, 0)
            .expect_err("an ML-DSA witness must be refused");
        assert!(
            err.contains("witness that is not an Ed25519"),
            "{name}: {err}"
        );
    }
}

/// Size. An ML-DSA-87 key is 2592 bytes, about 3.5 KB as a Multikey, so a
/// document publishing a few of them is tens of KB, and a log carries every
/// version's document. A log over the 64 KiB every other task is held to is
/// registered, and fits `did/register`'s own 1 MiB limit.
#[cfg(feature = "server-core")]
#[tokio::test]
async fn a_log_of_ml_dsa_87_documents_over_64_kib_is_admitted() {
    use crate::server::trust_tasks::size;
    use trust_tasks_rs::Payload;

    let signer = ed25519_key();
    let published: Vec<(&str, String)> = ["pq-1", "pq-2", "pq-3", "pq-4"]
        .into_iter()
        .enumerate()
        .map(|(i, fragment)| {
            let key = Secret::generate_ml_dsa_87(None, Some(&[20 + i as u8; 32]));
            (fragment, key.get_public_keymultibase().unwrap())
        })
        .collect();
    let doc = document(&signer, &published);
    let params = Parameters {
        update_keys: update_keys(&[&signer]),
        ..Default::default()
    };
    let base = affinidi_time::now() - Duration::from_secs(60);
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(base), &doc, &params, &signer)
        .await
        .unwrap();
    for version in 1..5 {
        let current = state.log_entries().last().unwrap().get_state().clone();
        state
            .create_log_entry(
                Some(base + Duration::from_secs(version)),
                &current,
                &Parameters::default(),
                &signer,
            )
            .await
            .unwrap();
    }
    let jsonl = to_jsonl(&state);
    assert!(
        jsonl.len() > size::DEFAULT_MAX_DOCUMENT_BYTES,
        "the log is {} bytes",
        jsonl.len()
    );
    verify_did_log_for_publish(&jsonl, None, 0).expect("the log registers");

    let register =
        <crate::tasks::did_management::did::register::v0_1::Payload as Payload>::TYPE_URI;
    let body = serde_json::to_vec(&json!({
        "type": register,
        "issuer": "did:web:owner.example",
        "payload": { "path": "pq", "method": "webvh", "didData": jsonl },
    }))
    .unwrap();
    assert!(body.len() < size::DID_REGISTER_MAX_DOCUMENT_BYTES);
    size::check(&body, &[register]).expect("did/register admits it");
    assert!(
        size::check(&body, &[]).is_err(),
        "the default limit alone would not"
    );
}
