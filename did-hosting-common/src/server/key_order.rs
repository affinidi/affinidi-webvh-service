//! Which of the keys its DID document lists the service uses, while a change
//! of them is under way.
//!
//! The service signs and receives with the first key of a kind its document
//! lists. While the VTA replaces a key, the document lists the old one first
//! and the new one behind it, before and after the VTA has the service switch.
//! What tells them apart is the VTA's release: it gives the key to use as
//! `active`, and holds the others back, or gives them as `staged` or
//! `retiring`.
//!
//! So an install notes the listed keys that are not to be used while the
//! release gives another of their kind ([`behind`]), and every reading of the
//! service's own document puts them behind those ([`apply`]). Boot, each
//! reload and the install of a key all choose their keys from that one order.

use serde_json::Value;

use super::identity::{MethodRef, listed_in_order};
use super::revocation::{RevokedSet, same_multikey};
use super::store::{KS_IDENTITY, Store};

/// The identity-keyspace row of the listed keys that others go before
/// (`key-pull:behind:<did>` → their [`MethodRef`]s).
pub(super) const BEHIND_PREFIX: &str = "key-pull:behind:";

fn row(did: &str) -> Vec<u8> {
    format!("{BEHIND_PREFIX}{did}").into_bytes()
}

/// The keys noted for `did`.
pub(super) async fn load(store: &Store, did: &str) -> Result<Vec<MethodRef>, String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.get::<Vec<MethodRef>>(row(did))
        .await
        .map(Option::unwrap_or_default)
        .map_err(|e| format!("which listed keys are not to be used cannot be read: {e}"))
}

/// Note `keys` for `did`, durably.
pub(super) async fn record(store: &Store, did: &str, keys: &[MethodRef]) -> Result<(), String> {
    let ks = store.keyspace(KS_IDENTITY).map_err(|e| e.to_string())?;
    ks.insert(row(did), &keys)
        .await
        .map_err(|e| e.to_string())?;
    store.persist().await.map_err(|e| e.to_string())
}

/// The keys `document` lists that a release does not give for use, where the
/// document lists one of the same kind and for the same relationship that it
/// does. A key with no such other stays where it is: the service is never
/// moved off a key without one to move to. `active` are the public keys the
/// release gives as `active`, `held_back` those it gives in another state.
///
/// A signing key the release leaves out counts: the VTA gives none that is no
/// longer to sign. A key-agreement key counts only when the release gives it as
/// `staged` or `retiring`. One left out is not explained, and peers still use
/// it.
pub(super) fn behind(
    did: &str,
    document: &Value,
    active: &[String],
    held_back: &[String],
) -> Vec<MethodRef> {
    use vta_sdk::keys::KeyType;
    let among = |keys: &[String], m: &MethodRef| {
        let public = m.public_multibase.as_deref();
        public.is_some_and(|p| keys.iter().any(|k| same_multikey(k, p)))
    };
    let is_active = |m: &MethodRef| among(active, m);
    let kind = |m: &MethodRef| {
        m.public_multibase
            .as_deref()
            .and_then(KeyType::from_public_multibase)
    };
    let mut out: Vec<MethodRef> = Vec::new();
    for relationship in ["authentication", "keyAgreement"] {
        let listed = listed_in_order(did, document, relationship);
        for method in &listed {
            let replaced = (relationship == "authentication" || among(held_back, method))
                && kind(method).is_some()
                && !is_active(method)
                && listed
                    .iter()
                    .any(|m| is_active(m) && kind(m) == kind(method));
            if replaced && !out.contains(method) {
                out.push(method.clone());
            }
        }
    }
    out
}

/// Those of `behind` that go behind a key the service holds, among `held`. The
/// order is recorded before the keys it goes by are stored, and nodes can share
/// the record and not the secret store. In between, a service goes on with the
/// listed key it has.
pub(super) fn behind_held(
    did: &str,
    document: &Value,
    behind: &[MethodRef],
    held: &RevokedSet,
) -> Vec<MethodRef> {
    use vta_sdk::keys::KeyType;
    let kind = |m: &MethodRef| {
        let public = m.public_multibase.as_deref();
        public.and_then(KeyType::from_public_multibase)
    };
    let mut kept = behind.to_vec();
    for relationship in ["authentication", "keyAgreement"] {
        let listed = listed_in_order(did, document, relationship);
        let first = |of: &MethodRef| {
            listed.iter().any(|m| {
                kind(m) == kind(of)
                    && !behind.contains(m)
                    && m.public_multibase
                        .as_deref()
                        .is_some_and(|p| held.contains(p))
            })
        };
        kept.retain(|m| !listed.contains(m) || first(m));
    }
    kept
}

/// Put `behind` last in every relationship and key role of `document`, the
/// rest in the order it has. Nothing is taken out: peers still use those keys.
/// A method counts only with the public key it was noted with, so one that has
/// taken another key since keeps its place.
pub(super) fn apply(did: &str, document: &mut Value, behind: &[MethodRef]) {
    if behind.is_empty() {
        return;
    }
    let mut last: Vec<String> = Vec::new();
    for relationship in ["authentication", "keyAgreement"] {
        for method in listed_in_order(did, document, relationship) {
            if behind.contains(&method) {
                last.push(method.kid);
            }
        }
    }
    let goes_last = |entry: &Value| {
        let id = entry.as_str().or_else(|| entry["id"].as_str());
        id.is_some_and(|id| last.contains(&super::identity::absolute_kid(did, id)))
    };
    let mut lists: Vec<&mut Value> = Vec::new();
    if let Some(members) = document.as_object_mut() {
        for (name, member) in members {
            match name.as_str() {
                "authentication" | "assertionMethod" | "keyAgreement" => lists.push(member),
                "keyRoles" => lists.extend(
                    member
                        .as_object_mut()
                        .into_iter()
                        .flat_map(|roles| roles.iter_mut().map(|(_, role)| role)),
                ),
                _ => {}
            }
        }
    }
    for list in lists.into_iter().filter_map(Value::as_array_mut) {
        // Stable: the order within each half stays.
        list.sort_by_key(|entry| goes_last(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use serde_json::json;

    const DID: &str = "did:webvh:QmSvc:example.com:svc";

    /// A key-role document: two Ed25519 keys, two ML-DSA-65 keys and an
    /// attestation key to authenticate with, two X25519 keys to agree on keys.
    fn document() -> (Value, Vec<String>) {
        let keys = [
            Secret::generate_ed25519(None, None),
            Secret::generate_ed25519(None, None),
            Secret::generate_ed25519(None, None),
            Secret::generate_ml_dsa_65(None, None),
            Secret::generate_ml_dsa_65(None, None),
            Secret::generate_x25519(None, None).unwrap(),
            Secret::generate_x25519(None, None).unwrap(),
        ]
        .map(|k| k.get_public_keymultibase().unwrap());
        let ids = ["att", "ed1", "ed2", "pq1", "pq2", "x1", "x2"];
        let methods: Vec<Value> = ids
            .iter()
            .zip(&keys)
            .map(|(id, key)| {
                json!({ "id": format!("#{id}"), "type": "Multikey", "controller": DID,
                        "publicKeyMultibase": key })
            })
            .collect();
        let document = json!({
            "id": DID,
            "verificationMethod": methods,
            "authentication": ["#att", "#ed1", format!("{DID}#ed2"), "#pq1", "#pq2"],
            "assertionMethod": ["#att", "#ed1", "#ed2"],
            "keyAgreement": ["#x1", "#x2"],
            "keyRoles": { "attestation": ["#att"],
                          "operational": ["#ed1", "#ed2", "#pq1", "#pq2"],
                          "messaging": ["#x1", "#x2"] },
        });
        (document, keys.to_vec())
    }

    fn fragments(keys: &[MethodRef]) -> Vec<&str> {
        keys.iter()
            .filter_map(|k| k.kid.split('#').nth(1))
            .collect()
    }

    /// The keys the release does not give for use go behind the one of their
    /// kind that it does, in every list, and nothing is lost.
    #[test]
    fn keys_not_given_for_use_go_behind_the_one_that_is() {
        let (mut document, keys) = document();
        let before = document.clone();
        let active = [2, 4, 6].map(|i| keys[i].clone());
        let last = behind(DID, &document, &active, &[keys[5].clone()]);
        assert_eq!(fragments(&last), ["att", "ed1", "pq1", "x1"]);
        apply(DID, &mut document, &last);
        assert_eq!(
            document["authentication"],
            json!([format!("{DID}#ed2"), "#pq2", "#att", "#ed1", "#pq1"])
        );
        assert_eq!(document["assertionMethod"], json!(["#ed2", "#att", "#ed1"]));
        assert_eq!(document["keyAgreement"], json!(["#x2", "#x1"]));
        assert_eq!(
            document["keyRoles"],
            json!({ "attestation": ["#att"],
                    "operational": ["#ed2", "#pq2", "#ed1", "#pq1"],
                    "messaging": ["#x2", "#x1"] })
        );
        assert_eq!(document["verificationMethod"], before["verificationMethod"]);
        let listed = super::super::identity::kids_from_document(DID, &document).unwrap();
        assert_eq!(listed.signing_kid, format!("{DID}#ed2"));
        assert_eq!(listed.ka_kid, format!("{DID}#x2"));
    }

    /// With none of its kind given for use, a key stays first.
    #[test]
    fn a_key_with_no_other_to_use_keeps_its_place() {
        let (document, keys) = document();
        // The new key-agreement key only.
        let last = behind(DID, &document, &[keys[6].clone()], &[keys[5].clone()]);
        assert_eq!(fragments(&last), ["x1"]);
        assert!(behind(DID, &document, &[], &[keys[5].clone(), keys[6].clone()]).is_empty());
        // Left out, and nothing said of it.
        assert!(behind(DID, &document, &[keys[6].clone()], &[]).is_empty());
        // Both in use: the document decides.
        assert!(behind(DID, &document, &[keys[5].clone(), keys[6].clone()], &[]).is_empty());
    }

    /// A method that has another key by now keeps its place.
    #[test]
    fn a_method_with_another_key_is_not_the_one_noted() {
        let (mut document, keys) = document();
        let last = behind(DID, &document, &[keys[6].clone()], &[keys[5].clone()]);
        assert_eq!(last.len(), 1);
        let new = Secret::generate_x25519(None, None).unwrap();
        document["verificationMethod"][5]["publicKeyMultibase"] =
            json!(new.get_public_keymultibase().unwrap());
        let before = document.clone();
        apply(DID, &mut document, &last);
        assert_eq!(document, before);
    }
}
