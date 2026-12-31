use super::*;
use crate::server::secret_store::{OperatingKey, OperatingKeyRole, RetiredKeys};
use crate::server::test_log::CapturedLog;

fn public(secret: &Secret) -> String {
    secret.get_public_keymultibase().unwrap()
}

fn private(secret: &Secret) -> String {
    secret.get_private_keymultibase().unwrap()
}

#[cfg(feature = "store-fjall")]
async fn identity_ks() -> (tempfile::TempDir, Store, KeyspaceHandle) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&crate::server::config::StoreConfig {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    })
    .await
    .unwrap();
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    (dir, store, ks)
}

#[test]
fn a_post_quantum_key_is_one_key_in_either_encoding() {
    let key = Secret::generate_ml_dsa_65(None, None);
    let forms = multikey_forms(&public(&key));
    assert_eq!(forms.len(), 2);
    let set = RevokedSet::from_keys([&forms[1]]);
    assert!(set.contains(&forms[0]));
    assert!(set.contains_secret(&key));
    assert_eq!(set.len(), 1);
}

/// M2: every place a secret lives loses a revoked key, the current signing
/// key included, which is deleted and reported.
#[test]
fn purge_reaches_retired_held_over_and_operating_keys() {
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let old_ka = Secret::generate_x25519(None, None).unwrap();
    let held_ka = Secret::generate_x25519(None, None).unwrap();
    let extra = Secret::generate_x25519(None, None).unwrap();
    let kept = Secret::generate_x25519(None, None).unwrap();
    let op = |s: &Secret, kid: &str| OperatingKey {
        kid: kid.into(),
        role: OperatingKeyRole::Messaging,
        key_type: vta_sdk::keys::KeyType::X25519,
        private: private(s),
    };
    let retired = |s: &Secret, kid: &str, expires_at| RetiredKeys {
        ka_kid: kid.into(),
        key_agreement_key: private(s),
        signing_kid: String::new(),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at,
    };
    let mut secrets = ServerSecrets {
        signing_key: private(&signing),
        key_agreement_key: private(&ka),
        jwt_signing_key: private(&Secret::generate_ed25519(None, None)),
        vta_credential: None,
        retired: vec![
            retired(&old_ka, "did:x#old", None),
            retired(&held_ka, "did:x#held", Some(u64::MAX)),
        ],
        operating_keys: vec![op(&extra, "did:x#extra"), op(&kept, "did:x#kept")].into(),
    };
    let set = RevokedSet::from_keys([
        public(&old_ka),
        public(&held_ka),
        public(&extra),
        public(&signing),
    ]);
    let report = purge(&mut secrets, &set);
    assert_eq!(report.stripped, 4);
    assert_eq!(report.current_revoked, vec!["signing"]);
    assert!(report.changed());
    assert!(secrets.retired.is_empty());
    assert_eq!(secrets.operating_keys.len(), 1);
    assert_eq!(
        secrets.operating_keys.iter().next().unwrap().kid,
        "did:x#kept"
    );
    assert!(secrets.signing_key.is_empty(), "deleted, not kept");
    assert_eq!(secrets.key_agreement_key, private(&ka), "not revoked: kept");
    assert!(refuse_private_if_revoked("key", &secrets.key_agreement_key, &set).is_ok());
}

/// LOW: a stored key this build cannot read is deleted when the public key
/// stored beside it is revoked, and kept (as unverifiable) when none is.
#[test]
fn purge_reaches_unreadable_keys_by_their_stored_public_key() {
    let revoked = public(&Secret::generate_x25519(None, None).unwrap());
    let raw = serde_json::json!([
        {"kid": "did:x#gone", "role": "future", "key_type": "Future",
         "private": "zSecret", "publicKeyMultibase": revoked},
        {"kid": "did:x#kept", "role": "future", "key_type": "Future", "private": "zSecret"},
    ]);
    let mut keys: OperatingKeys = serde_json::from_value(raw).unwrap();
    assert_eq!(keys.unreadable_count(), 2);
    let mut report = PurgeReport::default();
    purge_operating(&mut keys, &RevokedSet::from_keys([&revoked]), &mut report);
    assert_eq!(report.stripped, 1);
    assert_eq!(report.unverifiable, 1);
    assert_eq!(keys.unreadable_count(), 1);
}

/// One row per key; an earlier build's single row is folded in once, then
/// deleted.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_legacy_single_row_migrates_to_per_key_rows() {
    let (_dir, _store, ks) = identity_ks().await;
    let a = public(&Secret::generate_x25519(None, None).unwrap());
    let b = public(&Secret::generate_x25519(None, None).unwrap());
    ks.insert(LEGACY_KEY.as_bytes().to_vec(), &vec![a.clone()])
        .await
        .unwrap();
    remember(&ks, &RevokedSet::from_keys([&b])).await.unwrap();
    let set = remembered(&ks).await.unwrap();
    assert!(set.contains(&a) && set.contains(&b));
    assert!(
        ks.get_raw(LEGACY_KEY.as_bytes().to_vec())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(rows(&ks).await.unwrap().len(), 2);
}

/// Two writers remembering at once (each from its own reading) both survive:
/// rows are added, never rewritten from a stale whole.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn concurrent_remembers_by_two_writers_both_survive() {
    let (_dir, _store, ks) = identity_ks().await;
    let a = public(&Secret::generate_x25519(None, None).unwrap());
    let b = public(&Secret::generate_x25519(None, None).unwrap());
    let set_a = RevokedSet::from_keys([&a]);
    let set_b = RevokedSet::from_keys([&b]);
    let (ra, rb) = tokio::join!(remember(&ks, &set_a), remember(&ks, &set_b));
    ra.unwrap();
    rb.unwrap();
    let set = remembered(&ks).await.unwrap();
    assert!(set.contains(&a) && set.contains(&b), "{set:?}");
}

/// An unreadable remembered set is an error, never an empty set.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unreadable_remembered_set_fails_closed() {
    let (_dir, store, ks) = identity_ks().await;
    ks.insert_raw(LEGACY_KEY.as_bytes().to_vec(), b"not json".to_vec())
        .await
        .unwrap();
    assert!(RevokedSet::load(&store, None, None, None).await.is_err());
    assert!(
        remember(&ks, &RevokedSet::from_keys(["z6LSx"]))
            .await
            .is_err()
    );
}

/// A restore adds the backup's rows and deletes none; it writes nothing
/// outside the revoked rows.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn restoring_older_rows_unions_with_newer_ones() {
    let (_dir, _store, ks) = identity_ks().await;
    let old = public(&Secret::generate_x25519(None, None).unwrap());
    let newer = public(&Secret::generate_x25519(None, None).unwrap());
    remember(&ks, &RevokedSet::from_keys([&newer]))
        .await
        .unwrap();
    let backup = vec![
        (
            format!("{REVOKED_PREFIX}{old}").into_bytes(),
            b"revoked".to_vec(),
        ),
        (b"identity:current".to_vec(), b"forged".to_vec()),
    ];
    assert_eq!(restore_rows(&ks, &backup).await.unwrap(), 1);
    let set = remembered(&ks).await.unwrap();
    assert!(set.contains(&old) && set.contains(&newer));
    assert!(
        ks.get_raw(b"identity:current".to_vec())
            .await
            .unwrap()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// Suspension: a report this service cannot verify refuses, never destroys
// ---------------------------------------------------------------------------

fn suspended(keys: &[&String]) -> RevokedSet {
    let mut set = RevokedSet::default();
    set.add_suspended(keys);
    set
}

fn revoking(did: &str, public: &str) -> serde_json::Value {
    serde_json::json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#renamed"), "type": "Multikey", "controller": did,
            "publicKeyMultibase": public, "revoked": "2026-12-26T00:00:00Z",
        }],
    })
}

/// Each DID method is classed once: only one whose history is validated here
/// revokes for good. An unlisted method, and a document of no known DID,
/// only suspend.
#[test]
fn only_a_validated_history_revokes_for_good() {
    let key = public(&Secret::generate_ed25519(None, None));
    for did in [
        "did:webvh:QmScid:example.com",
        "did:scid:vh:1:QmScid?src=example.com",
        "did:webs:example.com:EAid",
        "did:scid:ke:1:EAid?src=example.com",
    ] {
        let set = RevokedSet::in_document(Some(did), Some(&revoking(did, &key)));
        assert_eq!(set.keys(), std::slice::from_ref(&key), "{did}");
        assert!(set.suspended().is_empty(), "{did}");
    }
    for did in [
        Some("did:web:example.com"),
        Some("did:scid:zz:1:x"),
        Some("did:future:x"),
        Some("did:webvhx:x"),
        None,
    ] {
        let document = revoking("did:x:y", &key);
        let set = RevokedSet::in_document(did, Some(&document));
        assert!(set.contains(&key), "{did:?}: refused");
        assert!(set.is_suspended_only(&key), "{did:?}");
        assert!(set.destroyable().is_empty(), "{did:?}: never destroyed");
    }
}

/// Whoever serves the document cannot stop the service, or make the store
/// unreadable, with a `publicKeyMultibase` that is no key.
#[test]
fn an_unverified_document_naming_no_key_suspends_nothing() {
    let did = "did:web:example.com";
    let set = RevokedSet::in_document(Some(did), Some(&revoking(did, "not a key")));
    assert!(set.is_empty(), "{set:?}");
}

/// Refused by every refusing function, by key material whatever its
/// encoding; kept by a purge; destroyed once verified evidence arrives.
#[test]
fn a_suspended_key_is_refused_and_kept_until_verified_evidence() {
    let pq = Secret::generate_ml_dsa_65(None, None);
    let forms = multikey_forms(&public(&pq));
    let set = suspended(&[&forms[1]]);
    assert!(set.contains(&forms[0]) && set.contains_secret(&pq));
    assert!(set.may_keep(&pq));

    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let old = Secret::generate_x25519(None, None).unwrap();
    let mut secrets = ServerSecrets {
        signing_key: private(&signing),
        key_agreement_key: private(&ka),
        jwt_signing_key: String::new(),
        vta_credential: None,
        retired: vec![RetiredKeys {
            ka_kid: "did:x#old".into(),
            key_agreement_key: private(&old),
            signing_kid: String::new(),
            signing_key: String::new(),
            operating_keys: Default::default(),
            expires_at: None,
        }],
        operating_keys: Default::default(),
    };
    let mut set = suspended(&[&public(&signing), &public(&ka), &public(&old)]);
    for key in [&signing, &ka, &old] {
        let refused = refuse_private_if_revoked("key", &private(key), &set).unwrap_err();
        assert!(refused.to_string().contains("suspended"), "{refused}");
        assert!(refuse_secret_if_revoked("key", key, &set).is_err());
        assert!(refuse_if_revoked("key", &public(key), &set).is_err());
    }
    assert!(!purge(&mut secrets, &set).changed(), "nothing is destroyed");
    assert_eq!(secrets.signing_key, private(&signing));

    set.add([public(&signing), public(&old)]);
    let report = purge(&mut secrets, &set);
    assert_eq!(report.current_revoked, vec!["signing"]);
    assert!(secrets.signing_key.is_empty() && secrets.retired.is_empty());
    assert_eq!(secrets.key_agreement_key, private(&ka), "still suspended");
    assert!(!set.may_keep(&signing) && set.may_keep(&ka));
}

/// A suspension is on disk apart from the revoked set, which an earlier
/// build's rows still read into, and both come back when the store reopens.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn suspensions_and_existing_revoked_rows_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = crate::server::config::StoreConfig {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let key = public(&Secret::generate_ed25519(None, None));
    let earlier = public(&Secret::generate_ed25519(None, None));
    {
        let store = Store::open(&config).await.unwrap();
        let ks = store.keyspace(KS_IDENTITY).unwrap();
        ks.insert_raw(
            format!("{REVOKED_PREFIX}{earlier}").into_bytes(),
            b"revoked".to_vec(),
        )
        .await
        .unwrap();
        remember(&ks, &suspended(&[&key])).await.unwrap();
        remember(&ks, &suspended(&[&key])).await.unwrap();
        store.persist().await.unwrap();
    }
    let store = Store::open(&config).await.unwrap();
    let set = remembered(&store.keyspace(KS_IDENTITY).unwrap())
        .await
        .unwrap();
    assert_eq!(set.keys(), [earlier]);
    assert_eq!(set.suspended(), std::slice::from_ref(&key));
    assert!(set.is_suspended_only(&key));
}

/// A restore adds the backup's suspensions, keeps the store's, and refuses a
/// damaged row before writing anything.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restore_unions_suspensions_and_refuses_a_damaged_row() {
    let (_source_dir, _source, source) = identity_ks().await;
    let (_dir, _store, ks) = identity_ks().await;
    let carried = public(&Secret::generate_ed25519(None, None));
    let later = public(&Secret::generate_ed25519(None, None));
    remember(&source, &suspended(&[&carried])).await.unwrap();
    remember(&ks, &suspended(&[&later])).await.unwrap();
    let mut backup = rows(&source).await.unwrap();
    assert_eq!(restore_rows(&ks, &backup).await.unwrap(), 1);
    let set = remembered(&ks).await.unwrap();
    assert!(set.is_suspended_only(&carried) && set.is_suspended_only(&later));

    let (_fresh_dir, _fresh_store, fresh) = identity_ks().await;
    backup.push((format!("{SUSPENDED_PREFIX}damaged").into_bytes(), vec![]));
    assert!(restore_rows(&fresh, &backup).await.is_err());
    assert!(remembered(&fresh).await.unwrap().is_empty());
}

/// A damaged suspended row is an error at every reader, never "nothing
/// suspended": which key it named is unknown.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_damaged_suspended_row_refuses() {
    for damaged in [&b"damaged"[..], &[0xff, 0xfe]] {
        let (_dir, store, ks) = identity_ks().await;
        let key = public(&Secret::generate_ed25519(None, None));
        remember(&ks, &suspended(&[&key])).await.unwrap();
        let row = [SUSPENDED_PREFIX.as_bytes(), damaged].concat();
        ks.insert_raw(row, b"suspended".to_vec()).await.unwrap();
        assert!(remembered(&ks).await.is_err());
        assert!(rows(&ks).await.is_err(), "no backup drops it silently");
        assert!(
            RevokedSet::load_for(&store, Some("did:web:example.com"), None)
                .await
                .is_err()
        );
        assert!(
            lift_suspension(&store, "did:web:example.com", None, &key)
                .await
                .is_err()
        );
    }
}

/// Only an operator lifts a suspension, only for a key that is suspended and
/// nothing more, and only once the document no longer marks it revoked.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_operator_lifts_a_suspension_only_when_nothing_else_refuses_the_key() {
    let did = "did:web:example.com";
    let (_dir, store, ks) = identity_ks().await;
    let key = public(&Secret::generate_ed25519(None, None));
    let revoked = public(&Secret::generate_ed25519(None, None));
    let halted = public(&Secret::generate_ed25519(None, None));
    let never = public(&Secret::generate_ed25519(None, None));
    remember(&ks, &suspended(&[&key, &revoked, &halted]))
        .await
        .unwrap();
    remember(&ks, &RevokedSet::from_keys([&revoked]))
        .await
        .unwrap();
    remember_halted(&ks, &RevokedSet::from_keys([&halted]))
        .await
        .unwrap();

    let clean = serde_json::json!({ "id": did });
    let still = revoking(did, &key);
    for (document, target, why) in [
        (&still, &key, "still marks"),
        (&clean, &revoked, "verified evidence"),
        (&clean, &halted, "halted"),
        (&clean, &never, "not suspended"),
    ] {
        let refused = lift_suspension(&store, did, Some(document), target)
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains(why), "{refused}");
    }
    assert_eq!(remembered(&ks).await.unwrap().suspended().len(), 3);

    // Another key's report does not hold this one.
    let other = revoking(did, &never);
    lift_suspension(&store, did, Some(&other), &key)
        .await
        .expect("lifted");
    let set = remembered(&ks).await.unwrap();
    assert!(!set.contains(&key), "usable again: {set:?}");
    assert!(set.contains(&revoked) && set.contains(&halted));
}

// ---------------------------------------------------------------------------
// Keys published as JWKs, and revoked keys that cannot be read
// ---------------------------------------------------------------------------

/// The JWK a did:webs document gives a key.
fn jwk(secret: &Secret) -> serde_json::Value {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let raw = secret.get_public_bytes();
    let kid = secret.id.clone();
    match raw.len() {
        65 => serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": b64(&raw[1..33]), "y": b64(&raw[33..]), "kid": kid,
        }),
        1952 => serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": b64(raw) }),
        _ => {
            let x25519 = public(secret).starts_with("z6LS");
            let crv = if x25519 { "X25519" } else { "Ed25519" };
            serde_json::json!({ "kty": "OKP", "crv": crv, "x": b64(raw), "kid": kid })
        }
    }
}

fn revoking_jwks(did: &str, jwks: &[serde_json::Value]) -> serde_json::Value {
    let methods: Vec<_> = jwks
        .iter()
        .enumerate()
        .map(|(i, jwk)| {
            serde_json::json!({
                "id": format!("#jwk-{i}"), "type": "JsonWebKey", "controller": did,
                "publicKeyJwk": jwk, "revoked": "2026-12-26T00:00:00Z",
            })
        })
        .collect();
    serde_json::json!({ "id": did, "verificationMethod": methods })
}

/// A key revoked as a JWK is the key the service holds: destroyed on a
/// validated history, refused and kept on any other.
#[test]
fn a_key_revoked_as_a_jwk_is_the_held_multikey() {
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let retired = Secret::generate_x25519(None, None).unwrap();
    let p256 = Secret::generate_p256(None, None).unwrap();
    let pq = Secret::generate_ml_dsa_65(None, None);
    let jwks = [&signing, &ka, &retired, &p256, &pq].map(jwk);
    let held = || ServerSecrets {
        signing_key: private(&signing),
        key_agreement_key: private(&ka),
        jwt_signing_key: String::new(),
        vta_credential: None,
        retired: vec![RetiredKeys {
            ka_kid: "did:x#old".into(),
            key_agreement_key: private(&retired),
            signing_kid: String::new(),
            signing_key: String::new(),
            operating_keys: Default::default(),
            expires_at: None,
        }],
        operating_keys: Default::default(),
    };

    let did = "did:webs:example.com:EAid";
    let revoked = RevokedSet::in_document(Some(did), Some(&revoking_jwks(did, &jwks)));
    let mut secrets = held();
    let report = purge(&mut secrets, &revoked);
    assert_eq!(report.stripped, 3);
    assert!(secrets.signing_key.is_empty() && secrets.key_agreement_key.is_empty());
    assert!(secrets.retired.is_empty());

    let did = "did:web:example.com";
    let suspended = RevokedSet::in_document(Some(did), Some(&revoking_jwks(did, &jwks)));
    let mut secrets = held();
    assert_eq!(purge(&mut secrets, &suspended), PurgeReport::default());
    assert_eq!(secrets.retired.len(), 1);

    for secret in [&signing, &ka, &retired, &p256, &pq] {
        assert!(revoked.destroyable().contains_secret(secret));
        assert!(suspended.contains_secret(secret));
        assert!(suspended.is_suspended_only(&public(secret)));
        assert!(refuse_secret_if_revoked("key", secret, &revoked).is_err());
        assert!(refuse_secret_if_revoked("key", secret, &suspended).is_err());
    }
}

/// An unreadable revoked method in a validated history suspends every key the
/// document does not publish unrevoked; what could be read is still revoked.
/// In an unverified document it is an alert, and changes nothing.
#[test]
fn a_revoked_key_that_cannot_be_read_suspends_or_alerts_by_the_evidence() {
    let key = Secret::generate_ed25519(None, None);
    let junk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA" });
    let jwks = [jwk(&key), junk];
    let cleared = Secret::generate_x25519(None, None).unwrap();
    let other = Secret::generate_x25519(None, None).unwrap();

    let did = "did:webs:example.com:EAid";
    let mut document = revoking_jwks(did, &jwks);
    // Published under the unreadable method's own id: only key material counts.
    document["keyAgreement"] = serde_json::json!([
        { "id": "#jwk-1", "type": "JsonWebKey", "publicKeyJwk": jwk(&cleared) },
    ]);
    let set = RevokedSet::stated(Some(did), Some(&document), None).unwrap();
    assert!(
        set.destroyable().contains_secret(&key),
        "what could be read"
    );
    assert!(!set.contains_secret(&cleared), "published unrevoked");
    assert!(set.contains_secret(&other) && set.is_uncleared_only(&public(&other)));
    assert!(set.may_keep(&other) && !set.may_keep(&key));
    let refused = refuse_secret_if_revoked("key", &other, &set)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("append an entry"), "{refused}");
    refuse_incoming_if_revoked("key", &other, &set).unwrap();
    assert!(refuse_incoming_if_revoked("key", &key, &set).is_err());
    let mut joined = RevokedSet::default();
    assert!(!joined.contains_secret(&other));
    joined.union(&set);
    assert!(joined.contains_secret(&other) && !joined.contains_secret(&cleared));

    let did = "did:web:unreadable-revocation.example";
    let document = revoking_jwks(did, &jwks);
    let (log, guard) = CapturedLog::start(tracing::Level::INFO);
    let set = RevokedSet::stated(Some(did), Some(&document), None).unwrap();
    drop(guard);
    assert!(set.is_suspended_only(&public(&key)));
    assert_eq!(set.len(), 1, "no row names the other: {set:?}");
    let said = log.text();
    assert!(said.contains("security_alert=true"), "{said}");
    assert!(said.contains("UNREADABLE REVOCATION") && said.contains("#jwk-1"));
    assert!(!said.contains("#jwk-0"), "{said}");
}

/// The alert does not grow with the document.
#[test]
fn an_unreadable_method_is_named_briefly() {
    let method = |i: usize| {
        serde_json::json!({
            "id": format!("#{i}\n{}", "x".repeat(10_000)), "revoked": true, "publicKeyJwk": {},
        })
    };
    let methods: Vec<_> = (0..500).map(method).collect();
    let document = serde_json::json!({ "verificationMethod": methods });
    let why = listed(&revoked_in(&document).1);
    assert!(why.len() < 2_000 && !why.contains('\n'), "{}", why.len());
    assert!(why.contains("and 497 more"), "{why}");
}

/// The remembered suspension of an uncleared key holds without the history
/// that caused it, is carried by a backup and restored as it was, and ends
/// when the latest entry publishes the key, not on an operator's word.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_uncleared_row_holds_until_the_key_is_published() {
    let held = Secret::generate_x25519(None, None).unwrap();
    let key = public(&held);
    let did = "did:webs:example.com:EAid";
    let mut known = RevokedSet::in_document(
        Some(did),
        Some(&revoking_jwks(did, &[serde_json::json!({})])),
    );
    let (_dir, _store, ks) = identity_ks().await;
    let held_set = RevokedSet::from_keys([&key]);
    settle_uncleared(&ks, &known, &held_set).await.unwrap();
    let carried = rows(&ks).await.unwrap();
    assert_eq!(carried.len(), 1);

    let (_dir, _store, ks) = identity_ks().await;
    restore_rows(&ks, &carried).await.unwrap();
    let remembered_set = remembered(&ks).await.unwrap();
    assert!(remembered_set.is_uncleared_only(&key));
    assert!(remembered_set.destroyable().is_empty());

    let publishing = serde_json::json!({ "id": did, "keyAgreement": [
        { "id": "#k", "publicKeyMultibase": key },
    ]});
    known = RevokedSet::in_document(Some(did), Some(&publishing));
    known.union(&remembered_set);
    assert!(!known.contains(&key));
    settle_uncleared(&ks, &known, &held_set).await.unwrap();
    assert!(remembered(&ks).await.unwrap().is_empty());

    let damaged = [(b"identity:uncleared:x".to_vec(), Vec::new())];
    assert!(check_rows(&damaged).is_err());
}

/// A restore brings back that a key is refused on the operator's word alone, and
/// never puts that over what the store knows of the key.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restore_never_weakens_a_revocation() {
    let (_dir, store, ks) = identity_ks().await;
    let (key, did) = (
        public(&Secret::generate_x25519(None, None).unwrap()),
        "did:web:elsewhere.example",
    );
    remember_confirmed(&ks, "did:web:elsewhere.example#key-2", &key)
        .await
        .unwrap();
    let carried = rows(&ks).await.unwrap();
    assert_eq!(carried.len(), 1);
    let dump = crate::server::backup::StoreDump::from([(
        KS_IDENTITY.to_string(),
        crate::server::backup::encode_pairs(carried.clone()),
    )]);
    let document = serde_json::json!({ "id": did });

    for whole in [false, true] {
        for seen in [false, true] {
            let (_dir, store, ks) = identity_ks().await;
            if seen {
                remember(&ks, &RevokedSet::from_keys([&key])).await.unwrap();
            }
            if whole {
                crate::server::backup::restore_store(&store, &dump, &[])
                    .await
                    .unwrap();
            } else {
                assert_eq!(restore_rows(&ks, &carried).await.unwrap(), 1);
            }
            assert!(remembered(&ks).await.unwrap().contains(&key));
            // A document that nobody could read may revoke the key.
            assert!(forget_confirmed(&store, did, None, &key).await.is_err());
            let undone = forget_confirmed(&store, did, Some(&document), &key).await;
            assert_eq!(undone.is_err(), seen, "whole {whole}: {undone:?}");
            let refused = remembered(&ks).await.unwrap().contains(&key);
            assert_eq!(refused, seen);
        }
    }

    // One the document revokes now, and a backup's evidence over the word.
    let revokes = serde_json::json!({ "id": did, "verificationMethod": [{
        "id": format!("{did}#key-2"), "type": "Multikey", "controller": did,
        "publicKeyMultibase": key, "revoked": "2026-01-01T00:00:00Z",
    }]});
    let undone = forget_confirmed(&store, did, Some(&revokes), &key).await;
    assert!(undone.is_err());
    let row = (
        format!("{REVOKED_PREFIX}{key}").into_bytes(),
        REVOKED.to_vec(),
    );
    restore_rows(&ks, &[row]).await.unwrap();
    let undone = forget_confirmed(&store, did, Some(&document), &key).await;
    assert!(undone.is_err());
}

/// Reading and writing the remembered keys back keeps the word a word; stating
/// one of them on evidence does not.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn only_evidence_makes_a_confirmed_key_revoked_for_good() {
    let (_dir, _store, ks) = identity_ks().await;
    let key = public(&Secret::generate_x25519(None, None).unwrap());
    remember_confirmed(&ks, "did:web:a#key-2", &key)
        .await
        .unwrap();
    let mut seen = RevokedSet::default();
    seen.union(&remembered(&ks).await.unwrap());
    remember(&ks, &seen).await.unwrap();
    assert_eq!(confirmed(&ks).await.unwrap().len(), 1);
    seen.union(&RevokedSet::from_keys([&key]));
    remember(&ks, &seen).await.unwrap();
    assert!(confirmed(&ks).await.unwrap().is_empty());
    remember_confirmed(&ks, "did:web:a#key-2", &key)
        .await
        .unwrap();
    assert!(confirmed(&ks).await.unwrap().is_empty());
}

/// The VTA revokes a key by its id: one refused on the operator's word is then
/// refused for good, though its public key is not named; no other key is.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_confirmed_key_the_vta_revokes_by_its_id_stays_revoked() {
    let (_dir, _store, ks) = identity_ks().await;
    let [a, b] = [(), ()].map(|()| public(&Secret::generate_x25519(None, None).unwrap()));
    remember_confirmed(&ks, "did:web:a#key-1", &a)
        .await
        .unwrap();
    remember_confirmed(&ks, "did:web:a#key-2", &b)
        .await
        .unwrap();
    revoke_confirmed(&ks, &["did:web:a#key-1".into()])
        .await
        .unwrap();
    let left = confirmed(&ks).await.unwrap();
    assert_eq!(left, [(b, "did:web:a#key-2".to_string())]);
    assert!(remembered(&ks).await.unwrap().contains(&a));
}
