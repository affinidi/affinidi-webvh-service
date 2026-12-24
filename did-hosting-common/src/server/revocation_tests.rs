use super::*;
use crate::server::secret_store::{OperatingKey, OperatingKeyRole, RetiredKeys};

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
    assert!(RevokedSet::load(&store, None, None).await.is_err());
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
