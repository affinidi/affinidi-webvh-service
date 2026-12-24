//! Tests for [`super`]: the runtime key pull, against an injected fetcher.

// The tests that open a store are fjall-only (a fresh temp-dir store each);
// what only they use is unused on other backends.
#![cfg_attr(not(feature = "store-fjall"), allow(unused_imports, dead_code))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use affinidi_tdk::secrets_resolver::SecretsResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use vta_sdk::keys::KeyType;
use vta_sdk::protocols::context_management::secrets::{
    ContextSecretEntry, ContextSecretsResultBody,
};

use super::*;
use crate::server::config::{StoreConfig, VtaConfig};
use crate::server::error::AppError;
use crate::server::identity::{
    self, ProtocolSet, ServiceIdentity, load_identity, reload_service_identity,
};
use crate::server::secret_store::{BoxFuture, ServerSecrets};

const VTA_DID: &str = "did:webvh:QmVta:vta.example.com";

/// In-memory `SecretStore` with the real backends' whole-blob `set`. A clone
/// shares the same secrets.
#[derive(Clone)]
struct MemSecretStore(Arc<StdMutex<Option<ServerSecrets>>>);

impl MemSecretStore {
    fn new(secrets: ServerSecrets) -> Self {
        Self(Arc::new(StdMutex::new(Some(secrets))))
    }
    fn snapshot(&self) -> ServerSecrets {
        self.0.lock().unwrap().clone().expect("secrets present")
    }
}

impl SecretStore for MemSecretStore {
    fn get(&self) -> BoxFuture<'_, Result<Option<ServerSecrets>, AppError>> {
        let v = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(v) })
    }
    fn set(&self, secrets: &ServerSecrets) -> BoxFuture<'_, Result<(), AppError>> {
        *self.0.lock().unwrap() = Some(secrets.clone());
        Box::pin(async move { Ok(()) })
    }
    fn get_bootstrap_seed(
        &self,
    ) -> BoxFuture<'_, Result<Option<crate::server::vta_setup::BootstrapSeed>, AppError>> {
        Box::pin(async move { Ok(None) })
    }
    fn set_bootstrap_seed(
        &self,
        _seed: &[u8; 32],
        _suite: crate::server::vta_setup::SealedSuite,
    ) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
    fn clear_bootstrap_seed(&self) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// Answers every fetch with the same reply, counting the calls.
struct Scripted {
    reply: Result<FetchReply, String>,
    calls: AtomicUsize,
}

impl Scripted {
    fn new(reply: Result<FetchReply, String>) -> Arc<Self> {
        Arc::new(Self {
            reply,
            calls: AtomicUsize::new(0),
        })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl KeyFetcher for Scripted {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchReply, String> {
        assert_eq!(request.context_id, "svc-context");
        assert_eq!(request.credential.vta_did, VTA_DID);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.reply.clone()
    }
}

/// Never answers within the pull's timeout.
struct Silent;

#[async_trait::async_trait]
impl KeyFetcher for Silent {
    async fn fetch(&self, _request: &FetchRequest) -> Result<FetchReply, String> {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        Err("unreachable".into())
    }
}

fn config(max_attempts: u32) -> KeyPullConfig {
    KeyPullConfig {
        enabled: true,
        interval_secs: 0,
        timeout_secs: 1,
        max_attempts,
        backoff_secs: 30,
        backoff_max_secs: 100,
    }
}

fn vta() -> VtaConfig {
    VtaConfig {
        url: None,
        did: Some(VTA_DID.into()),
        context_id: Some("svc-context".into()),
    }
}

fn pull_with(fetcher: Arc<dyn KeyFetcher>, max_attempts: u32) -> Arc<KeyPull> {
    KeyPull::new(&config(max_attempts), &vta(), fetcher).expect("configured")
}

fn credential() -> String {
    let admin = Secret::generate_ed25519(None, None);
    crate::server::vta_setup::build_vta_credential_b64(
        "did:key:z6MkAdmin",
        &admin.get_private_keymultibase().unwrap(),
        VTA_DID,
        None,
    )
    .unwrap()
}

fn entry(key_id: &str, key_type: KeyType, secret: &Secret) -> ContextSecretEntry {
    ContextSecretEntry {
        key_id: key_id.to_string(),
        key_type,
        private_key_multibase: secret.get_private_keymultibase().unwrap(),
    }
}

#[cfg(feature = "store-fjall")]
async fn fjall_store() -> Store {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = StoreConfig {
        data_dir: dir.path().to_path_buf(),
        ..StoreConfig::default()
    };
    std::mem::forget(dir);
    Store::open(&cfg).await.expect("open fjall")
}

/// A level-1 service identity whose hosted log then rotates its
/// key-agreement key onto `#key-2`, a key the service does not hold: the
/// case the runtime pull exists for.
#[cfg(feature = "store-fjall")]
struct Rotation {
    did: String,
    /// The level-1 update and signing key (`#key-0`).
    signing: Secret,
    old_ka: Secret,
    new_ka: Secret,
    store: Store,
    secret_store: MemSecretStore,
    identity: Arc<ServiceIdentity>,
}

#[cfg(feature = "store-fjall")]
impl Rotation {
    async fn new() -> Self {
        use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
        let signing = Secret::generate_ed25519(None, None);
        let old_ka = Secret::generate_x25519(None, None).unwrap();
        let new_ka = Secret::generate_x25519(None, None).unwrap();
        let ka_pub = old_ka.get_public_keymultibase().unwrap();
        let doc = build_did_document(
            "example.com",
            "svc",
            &signing.get_public_keymultibase().unwrap(),
            &DidDocumentOptions {
                key_agreement_multibase: Some(&ka_pub),
                ..DidDocumentOptions::default()
            },
        );
        let (_scid, v1) = create_log_entry(&doc, &signing).await.unwrap();
        let head = crate::server::own_did_entry::own_log_head(&v1, &signing).unwrap();
        let did = head.document["id"].as_str().unwrap().to_string();
        let store = fjall_store().await;
        host(&store, &did, &v1).await;
        let mut secrets = ServerSecrets {
            signing_key: signing.get_private_keymultibase().unwrap(),
            key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
            jwt_signing_key: Secret::generate_ed25519(None, None)
                .get_private_keymultibase()
                .unwrap(),
            vta_credential: Some(credential()),
            retired: Vec::new(),
            operating_keys: Default::default(),
        };
        secrets.vta_credential = Some(credential());
        let identity = load_identity(Some(&did), None, protocols(), &secrets, &store)
            .await
            .expect("boots at level 1");
        let secret_store = MemSecretStore::new(secrets);
        reload_service_identity(&identity, &store, &secret_store, None, protocols(), 3600)
            .await
            .expect("establishes generation 0");

        // The VTA rotates the key-agreement key onto a fresh fragment.
        let mut v2_doc = head.document.clone();
        let new_kid = format!("{did}#key-2");
        for vm in v2_doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-1")) {
                vm["id"] = serde_json::json!(new_kid);
                vm["publicKeyMultibase"] =
                    serde_json::json!(new_ka.get_public_keymultibase().unwrap());
            }
        }
        v2_doc["keyAgreement"] = serde_json::json!([new_kid]);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (v2, _) =
            crate::server::own_did_entry::append_own_document_entry(&v1, &signing, &v2_doc)
                .await
                .unwrap();
        host(&store, &did, &v2).await;
        Self {
            did,
            signing,
            old_ka,
            new_ka,
            store,
            secret_store,
            identity,
        }
    }

    /// Reload; a pull attached to the identity is told what is missing.
    async fn reload(&self) -> identity::ReloadOutcome {
        reload_service_identity(
            &self.identity,
            &self.store,
            &self.secret_store,
            None,
            protocols(),
            3600,
        )
        .await
        .unwrap()
    }

    fn ctx(&self) -> PullContext<'_> {
        PullContext {
            identity: &self.identity,
            store: &self.store,
            secret_store: &self.secret_store,
            server_did: Some(&self.did),
            retain_secs: 3600,
        }
    }

    /// What the VTA releases after the rotation: the signing key and the new
    /// key-agreement key, both classical.
    fn bundle(&self) -> ContextSecretsResultBody {
        ContextSecretsResultBody {
            did: self.did.clone(),
            secrets: vec![
                entry(
                    &format!("{}#key-0", self.did),
                    KeyType::Ed25519,
                    &self.signing,
                ),
                entry(
                    &format!("{}#key-2", self.did),
                    KeyType::X25519,
                    &self.new_ka,
                ),
            ],
        }
    }

    /// Attach `fetcher`'s pull, reload onto the rotated document (refused:
    /// the new key is not held) and return the pull.
    async fn wanting(&self, fetcher: Arc<dyn KeyFetcher>) -> Arc<KeyPull> {
        let pull = pull_with(fetcher, 3);
        self.identity.attach_key_pull(pull.clone());
        let outcome = self.reload().await;
        assert!(
            matches!(outcome, identity::ReloadOutcome::Refused { .. }),
            "{outcome:?}"
        );
        assert!(
            pull.state().want.is_some(),
            "the reload marks the keys wanted"
        );
        pull
    }

    async fn decrypts(&self, kid: &str) -> bool {
        self.identity
            .secrets_resolver
            .get_secret(kid)
            .await
            .is_some()
    }
}

#[cfg(feature = "store-fjall")]
fn protocols() -> ProtocolSet {
    ProtocolSet {
        didcomm: true,
        tsp: false,
    }
}

#[cfg(feature = "store-fjall")]
async fn host(store: &Store, did: &str, log: &str) {
    let mnemonic = identity::mnemonic_from_did(did).unwrap();
    let ks = store.keyspace(crate::server::store::KS_DIDS).unwrap();
    ks.insert_raw(
        crate::did_ops::content_log_key(&mnemonic),
        log.as_bytes().to_vec(),
    )
    .await
    .unwrap();
    let record: crate::did_ops::DidRecord = serde_json::from_value(serde_json::json!({
        "owner": "did:key:zOwner",
        "mnemonic": mnemonic,
        "created_at": 1,
        "updated_at": 1,
        "version_count": 1,
        "did_id": did,
        "content_size": log.len(),
        "disabled": false,
        "deleted_at": null,
        "method": "webvh",
        "domain": "example.com",
    }))
    .unwrap();
    ks.insert(crate::did_ops::did_key(&mnemonic), &record)
        .await
        .unwrap();
}

/// A classical bundle goes through the shared install path, and the reload
/// after it rotates onto the fetched key.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_classical_bundle_installs_through_the_shared_path_and_the_reload_picks_it_up() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::new(Ok(FetchReply::Bundle(fx.bundle())));
    let pull = fx.wanting(fetcher.clone()).await;

    let outcome = pull.tick_at(&fx.ctx(), 1_000).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert_eq!(fetcher.calls(), 1);
    let held = fx.secret_store.snapshot();
    assert_eq!(
        held.key_agreement_key,
        fx.new_ka.get_private_keymultibase().unwrap(),
        "the plan installed the new key-agreement key as the current one"
    );
    assert!(
        held.retired
            .iter()
            .any(|r| r.key_agreement_key == fx.old_ka.get_private_keymultibase().unwrap()),
        "the replaced key is retired for its grace period, as an offline import does"
    );
    assert!(held.vta_credential.is_some(), "the credential is kept");

    let reloaded = fx.reload().await;
    assert!(
        matches!(reloaded, identity::ReloadOutcome::Rotated { .. }),
        "{reloaded:?}"
    );
    assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await);
    assert!(
        pull.state().want.is_none(),
        "nothing is missing after the reload"
    );
    assert_eq!(
        pull.tick_at(&fx.ctx(), 2_000).await,
        PullOutcome::Idle,
        "nothing is fetched again"
    );
    assert_eq!(fetcher.calls(), 1);
}

/// 1.0 is for classical keys only: one post-quantum key in the bundle and
/// nothing is installed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_bundle_with_any_post_quantum_key_installs_nothing() {
    let fx = Rotation::new().await;
    let before = fx.secret_store.snapshot();
    let mut bundle = fx.bundle();
    bundle.secrets.push(entry(
        &format!("{}#op-pq", fx.did),
        KeyType::MlDsa65,
        &Secret::generate_ml_dsa_65(None, None),
    ));
    let pull = fx
        .wanting(Scripted::new(Ok(FetchReply::Bundle(bundle))))
        .await;

    let outcome = pull.tick_at(&fx.ctx(), 1_000).await;
    let PullOutcome::Refused { reason } = outcome else {
        panic!("refused whole: {outcome:?}");
    };
    assert!(reason.contains("import-sealed"), "names the fix: {reason}");
    let after = fx.secret_store.snapshot();
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert_eq!(after.signing_key, before.signing_key);
    assert!(after.operating_keys.is_empty() && after.retired.is_empty());
    assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
    assert!(
        !fx.identity.coverage_gaps().is_empty()
            || fx.identity.key_agreement_missing()
            || fx.identity.signing_suspension().is_some()
            || pull.state().want.is_some(),
        "still wanting the key, so health stays degraded on the gap"
    );
}

/// The screen reads the key itself, not only its label: a post-quantum key
/// stated as Ed25519, or a key that does not decode, is refused too.
#[test]
fn the_classical_screen_reads_the_key_not_only_its_label() {
    let ed = Secret::generate_ed25519(None, None);
    let x = Secret::generate_x25519(None, None).unwrap();
    let pq = Secret::generate_ml_dsa_65(None, None);
    let body = |secrets| ContextSecretsResultBody {
        did: "did:webvh:x:example.com:svc".into(),
        secrets,
    };
    assert!(
        non_classical_keys(&body(vec![
            entry("#a", KeyType::Ed25519, &ed),
            entry("#b", KeyType::X25519, &x),
        ]))
        .is_empty()
    );
    assert_eq!(
        non_classical_keys(&body(vec![entry("#mislabelled", KeyType::Ed25519, &pq)])),
        vec!["#mislabelled".to_string()]
    );
    assert_eq!(
        non_classical_keys(&body(vec![entry(
            "#kem",
            KeyType::MlKem1024,
            &Secret::generate_ml_kem_1024(None, None)
        )])),
        vec!["#kem".to_string()]
    );
    let mut garbled = entry("#garbled", KeyType::Ed25519, &ed);
    garbled.private_key_multibase = "not a key".into();
    assert_eq!(
        non_classical_keys(&body(vec![garbled])),
        vec!["#garbled".to_string()]
    );
}

/// A refusal `failedPrecondition` whose proof verified withdraws the keys:
/// destroyed (remembered revoked, purged, out of memory), signing suspended
/// for good, health degraded, and the listener never rebuilt.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_verified_failed_precondition_destroys_the_keys_and_suspends() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::new(Ok(FetchReply::Refused {
        code: WITHDRAWN_CODE.into(),
        verified: true,
    }));
    let pull = fx.wanting(fetcher.clone()).await;
    let old_ka_kid = format!("{}#key-1", fx.did);
    assert!(fx.decrypts(&old_ka_kid).await);

    assert_eq!(pull.tick_at(&fx.ctx(), 1_000).await, PullOutcome::Withdrawn);

    let held = fx.secret_store.snapshot();
    assert!(held.signing_key.is_empty(), "the signing key is destroyed");
    assert!(
        held.key_agreement_key.is_empty(),
        "the key-agreement key too"
    );
    assert!(held.retired.is_empty() && held.operating_keys.is_empty());
    let remembered = revocation::remembered(&fx.store.keyspace(KS_IDENTITY).unwrap())
        .await
        .unwrap();
    for key in [&fx.signing, &fx.old_ka] {
        assert!(
            remembered.contains(&key.get_public_keymultibase().unwrap()),
            "never stored or used again"
        );
    }
    assert!(!fx.decrypts(&old_ka_kid).await, "out of memory at once");
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.suspended_for_revocation());
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));
    assert!(
        fx.identity.claim_listener_rebuild(None).is_some(),
        "the change of state calls for the rebuild that removes the listener"
    );
    assert!(
        !fx.identity.resume_signing(Some(u64::MAX)).await,
        "no document resumes it"
    );
    assert_eq!(
        pull.tick_at(&fx.ctx(), 5_000).await,
        PullOutcome::Idle,
        "a withdrawn identity asks for nothing"
    );
    assert_eq!(fetcher.calls(), 1);
}

/// The same refusal without a verified proof changes nothing.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unverified_failed_precondition_is_ignored() {
    let fx = Rotation::new().await;
    let before = fx.secret_store.snapshot();
    let pull = fx
        .wanting(Scripted::new(Ok(FetchReply::Refused {
            code: WITHDRAWN_CODE.into(),
            verified: false,
        })))
        .await;

    let outcome = pull.tick_at(&fx.ctx(), 1_000).await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    let after = fx.secret_store.snapshot();
    assert_eq!(after.signing_key, before.signing_key);
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert!(!fx.identity.withdrawn());
    assert!(!fx.identity.suspended_for_revocation());
    assert!(fx.decrypts(&format!("{}#key-1", fx.did)).await);
    let remembered = revocation::remembered(&fx.store.keyspace(KS_IDENTITY).unwrap())
        .await
        .unwrap();
    assert!(remembered.is_empty());
}

/// A key the service knows revoked is refused in a fetched bundle as in an
/// offline import: nothing is stored.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_key_in_a_fetched_bundle_is_refused() {
    let fx = Rotation::new().await;
    revocation::remember(
        &fx.store.keyspace(KS_IDENTITY).unwrap(),
        &revocation::RevokedSet::from_keys([fx.new_ka.get_public_keymultibase().unwrap()]),
    )
    .await
    .unwrap();
    let before = fx.secret_store.snapshot();
    let pull = fx
        .wanting(Scripted::new(Ok(FetchReply::Bundle(fx.bundle()))))
        .await;

    let outcome = pull.tick_at(&fx.ctx(), 1_000).await;
    let PullOutcome::Failed { reason } = outcome else {
        panic!("refused: {outcome:?}");
    };
    assert!(reason.contains("revoked"), "{reason}");
    let after = fx.secret_store.snapshot();
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert!(after.retired.is_empty());
    assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
}

/// Failed attempts back off, doubling to the cap, and stop at the bound; a
/// reload that finds a different set missing starts again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn failed_attempts_back_off_and_are_bounded() {
    let store = fjall_store().await;
    let identity = ServiceIdentity::from_signing_secret(
        "did:webvh:QmSvc:example.com:svc",
        Secret::generate_ed25519(None, None),
    )
    .await
    .unwrap();
    let secrets = ServerSecrets {
        signing_key: String::new(),
        key_agreement_key: String::new(),
        jwt_signing_key: String::new(),
        vta_credential: Some(credential()),
        retired: Vec::new(),
        operating_keys: Default::default(),
    };
    let secret_store = MemSecretStore::new(secrets);
    let ctx = PullContext {
        identity: &identity,
        store: &store,
        secret_store: &secret_store,
        server_did: Some("did:webvh:QmSvc:example.com:svc"),
        retain_secs: 3600,
    };
    let fetcher = Scripted::new(Err("the VTA is unreachable".into()));
    let pull = pull_with(fetcher.clone(), 3);

    assert_eq!(
        pull.tick_at(&ctx, 1_000).await,
        PullOutcome::Idle,
        "nothing wanted"
    );
    let refused = identity::ReloadOutcome::Refused {
        reason: "no key for #key-2".into(),
    };
    pull.note_reload(&identity, Some(&refused));

    let failed = |o: &PullOutcome| matches!(o, PullOutcome::Failed { .. });
    assert!(failed(&pull.tick_at(&ctx, 1_000).await)); // 1st; next at +30
    assert_eq!(pull.tick_at(&ctx, 1_029).await, PullOutcome::Idle);
    assert!(failed(&pull.tick_at(&ctx, 1_030).await)); // 2nd; next at +60
    assert_eq!(pull.tick_at(&ctx, 1_089).await, PullOutcome::Idle);
    assert!(failed(&pull.tick_at(&ctx, 1_090).await)); // 3rd; capped at +100
    assert_eq!(fetcher.calls(), 3);
    assert_eq!(
        pull.tick_at(&ctx, 10_000).await,
        PullOutcome::Idle,
        "bounded: no fourth attempt for the same missing keys"
    );
    assert_eq!(fetcher.calls(), 3);

    // The same keys missing again: still exhausted.
    pull.note_reload(&identity, Some(&refused));
    assert_eq!(pull.tick_at(&ctx, 10_001).await, PullOutcome::Idle);
    // A different set missing: a new question.
    let other = identity::ReloadOutcome::Refused {
        reason: "no key for #key-3".into(),
    };
    pull.note_reload(&identity, Some(&other));
    assert!(failed(&pull.tick_at(&ctx, 10_002).await));
    assert_eq!(fetcher.calls(), 4);
}

/// A fetch that does not answer is abandoned at the timeout, never waited on.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_fetch_that_does_not_answer_times_out() {
    let store = fjall_store().await;
    let identity = ServiceIdentity::from_signing_secret(
        "did:webvh:QmSvc:example.com:svc",
        Secret::generate_ed25519(None, None),
    )
    .await
    .unwrap();
    let secret_store = MemSecretStore::new(ServerSecrets {
        signing_key: String::new(),
        key_agreement_key: String::new(),
        jwt_signing_key: String::new(),
        vta_credential: Some(credential()),
        retired: Vec::new(),
        operating_keys: Default::default(),
    });
    let ctx = PullContext {
        identity: &identity,
        store: &store,
        secret_store: &secret_store,
        server_did: None,
        retain_secs: 3600,
    };
    let pull = pull_with(Arc::new(Silent), 3);
    pull.note_reload(
        &identity,
        Some(&identity::ReloadOutcome::Refused {
            reason: "missing".into(),
        }),
    );
    let started = std::time::Instant::now();
    let outcome = pull.tick_at(&ctx, 1_000).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("did not answer")),
        "{outcome:?}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// Without a held VTA credential the pull never fetches.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn without_a_credential_nothing_is_fetched() {
    let store = fjall_store().await;
    let identity = ServiceIdentity::from_signing_secret(
        "did:webvh:QmSvc:example.com:svc",
        Secret::generate_ed25519(None, None),
    )
    .await
    .unwrap();
    let secret_store = MemSecretStore::new(ServerSecrets {
        signing_key: String::new(),
        key_agreement_key: String::new(),
        jwt_signing_key: String::new(),
        vta_credential: None,
        retired: Vec::new(),
        operating_keys: Default::default(),
    });
    let ctx = PullContext {
        identity: &identity,
        store: &store,
        secret_store: &secret_store,
        server_did: None,
        retain_secs: 3600,
    };
    let fetcher = Scripted::new(Err("never asked".into()));
    let pull = pull_with(fetcher.clone(), 3);
    pull.note_reload(
        &identity,
        Some(&identity::ReloadOutcome::Refused {
            reason: "missing".into(),
        }),
    );
    assert_eq!(pull.tick_at(&ctx, 1_000).await, PullOutcome::Idle);
    assert_eq!(fetcher.calls(), 0);
}

/// Turned off, or with no context to ask for, there is no pull.
#[test]
fn the_pull_needs_to_be_on_and_to_know_its_context() {
    let off = KeyPullConfig {
        enabled: false,
        ..KeyPullConfig::default()
    };
    assert!(KeyPull::for_vta(&off, &vta()).is_none());
    assert!(KeyPull::for_vta(&KeyPullConfig::default(), &VtaConfig::default()).is_none());
    assert!(KeyPull::for_vta(&KeyPullConfig::default(), &vta()).is_some());
}

/// A reply is read as the VTA wrote it: the response's bundle, or a
/// refusal's code and whether it carried a (SDK-verified) proof.
#[test]
fn replies_are_read_as_bundle_or_refusal() {
    let task = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0;
    let response = serde_json::json!({
        "type": format!("{task}#response"),
        "payload": { "did": "did:webvh:x:example.com:svc", "secrets": [] },
        "proof": { "type": "DataIntegrityProof" },
    });
    assert!(matches!(
        read_reply(response),
        Ok(FetchReply::Bundle(body)) if body.secrets.is_empty()
    ));
    let refusal = |proof: Option<serde_json::Value>| {
        let mut doc = serde_json::json!({
            "type": trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI,
            "payload": { "code": WITHDRAWN_CODE, "message": "withdrawn" },
        });
        if let Some(proof) = proof {
            doc["proof"] = proof;
        }
        doc
    };
    assert!(matches!(
        read_reply(refusal(Some(serde_json::json!({ "type": "DataIntegrityProof" })))),
        Ok(FetchReply::Refused { code, verified: true }) if code == WITHDRAWN_CODE
    ));
    assert!(matches!(
        read_reply(refusal(None)),
        Ok(FetchReply::Refused {
            verified: false,
            ..
        })
    ));
    assert!(matches!(
        read_reply(refusal(Some(serde_json::Value::Null))),
        Ok(FetchReply::Refused {
            verified: false,
            ..
        })
    ));
    assert!(
        read_reply(serde_json::json!({ "type": "https://example.com/other#response" })).is_err()
    );
}
