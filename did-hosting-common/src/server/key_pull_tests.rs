//! Tests for [`super`]: the runtime key pull, against an injected fetcher
//! answering with reply documents a test VTA (a `did:key`) signs.

// The tests that open a store are fjall-only (a fresh temp-dir store each);
// what only they use is unused on other backends.
#![cfg_attr(not(feature = "store-fjall"), allow(unused_imports, dead_code))]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_tdk::secrets_resolver::SecretsResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};

use super::*;
use crate::server::auth::session::now_epoch;
use crate::server::config::{StoreConfig, VtaConfig};
use crate::server::error::AppError;
use crate::server::identity::{
    self, ProtocolSet, ServiceIdentity, load_identity, reload_service_identity,
};
use crate::server::secret_store::{BoxFuture, ServerSecrets};

/// The DID the service's credential authenticates as (the reply's
/// `recipient`).
/// The service DID of the tests that host no log.
const SVC_DID: &str = "did:webvh:QmSvc:example.com:svc";

const ADMIN_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/// The test VTA's key: its DID is that key's `did:key`.
fn vta_secret() -> Secret {
    Secret::generate_ed25519(None, Some(&[9u8; 32]))
}

fn did_key_of(secret: &Secret) -> String {
    format!("did:key:{}", secret.get_public_keymultibase().unwrap())
}

fn vta_did() -> String {
    did_key_of(&vta_secret())
}

/// `body` with a Data Integrity proof by `signer` (a `did:key`).
async fn signed_by(signer: &Secret, body: Value) -> Value {
    let pk = signer.get_public_keymultibase().unwrap();
    let mut key = signer.clone();
    key.id = format!("did:key:{pk}#{pk}");
    let proof = DataIntegrityProof::sign(&body, &key, SignOptions::new())
        .await
        .expect("sign");
    let mut doc = body;
    doc["proof"] = serde_json::to_value(&proof).unwrap();
    doc
}

/// An unsigned reply envelope from the VTA to [`ADMIN_DID`], issued at `at`.
fn envelope(kind: &str, payload: Value, at: u64) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": kind,
        "issuer": vta_did(),
        "recipient": ADMIN_DID,
        "issuedAt": crate::server::time::rfc3339_at(at),
        "payload": payload,
    })
}

/// A `vta/contexts/secrets/1.0` response, signed by the VTA, issued now.
async fn response(did: &str, secrets: &[(String, &str, &Secret)]) -> Value {
    let entries: Vec<Value> = secrets
        .iter()
        .map(|(kid, kind, secret)| {
            json!({
                "keyId": kid,
                "keyType": kind,
                "privateKeyMultibase": secret.get_private_keymultibase().unwrap(),
            })
        })
        .collect();
    signed_by(
        &vta_secret(),
        envelope(
            &format!("{TASK}#response"),
            json!({ "did": did, "secrets": entries }),
            now_epoch(),
        ),
    )
    .await
}

/// A `trust-task-error` refusal with `code`, signed by the VTA, issued now.
async fn refusal(code: &str) -> Value {
    signed_by(&vta_secret(), refusal_body(code, now_epoch())).await
}

fn refusal_body(code: &str, at: u64) -> Value {
    envelope(
        trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI,
        json!({ "code": code, "message": "refused" }),
        at,
    )
}

/// In-memory `SecretStore` with the real backends' whole-blob `set`. A clone
/// shares the same secrets. `failing_sets` writes fail before one succeeds.
#[derive(Clone)]
struct MemSecretStore {
    secrets: Arc<StdMutex<Option<ServerSecrets>>>,
    failing_sets: Arc<AtomicUsize>,
    /// Run at each `set`, before it lands: what a test checks the order of
    /// writes with. Returning `true` makes that `set` never complete, as a
    /// stalled remote store would.
    on_set: SetHook,
    /// The next `get` pauses on it: what a test holds a reload mid-way with.
    get_gate: Arc<StdMutex<Option<Arc<Gate>>>>,
    /// Every `get` fails while it is set.
    unreadable: Arc<AtomicBool>,
    gets: Arc<AtomicUsize>,
}

/// A deterministic barrier: `reached` once the paused call is there,
/// `release` to let it go on.
#[derive(Default)]
struct Gate {
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

type SetHook = Arc<StdMutex<Option<Box<dyn Fn() -> bool + Send + Sync>>>>;

impl MemSecretStore {
    fn new(secrets: ServerSecrets) -> Self {
        Self {
            secrets: Arc::new(StdMutex::new(Some(secrets))),
            failing_sets: Arc::new(AtomicUsize::new(0)),
            on_set: Arc::default(),
            get_gate: Arc::default(),
            unreadable: Arc::default(),
            gets: Arc::default(),
        }
    }
    fn snapshot(&self) -> ServerSecrets {
        self.secrets
            .lock()
            .unwrap()
            .clone()
            .expect("secrets present")
    }
    fn replace(&self, secrets: ServerSecrets) {
        *self.secrets.lock().unwrap() = Some(secrets);
    }
}

impl SecretStore for MemSecretStore {
    fn get(&self) -> BoxFuture<'_, Result<Option<ServerSecrets>, AppError>> {
        let v = self.secrets.lock().unwrap().clone();
        let gate = self.get_gate.lock().unwrap().take();
        self.gets.fetch_add(1, Ordering::SeqCst);
        let unreadable = self.unreadable.load(Ordering::SeqCst);
        Box::pin(async move {
            if unreadable {
                return Err(AppError::Internal("the secret store is unavailable".into()));
            }
            if let Some(gate) = gate {
                gate.reached.notify_one();
                gate.release.notified().await;
            }
            Ok(v)
        })
    }
    fn set(&self, secrets: &ServerSecrets) -> BoxFuture<'_, Result<(), AppError>> {
        let stall = self
            .on_set
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|hook| hook());
        if stall {
            return Box::pin(std::future::pending());
        }
        let left = self.failing_sets.load(Ordering::SeqCst);
        let fail = left > 0;
        if fail {
            self.failing_sets.store(left - 1, Ordering::SeqCst);
        }
        if !fail {
            *self.secrets.lock().unwrap() = Some(secrets.clone());
        }
        Box::pin(async move {
            if fail {
                Err(AppError::Internal("the secret store is unavailable".into()))
            } else {
                Ok(())
            }
        })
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

/// A VTA serving `served` (its discovery answer): a 1.0 request is answered
/// with what `reply` makes, a 2.0 request with the next of `sealed`. Counts
/// the requests of each version actually sent, and records the policy every
/// fetch carried. The version is chosen by the pull's own
/// [`VersionPolicy::choose`], as the real fetcher chooses it.
struct Scripted {
    reply: Box<dyn Fn() -> Result<Fetched, String> + Send + Sync>,
    sealed: StdMutex<std::collections::VecDeque<Result<ContextSecretsRelease, VtaError>>>,
    served: Vec<String>,
    calls: AtomicUsize,
    sealed_calls: AtomicUsize,
    policies: StdMutex<Vec<VersionPolicy>>,
    /// The DID the context has; unset, the service's own.
    context_did: StdMutex<Option<Result<Option<String>, String>>>,
}

impl Scripted {
    fn new(reply: impl Fn() -> Result<Fetched, String> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            sealed: StdMutex::default(),
            served: vec![TASK.to_string()],
            calls: AtomicUsize::new(0),
            sealed_calls: AtomicUsize::new(0),
            policies: StdMutex::default(),
            context_did: StdMutex::default(),
        })
    }
    /// Always the document `doc`.
    fn document(doc: Value) -> Arc<Self> {
        Self::new(move || Ok(Fetched::Reply(ReplyDocument::new(doc.clone()))))
    }
    fn failing(why: &'static str) -> Arc<Self> {
        Self::new(move || Err(why.to_string()))
    }
    /// A VTA serving 2.0 and 1.0, answering 2.0 requests with `answers` in
    /// turn (1.0 requests with a failure, which no test expects to see).
    fn sealed(answers: Vec<Result<ContextSecretsRelease, VtaError>>) -> Arc<Self> {
        Self::serving(&[TASK_SEALED, TASK], answers)
    }
    /// A VTA serving `served`, answering 2.0 requests with `answers`.
    fn serving(
        served: &[&str],
        answers: Vec<Result<ContextSecretsRelease, VtaError>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(|| Err("a 1.0 request was sent".into())),
            sealed: StdMutex::new(answers.into()),
            served: served.iter().map(|s| s.to_string()).collect(),
            calls: AtomicUsize::new(0),
            sealed_calls: AtomicUsize::new(0),
            policies: StdMutex::default(),
            context_did: StdMutex::default(),
        })
    }
    /// 1.0 requests sent.
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    /// 2.0 requests sent.
    fn sealed_calls(&self) -> usize {
        self.sealed_calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl KeyFetcher for Scripted {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String> {
        assert_eq!(request.context_id, "svc-context");
        assert_eq!(request.credential.vta_did, vta_did());
        assert_eq!(request.credential.did, ADMIN_DID);
        self.policies.lock().unwrap().push(request.versions);
        match request.versions.choose(&self.served) {
            Choice::Classical => {
                self.calls.fetch_add(1, Ordering::SeqCst);
                (self.reply)()
            }
            Choice::Sealed => {
                request.sealed.record().await?;
                self.sealed_calls.fetch_add(1, Ordering::SeqCst);
                let answer = self.sealed.lock().unwrap().pop_front().unwrap_or_else(|| {
                    Err(VtaError::Protocol("no scripted 2.0 answer left".into()))
                });
                Ok(Fetched::Sealed(Box::new(answer)))
            }
            Choice::None(why) => Ok(Fetched::NotAsked(why)),
        }
    }

    async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String> {
        let scripted = self.context_did.lock().unwrap().clone();
        scripted.unwrap_or_else(|| Ok(Some(request.expected_did.clone())))
    }
}

/// Never answers within the pull's timeout.
struct Silent;

#[async_trait::async_trait]
impl KeyFetcher for Silent {
    async fn fetch(&self, _request: &FetchRequest) -> Result<Fetched, String> {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        Err("unreachable".into())
    }

    async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String> {
        Ok(Some(request.expected_did.clone()))
    }
}

/// A `timeout_secs` no test waits out: on a busy machine a scripted fetch, or
/// the writes after it, can take more than a second. A test about the timeout
/// asks for [`impatient`].
fn config(max_attempts: u32) -> KeyPullConfig {
    KeyPullConfig {
        enabled: true,
        interval_secs: 0,
        timeout_secs: 60,
        max_attempts,
        backoff_secs: 30,
        backoff_max_secs: 100,
    }
}

fn vta() -> VtaConfig {
    VtaConfig {
        url: None,
        did: Some(vta_did()),
        context_id: Some("svc-context".into()),
    }
}

/// A pull whose boot pull has already run, so a test looks at one trigger at
/// a time (the boot pull has tests of its own, below).
fn pull_with(fetcher: Arc<dyn KeyFetcher>, max_attempts: u32) -> Arc<KeyPull> {
    pull_as(&config(max_attempts), fetcher)
}

/// [`config`] for a test in which something never answers.
fn impatient() -> KeyPullConfig {
    KeyPullConfig {
        timeout_secs: 1,
        ..config(3)
    }
}

fn pull_as(config: &KeyPullConfig, fetcher: Arc<dyn KeyFetcher>) -> Arc<KeyPull> {
    let pull = KeyPull::new(config, &vta(), fetcher).expect("configured");
    pull.state().probe_pending = false;
    pull
}

fn credential() -> String {
    let admin = Secret::generate_ed25519(None, None);
    crate::server::vta_setup::build_vta_credential_b64(
        ADMIN_DID,
        &admin.get_private_keymultibase().unwrap(),
        &vta_did(),
        None,
    )
    .unwrap()
}

fn refused() -> identity::ReloadOutcome {
    identity::ReloadOutcome::Refused {
        reason: format!("no key for {SVC_DID}#key-2"),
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

/// A bare identity with only a credential held, for the tests that never
/// reach an install. Its DID document — hosted, level 1, classical — is what
/// the pull reads before asking the VTA anything.
#[cfg(feature = "store-fjall")]
struct Bare {
    did: String,
    store: Store,
    identity: Arc<ServiceIdentity>,
    secret_store: MemSecretStore,
}

#[cfg(feature = "store-fjall")]
impl Bare {
    async fn new(credential: Option<String>) -> Self {
        Self::with_document(credential, |_, _| {}).await
    }

    /// [`Self::new`], its document then changed by `change` (given the
    /// document and the DID) and published as version 2.
    async fn with_document(
        credential: Option<String>,
        change: impl FnOnce(&mut Value, &str),
    ) -> Self {
        use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).unwrap();
        let doc = build_did_document(
            "example.com",
            "bare",
            &signing.get_public_keymultibase().unwrap(),
            &DidDocumentOptions {
                key_agreement_multibase: Some(&ka.get_public_keymultibase().unwrap()),
                ..DidDocumentOptions::default()
            },
        );
        let (_scid, v1) = create_log_entry(&doc, &signing).await.unwrap();
        let head = crate::server::own_did_entry::own_log_head(&v1, &signing).unwrap();
        let did = head.document["id"].as_str().unwrap().to_string();
        let store = fjall_store().await;
        let mut changed = head.document.clone();
        change(&mut changed, &did);
        if changed == head.document {
            host(&store, &did, &v1).await;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let (v2, _) =
                crate::server::own_did_entry::append_own_document_entry(&v1, &signing, &changed)
                    .await
                    .unwrap();
            host(&store, &did, &v2).await;
        }
        let identity =
            ServiceIdentity::from_signing_secret(&did, Secret::generate_ed25519(None, None))
                .await
                .unwrap();
        Self {
            did,
            store,
            identity,
            secret_store: MemSecretStore::new(ServerSecrets {
                signing_key: String::new(),
                key_agreement_key: String::new(),
                jwt_signing_key: String::new(),
                vta_credential: credential,
                retired: Vec::new(),
                operating_keys: Default::default(),
            }),
        }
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
        Self::with(false).await
    }

    /// `additive`: the new document lists the new key-agreement key beside
    /// the held one (`#key-1` stays), instead of replacing it.
    async fn with(additive: bool) -> Self {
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
        let secrets = ServerSecrets {
            signing_key: signing.get_private_keymultibase().unwrap(),
            key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
            jwt_signing_key: Secret::generate_ed25519(None, None)
                .get_private_keymultibase()
                .unwrap(),
            vta_credential: Some(credential()),
            retired: Vec::new(),
            operating_keys: Default::default(),
        };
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
        if additive {
            let added = json!({
                "id": new_kid, "type": "Multikey", "controller": did,
                "publicKeyMultibase": new_ka.get_public_keymultibase().unwrap(),
            });
            v2_doc["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(added);
            v2_doc["keyAgreement"]
                .as_array_mut()
                .unwrap()
                .push(json!(new_kid));
        } else {
            for vm in v2_doc["verificationMethod"].as_array_mut().unwrap() {
                if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-1")) {
                    vm["id"] = json!(new_kid);
                    vm["publicKeyMultibase"] = json!(new_ka.get_public_keymultibase().unwrap());
                }
            }
            v2_doc["keyAgreement"] = json!([new_kid]);
        }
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
    async fn bundle(&self) -> Value {
        response(
            &self.did,
            &[
                (format!("{}#key-0", self.did), "ed25519", &self.signing),
                (format!("{}#key-2", self.did), "x25519", &self.new_ka),
            ],
        )
        .await
    }

    /// Attach `fetcher`'s pull, reload onto the rotated document (refused:
    /// the new key is not held) and return the pull.
    async fn wanting(&self, fetcher: Arc<dyn KeyFetcher>) -> Arc<KeyPull> {
        self.wanting_as(&config(3), fetcher).await
    }

    async fn wanting_as(
        &self,
        config: &KeyPullConfig,
        fetcher: Arc<dyn KeyFetcher>,
    ) -> Arc<KeyPull> {
        let pull = pull_as(config, fetcher);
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

    async fn remembered(&self) -> RevokedSet {
        revocation::remembered(&self.store.keyspace(KS_IDENTITY).unwrap())
            .await
            .unwrap()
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
    let record: crate::did_ops::DidRecord = serde_json::from_value(json!({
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

// ---------------------------------------------------------------------------
// Installing
// ---------------------------------------------------------------------------

/// A classical bundle goes through the shared install path, the reload after
/// it rotates onto the fetched key, and the context is remembered as holding
/// the service's DID.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_classical_bundle_installs_through_the_shared_path_and_the_reload_picks_it_up() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::document(fx.bundle().await);
    let pull = fx.wanting(fetcher.clone()).await;

    let now = now_epoch();
    let outcome = pull.tick_at(&fx.ctx(), now).await;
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
    assert!(pull.seen_holding(&fx.ctx()).await.unwrap());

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
        pull.tick_at(&fx.ctx(), now + 1).await,
        PullOutcome::Idle,
        "nothing is fetched again"
    );
    assert_eq!(fetcher.calls(), 1);
}

/// A document already followed that lists a key the service did not hold
/// yet: after the 1.0 install, the reload finds the document unchanged but
/// the store holding a key of it the live set lacks, and loads the key set
/// in place, so the key decrypts. A halted key is never loaded that way.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_install_under_an_unchanged_document_reaches_the_resolver() {
    for halted in [false, true] {
        let fx = Rotation::with(true).await;
        let new_kid = format!("{}#key-2", fx.did);
        // The service follows the document, which lists a key-agreement key
        // beside the held one that the service does not hold yet.
        let first = fx.reload().await;
        assert!(!fx.decrypts(&new_kid).await, "{first:?}");
        assert_eq!(
            fx.reload().await,
            identity::ReloadOutcome::Unchanged,
            "the document is the one followed"
        );

        // The 1.0 path's install (`install_fetched` → `install_bundle`).
        let (document, _) =
            identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
                .await
                .unwrap();
        let entry =
            |kid: &str, key_type: KeyType, key: &Secret| vta_sdk::did_secrets::SecretEntry {
                key_id: format!("{}{kid}", fx.did),
                key_type,
                private_key_multibase: key.get_private_keymultibase().unwrap(),
            };
        let bundle = DidSecretsBundle {
            did: fx.did.clone(),
            secrets: vec![
                entry("#key-0", KeyType::Ed25519, &fx.signing),
                entry("#key-1", KeyType::X25519, &fx.old_ka),
                entry("#key-2", KeyType::X25519, &fx.new_ka),
            ],
        };
        let held = fx.secret_store.snapshot();
        crate::server::key_import::install_bundle(
            &fx.store,
            &fx.secret_store,
            &bundle,
            crate::server::key_import::InstallTarget {
                document: Some(&document),
                server_did: Some(&fx.did),
                now: now_epoch(),
                retain_secs: 3600,
            },
            Some(&held),
            &Default::default(),
        )
        .await
        .expect("installs");
        if halted {
            let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
            revocation::remember_halted(
                &ks,
                &RevokedSet::from_keys([fx.new_ka.get_public_keymultibase().unwrap()]),
            )
            .await
            .unwrap();
        }

        let reloaded = fx.reload().await;
        if halted {
            assert!(!fx.decrypts(&new_kid).await, "a halted key is never loaded");
            assert!(fx.identity.secret(&new_kid).is_none(), "{reloaded:?}");
            assert_eq!(
                reloaded,
                identity::ReloadOutcome::Unchanged,
                "a halted key held is not a key to load"
            );
            assert_eq!(fx.reload().await, identity::ReloadOutcome::Unchanged);
        } else {
            assert!(
                matches!(reloaded, identity::ReloadOutcome::KeySetChanged { .. }),
                "{reloaded:?}"
            );
            assert!(fx.decrypts(&new_kid).await, "the installed key decrypts");
            assert_eq!(
                fx.reload().await,
                identity::ReloadOutcome::Unchanged,
                "and nothing more is loaded"
            );
        }
    }
}

/// 1.0 is for classical keys only: one post-quantum key in the bundle and
/// nothing is installed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_bundle_with_any_post_quantum_key_installs_nothing() {
    let fx = Rotation::new().await;
    let before = fx.secret_store.snapshot();
    let pq = Secret::generate_ml_dsa_65(None, None);
    let doc = response(
        &fx.did,
        &[
            (format!("{}#key-0", fx.did), "ed25519", &fx.signing),
            (format!("{}#key-2", fx.did), "x25519", &fx.new_ka),
            (format!("{}#op-pq", fx.did), "mldsa65", &pq),
        ],
    )
    .await;
    let pull = fx.wanting(Scripted::document(doc)).await;

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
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
        pull.state().want.is_some(),
        "still wanting the key, so health stays degraded on the gap"
    );
}

/// The screen reads the key itself, not only its label: a post-quantum key
/// stated as Ed25519, or a key that does not decode, is refused too.
#[test]
fn the_classical_screen_reads_the_key_not_only_its_label() {
    let key = |id: &str, key_type: KeyType, private: String| FetchedKey {
        key_id: id.into(),
        key_type,
        private_key_multibase: Zeroizing::new(private),
    };
    let private = |s: &Secret| s.get_private_keymultibase().unwrap();
    let bundle = |secrets| FetchedBundle {
        did: "did:webvh:x:example.com:svc".into(),
        secrets,
    };
    let ed = Secret::generate_ed25519(None, None);
    let x = Secret::generate_x25519(None, None).unwrap();
    let pq = Secret::generate_ml_dsa_65(None, None);
    assert!(
        non_classical_keys(&bundle(vec![
            key("#a", KeyType::Ed25519, private(&ed)),
            key("#b", KeyType::X25519, private(&x)),
        ]))
        .is_empty()
    );
    assert_eq!(
        non_classical_keys(&bundle(vec![key(
            "#mislabelled",
            KeyType::Ed25519,
            private(&pq)
        )])),
        vec!["#mislabelled".to_string()]
    );
    assert_eq!(
        non_classical_keys(&bundle(vec![key(
            "#kem",
            KeyType::MlKem1024,
            private(&Secret::generate_ml_kem_1024(None, None))
        )])),
        vec!["#kem".to_string()]
    );
    assert_eq!(
        non_classical_keys(&bundle(vec![key(
            "#garbled",
            KeyType::Ed25519,
            "not a key".into()
        )])),
        vec!["#garbled".to_string()]
    );
}

/// A key the service knows revoked is refused in a fetched bundle as in an
/// offline import: nothing is stored.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_key_in_a_fetched_bundle_is_refused() {
    let fx = Rotation::new().await;
    revocation::remember(
        &fx.store.keyspace(KS_IDENTITY).unwrap(),
        &RevokedSet::from_keys([fx.new_ka.get_public_keymultibase().unwrap()]),
    )
    .await
    .unwrap();
    let before = fx.secret_store.snapshot();
    let pull = fx.wanting(Scripted::document(fx.bundle().await)).await;

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    let PullOutcome::Failed { reason } = outcome else {
        panic!("refused: {outcome:?}");
    };
    assert!(reason.contains("revoked"), "{reason}");
    let after = fx.secret_store.snapshot();
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert!(after.retired.is_empty());
    assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
}

/// A reply that does not conform to the pinned schema — here a `keyType` the
/// schema does not list — installs nothing and is refused (with a security
/// alert), not retried silently.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_bundle_that_does_not_match_the_schema_is_refused() {
    let fx = Bare::new(Some(credential())).await;
    let unknown = signed_by(
        &vta_secret(),
        envelope(
            &format!("{TASK}#response"),
            json!({ "did": fx.did, "secrets": [{
                "keyId": format!("{}#key-0", fx.did),
                "keyType": "rsa4096",
                "privateKeyMultibase": "z1111",
            }] }),
            now_epoch(),
        ),
    )
    .await;
    let pull = pull_with(Scripted::document(unknown), 3);
    pull.note_reload(&fx.identity, Some(&refused()));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("schema")),
        "{outcome:?}"
    );
    assert_eq!(pull.state().attempts, 1, "counted, and so bounded");
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
}

// ---------------------------------------------------------------------------
// Withdrawal
// ---------------------------------------------------------------------------

/// A believed `failedPrecondition` from a context seen to hold this DID
/// withdraws the keys: every live key dropped (one only memory held
/// included), every key remembered revoked, the store purged, the
/// withdrawal recorded, signing suspended for good, health degraded and the
/// listener to be stopped.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_believed_failed_precondition_from_a_context_seen_to_hold_the_did_destroys_the_keys() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);
    let pull = fx.wanting(fetcher.clone()).await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    // The store no longer holds the key-agreement key; memory still does.
    let mut held = fx.secret_store.snapshot();
    held.key_agreement_key = String::new();
    fx.secret_store.replace(held);
    let old_ka_kid = format!("{}#key-1", fx.did);
    assert!(fx.decrypts(&old_ka_kid).await);

    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );

    let held = fx.secret_store.snapshot();
    assert!(held.signing_key.is_empty(), "the signing key is destroyed");
    assert!(held.retired.is_empty() && held.operating_keys.is_empty());
    let remembered = fx.remembered().await;
    for key in [&fx.signing, &fx.old_ka] {
        assert!(
            remembered.contains(&key.get_public_keymultibase().unwrap()),
            "never stored or used again, the key only memory held included"
        );
    }
    assert!(!fx.decrypts(&old_ka_kid).await, "out of memory at once");
    assert!(
        !fx.decrypts(&format!("{}#key-0", fx.did)).await,
        "every live key goes"
    );
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.suspended_for_revocation());
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));
    assert!(pull.listener_needs_stopping(&fx.identity));
    pull.note_listener_stopped();
    assert!(!pull.listener_needs_stopping(&fx.identity));
    assert!(
        !fx.identity.resume_signing(Some(u64::MAX)).await,
        "no document resumes it"
    );
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch() + 5_000).await,
        PullOutcome::Idle,
        "a withdrawn identity asks for nothing"
    );
    assert_eq!(fetcher.calls(), 1);
}

/// The same refusal from a context that has no DID, another DID, or whose DID
/// cannot be read, never seen to hold this one: a wrong `context_id`, not a
/// withdrawal. Nothing stops, nothing is refused, and it is asked again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_failed_precondition_about_no_did_of_ours_changes_nothing() {
    for context_did in [
        Ok(None),
        Ok(Some("did:webvh:other:elsewhere.example".to_string())),
        Err("no answer".to_string()),
    ] {
        for sealed in [false, true] {
            let fx = Rotation::new().await;
            let before = fx.secret_store.snapshot();
            let fetcher = if sealed {
                Scripted::sealed(vec![Err(VtaError::ContextKeysWithdrawn("none".into()))])
            } else {
                Scripted::document(refusal(WITHDRAWN_CODE).await)
            };
            *fetcher.context_did.lock().unwrap() = Some(context_did.clone());
            let pull = booting(fetcher.clone());
            let now = now_epoch();
            let outcome = pull.tick_at(&fx.ctx(), now).await;
            assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
            assert!(!fx.identity.withdrawn());
            assert!(fx.identity.signing_suspension().is_none());
            assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
            assert!(fx.remembered().await.keys().is_empty());
            assert_eq!(fx.secret_store.snapshot().signing_key, before.signing_key);
            let asked = fetcher.calls() + fetcher.sealed_calls();
            pull.tick_at(&fx.ctx(), now + 1_000).await;
            assert!(
                fetcher.calls() + fetcher.sealed_calls() > asked,
                "asked again after the backoff"
            );
        }
    }
}

/// The DID is recorded on the context between the refusal and the question
/// which DID it has: the keys are asked for again, and their answer stands.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_did_recorded_after_the_refusal_halts_nothing() {
    let fx = Rotation::new().await;
    // The second request gets no refusal (the script has no more answers).
    let fetcher = Scripted::sealed(vec![Err(VtaError::ContextKeysWithdrawn("none".into()))]);
    let outcome = booting(fetcher.clone())
        .tick_at(&fx.ctx(), now_epoch())
        .await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    assert_eq!(fetcher.sealed_calls(), 2, "asked again before halting");
    assert!(!fx.identity.withdrawn());
    assert!(fx.identity.signing_suspension().is_none());
    assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert!(fx.remembered().await.keys().is_empty());
}

/// Halting takes two refusals, and either spelling of the service's DID.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn two_refusals_halt_whichever_way_the_context_spells_the_did() {
    for scid in [false, true] {
        let fx = Rotation::new().await;
        let refused = || Err(VtaError::ContextKeysWithdrawn("none".into()));
        let fetcher = Scripted::sealed(vec![refused(), refused()]);
        let did = match scid {
            false => fx.did.clone(),
            true => crate::scid::scid_alias(&fx.did),
        };
        assert_eq!(scid, did != fx.did);
        *fetcher.context_did.lock().unwrap() = Some(Ok(Some(did)));
        let outcome = booting(fetcher.clone())
            .tick_at(&fx.ctx(), now_epoch())
            .await;
        assert!(matches!(outcome, PullOutcome::Halted { .. }), "{outcome:?}");
        assert_eq!(fetcher.sealed_calls(), 2);
        assert!(fx.identity.withdrawn());
    }
}

/// A record of what the context released that cannot be read is no reason to
/// halt by itself: the VTA is asked which DID the context has, as without one.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unreadable_record_still_asks_which_did_the_context_has() {
    for (context_did, halts) in [
        (Ok(None), false),
        (Ok(Some("did:webvh:other:other.example".into())), false),
        (Err("no answer".to_string()), false),
        (Ok(Some(String::new())), true),
    ] {
        let fx = Rotation::new().await;
        let refused = || Err(VtaError::ContextKeysWithdrawn("none".into()));
        let fetcher = Scripted::sealed(vec![refused(), refused()]);
        *fetcher.context_did.lock().unwrap() = Some(match halts {
            true => Ok(Some(fx.did.clone())),
            false => context_did,
        });
        let pull = booting(fetcher);
        fx.store
            .keyspace(KS_IDENTITY)
            .unwrap()
            .insert(
                format!("{SEEN_PREFIX}{}", pull.context_id).into_bytes(),
                &json!({"not": "a DID"}),
            )
            .await
            .unwrap();
        let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
        assert_eq!(
            matches!(outcome, PullOutcome::Halted { .. }),
            halts,
            "{outcome:?}"
        );
        assert_eq!(fx.identity.withdrawn(), halts);
        assert_eq!(
            withdrawal_recorded(&fx.store, &fx.did).await.unwrap(),
            halts
        );
    }
}

/// While the VTA refuses the keys and does not say which DID the context has,
/// they may be withdrawn: the service goes on, and asks at the backoff, past
/// `max_attempts`, until the VTA says.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_refusal_the_vta_does_not_explain_is_asked_about_until_it_does() {
    for (settled, halts) in [(true, true), (false, false)] {
        for boot in [true, false] {
            let fx = Rotation::new().await;
            let refused = || Err(VtaError::ContextKeysWithdrawn("none".into()));
            let fetcher = Scripted::sealed((0..30).map(|_| refused()).collect());
            *fetcher.context_did.lock().unwrap() = Some(Err("no answer".into()));
            // At boot, or on `interval_secs` with nothing missing.
            let every_minute = KeyPullConfig {
                interval_secs: 60,
                ..config(3)
            };
            let pull = match boot {
                true => booting(fetcher.clone()),
                false => KeyPull::new(&every_minute, &vta(), fetcher.clone()).unwrap(),
            };
            pull.state().probe_pending = boot;
            let mut now = now_epoch();
            for asked in 1..=8 {
                pull.tick_at(&fx.ctx(), now).await;
                assert_eq!(fetcher.sealed_calls(), asked);
                pull.tick_at(&fx.ctx(), now + 1).await;
                assert_eq!(fetcher.sealed_calls(), asked, "not before the backoff");
                // `backoff_max_secs`, never longer.
                now += 100;
            }
            assert!(!fx.identity.withdrawn());
            assert!(!pull.state().exhausted_said);

            *fetcher.context_did.lock().unwrap() = Some(match settled {
                true => Ok(Some(fx.did.clone())),
                false => Ok(None),
            });
            pull.tick_at(&fx.ctx(), now).await;
            assert_eq!(fx.identity.withdrawn(), halts);
            // A wrong context: the ordinary bound again, and why is said.
            if boot && !halts {
                let asked = fetcher.sealed_calls();
                pull.tick_at(&fx.ctx(), now + 1_000).await;
                assert_eq!(fetcher.sealed_calls(), asked);
                let state = pull.state();
                assert!(state.exhausted_said);
                assert!(
                    state.last_failure.contains("has no DID recorded"),
                    "{}",
                    state.last_failure
                );
            }
        }
    }
}

/// The VTA names this service's DID, and the request that would confirm the
/// refusal gets no answer: still not settled, so still asked.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_refusal_that_is_not_confirmed_is_asked_about_until_it_is() {
    let fx = Rotation::new().await;
    let refused = || Err(VtaError::ContextKeysWithdrawn("none".into()));
    let silent = || Err(VtaError::Protocol("no answer".into()));
    let mut answers = vec![refused()];
    answers.extend((0..8).map(|_| silent()));
    answers.extend([refused(), refused()]);
    let fetcher = Scripted::sealed(answers);
    let pull = booting(fetcher.clone());
    let mut now = now_epoch();
    for _ in 0..8 {
        pull.tick_at(&fx.ctx(), now).await;
        assert!(!fx.identity.withdrawn());
        now += 100;
    }
    pull.tick_at(&fx.ctx(), now).await;
    assert!(fx.identity.withdrawn());
}

/// The same refusal from a context never seen to release this DID's keys, and
/// whose DID the VTA says it is, stops operating as a withdrawal does —
/// every key out of memory, recorded so a restart stays stopped — but
/// destroys nothing until the operator recovers: `identity-clear-withdrawal`,
/// onto a fresh key set, destroys every halted key held (retired ones too),
/// and fails closed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_failed_precondition_from_a_context_never_seen_to_hold_the_did_halts_without_destroying()
{
    let fx = Rotation::new().await;
    let before = fx.secret_store.snapshot();
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Halted { reason } if reason.contains("context_id")),
        "{outcome:?}"
    );
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.signing_suspension().is_some());
    assert!(pull.listener_needs_stopping(&fx.identity));
    for kid in ["#key-0", "#key-1"] {
        let kid = format!("{}{kid}", fx.did);
        assert!(fx.identity.secret(&kid).is_none(), "{kid} still live");
        assert!(!fx.decrypts(&kid).await, "{kid} still decrypts");
    }
    let after = fx.secret_store.snapshot();
    assert_eq!(after.signing_key, before.signing_key, "nothing destroyed");
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    let remembered = fx.remembered().await;
    for key in [&fx.signing, &fx.old_ka] {
        let public = key.get_public_keymultibase().unwrap();
        assert!(remembered.contains(&public), "the halted keys are refused");
        assert!(
            !remembered.keys().contains(&revocation::canonical(&public)),
            "but never remembered revoked, which the boot purge destroys"
        );
    }
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // The next boot's purge leaves the halted keys in the secret store.
    let booted = ServiceIdentity::from_signing_secret(&fx.did, fx.signing.clone())
        .await
        .unwrap();
    identity::enforce_revocations_at_boot(
        Some(&booted),
        &fx.store,
        Ok(Box::new(fx.secret_store.clone())),
    )
    .await;
    let after_boot = fx.secret_store.snapshot();
    assert_eq!(
        after_boot.signing_key, before.signing_key,
        "not destroyed at boot"
    );
    assert_eq!(after_boot.key_agreement_key, before.key_agreement_key);
    // A full boot load refuses them: nothing loaded, and the service halted.
    let loaded = load_identity(Some(&fx.did), None, protocols(), &after_boot, &fx.store)
        .await
        .expect("the identity loads, without its halted keys");
    for kid in ["#key-0", "#key-1"] {
        let kid = format!("{}{kid}", fx.did);
        assert!(loaded.secret(&kid).is_none(), "{kid} loaded");
        assert!(
            loaded.secrets_resolver.get_secret(&kid).await.is_none(),
            "{kid} resolvable"
        );
    }
    assert!(restore_withdrawal(&loaded, &fx.store).await);

    // A restart stays halted, on the keys it still holds.
    let restarted = ServiceIdentity::from_signing_secret(&fx.did, fx.signing.clone())
        .await
        .unwrap();
    assert!(
        restore_withdrawal(&restarted, &fx.store).await,
        "a restart stays halted"
    );
    assert!(restarted.withdrawn());
    assert!(restarted.secret(&format!("{}#key-0", fx.did)).is_none());

    // Cleared under the same rules, so never back onto the halted keys:
    // the held pair is refused as revoked, and so is the document's own
    // signing key, which was live when the service halted.
    let (document, _) =
        identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
            .await
            .unwrap();
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("revoked"), "{refused}");
    let mut onto_halted = fx.secret_store.snapshot();
    onto_halted.key_agreement_key = fx.new_ka.get_private_keymultibase().unwrap();
    fx.secret_store.replace(onto_halted);
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("revoked"), "{refused}");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // Still refused after a restart: the refusal is in the store.
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("revoked"), "{refused}");

    // A fresh key set the rotated document lists: cleared, and the service
    // operates again.
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let mut rotated = document.clone();
    for vm in rotated["verificationMethod"].as_array_mut().unwrap() {
        let id = vm["id"].as_str().unwrap().to_string();
        let key = if id.ends_with("#key-0") {
            &signing
        } else {
            &ka
        };
        vm["publicKeyMultibase"] = json!(key.get_public_keymultibase().unwrap());
    }
    // The import kept the halted pair as a retired entry: it does not block
    // the clear, which destroys it.
    let halted_publics: Vec<String> = [&fx.signing, &fx.old_ka]
        .iter()
        .map(|k| revocation::canonical(&k.get_public_keymultibase().unwrap()))
        .collect();
    fx.secret_store.replace(ServerSecrets {
        signing_key: signing.get_private_keymultibase().unwrap(),
        key_agreement_key: ka.get_private_keymultibase().unwrap(),
        jwt_signing_key: String::new(),
        vta_credential: Some(credential()),
        retired: vec![crate::server::secret_store::RetiredKeys {
            ka_kid: format!("{}#key-1", fx.did),
            key_agreement_key: fx.old_ka.get_private_keymultibase().unwrap(),
            signing_kid: format!("{}#key-0", fx.did),
            signing_key: fx.signing.get_private_keymultibase().unwrap(),
            operating_keys: Default::default(),
            expires_at: Some(now_epoch() + 3600),
        }],
        operating_keys: Default::default(),
    });
    let with_halted = fx.secret_store.snapshot();
    let holds_halted = |secrets: &ServerSecrets| {
        let held = revocation::held_keys(secrets);
        halted_publics.iter().any(|k| held.keys().contains(k))
    };
    assert!(holds_halted(&with_halted));

    // A store that cannot be made durable: nothing destroyed, still halted.
    let refused = clear_withdrawal(
        &fx.store.failing_persist(),
        &fx.secret_store,
        &fx.did,
        &rotated,
    )
    .await
    .unwrap_err();
    assert!(refused.contains("stays halted"), "{refused}");
    assert!(holds_halted(&fx.secret_store.snapshot()), "keys intact");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // A secret store that refuses the write: nothing destroyed, still halted.
    fx.secret_store.failing_sets.store(1, Ordering::SeqCst);
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &rotated)
        .await
        .unwrap_err();
    assert!(refused.contains("could not be purged"), "{refused}");
    assert!(refused.contains("stays halted"), "{refused}");
    assert!(holds_halted(&fx.secret_store.snapshot()), "keys intact");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // The removal of the record cannot be made durable: the keys are
    // destroyed, and the error says so.
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    let record = ks
        .get_raw(WITHDRAWN_KEY.as_bytes().to_vec())
        .await
        .unwrap()
        .unwrap();
    let refused = clear_withdrawal(
        &fx.store.failing_persist_after(1),
        &fx.secret_store,
        &fx.did,
        &rotated,
    )
    .await
    .unwrap_err();
    assert!(refused.contains("could not be made durable"), "{refused}");
    assert!(refused.contains("halted keys destroyed"), "{refused}");
    assert!(!holds_halted(&fx.secret_store.snapshot()), "destroyed");

    // The store lost the removal: the record is back, and the clear, run
    // again, clears it, the keys being gone already.
    ks.insert_raw(WITHDRAWN_KEY.as_bytes().to_vec(), record)
        .await
        .unwrap();
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert_eq!(
        clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &rotated)
            .await
            .expect("cleared"),
        WithdrawalKind::Halted,
        "the record said a halt"
    );
    assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    let cleared = fx.secret_store.snapshot();
    assert!(!holds_halted(&cleared), "the halted keys are destroyed");
    assert!(cleared.retired.is_empty(), "{:?}", cleared.retired.len());
    assert_eq!(
        cleared.signing_key,
        signing.get_private_keymultibase().unwrap()
    );
    assert_eq!(
        cleared.key_agreement_key,
        ka.get_private_keymultibase().unwrap()
    );
    let remembered = fx.remembered().await;
    for key in &halted_publics {
        assert!(
            remembered.keys().contains(key),
            "remembered revoked too: {key}"
        );
    }
    assert!(!remembered.contains(&signing.get_public_keymultibase().unwrap()));
    let corrected = ServiceIdentity::from_signing_secret(&fx.did, signing.clone())
        .await
        .unwrap();
    assert!(
        !restore_withdrawal(&corrected, &fx.store).await,
        "operates again"
    );
    // The halt rows stay: the halted keys are refused for good.
    assert!(
        fx.remembered()
            .await
            .contains(&fx.signing.get_public_keymultibase().unwrap())
    );
}

/// A halt whose record cannot be written is retried every tick, the keys out
/// of memory meanwhile, and still destroys nothing.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_halt_that_cannot_be_recorded_is_retried() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    let allowed = Arc::new(AtomicUsize::new(0));
    let failing = fx.store.failing_writes_in(KS_IDENTITY, allowed.clone());
    let ctx = PullContext {
        store: &failing,
        ..fx.ctx()
    };
    let first = pull.tick_at(&ctx, now_epoch()).await;
    assert!(matches!(first, PullOutcome::Failed { .. }), "{first:?}");
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.secret(&format!("{}#key-0", fx.did)).is_none());
    assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    allowed.store(usize::MAX, Ordering::SeqCst);
    let second = pull.tick_at(&ctx, now_epoch()).await;
    assert!(matches!(second, PullOutcome::Halted { .. }), "{second:?}");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert!(
        !fx.remembered().await.is_empty(),
        "the halted keys remembered"
    );
    assert!(
        !fx.secret_store.snapshot().signing_key.is_empty(),
        "nothing purged"
    );
}

/// A refusal that is not believed changes nothing: a signer other than the
/// VTA here (the other cases are [`replies_are_believed_only_from_the_vta_to_us_now`]).
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_failed_precondition_that_is_not_believed_is_ignored() {
    let fx = Rotation::new().await;
    let before = fx.secret_store.snapshot();
    let forged = signed_by(
        &Secret::generate_ed25519(None, None),
        refusal_body(WITHDRAWN_CODE, now_epoch()),
    )
    .await;
    let pull = fx.wanting(Scripted::document(forged)).await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("not believed")),
        "{outcome:?}"
    );
    let after = fx.secret_store.snapshot();
    assert_eq!(after.signing_key, before.signing_key);
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert!(!fx.identity.withdrawn());
    assert!(!fx.identity.suspended_for_revocation());
    assert!(fx.decrypts(&format!("{}#key-1", fx.did)).await);
    assert!(fx.remembered().await.is_empty());
}

/// An answer the SDK refused as unsigned is logged as such and changes
/// nothing.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unsigned_answer_is_ignored() {
    let fx = Bare::new(Some(credential())).await;
    let pull = pull_with(
        Scripted::new(|| Ok(Fetched::Unsigned("no proof on the reply".into()))),
        3,
    );
    pull.note_reload(&fx.identity, Some(&refused()));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("unsigned")),
        "{outcome:?}"
    );
    assert!(!fx.identity.withdrawn());
}

/// A withdrawal whose writing-down fails is in force in memory at once, and
/// retried on the next tick — never Idle — until it holds, while the keys
/// leave memory regardless; the tombstone is written before the store is
/// touched.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_that_cannot_be_written_down_is_retried_until_it_is() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);
    let pull = fx.wanting(fetcher.clone()).await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    fx.secret_store.failing_sets.store(1, Ordering::SeqCst);
    let now = now_epoch();

    let first = pull.tick_at(&fx.ctx(), now).await;
    assert!(matches!(first, PullOutcome::Failed { .. }), "{first:?}");
    assert!(
        fx.identity.withdrawn(),
        "a write failing still fails closed in memory"
    );
    assert!(!fx.decrypts(&format!("{}#key-1", fx.did)).await);
    assert!(
        pull.listener_needs_stopping(&fx.identity),
        "and the listener is still stopped"
    );
    assert!(
        fx.remembered()
            .await
            .contains(&fx.signing.get_public_keymultibase().unwrap()),
        "the tombstone was written first"
    );
    assert!(
        !fx.secret_store.snapshot().signing_key.is_empty(),
        "the purge did not land"
    );

    let second = pull.tick_at(&fx.ctx(), now).await;
    assert_eq!(second, PullOutcome::Withdrawn, "retried at once, not Idle");
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
    assert_eq!(
        fetcher.calls(),
        1,
        "the retry writes; it does not ask again"
    );
    assert_eq!(pull.tick_at(&fx.ctx(), now).await, PullOutcome::Idle);
}

/// A restore of the key pull's rows only ever adds: a record comes back
/// where the store has none, a withdrawal replaces a halt of the same DID
/// (the stricter), a halt never replaces a withdrawal, nothing is removed,
/// and a seen row never overwrites the store's own.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restore_of_the_key_pull_rows_only_adds() {
    let record = |halt: bool| {
        serde_json::to_vec(&WithdrawnRecord {
            did: SVC_DID.into(),
            at: 1,
            reason: "r".into(),
            halt,
        })
        .unwrap()
    };
    let kind = |ks: &KeyspaceHandle| {
        let ks = ks.clone();
        async move {
            ks.get::<WithdrawnRecord>(WITHDRAWN_KEY.as_bytes().to_vec())
                .await
                .unwrap()
                .map(|r| r.halt)
        }
    };
    let withdrawn_row = |halt| (WITHDRAWN_KEY.as_bytes().to_vec(), record(halt));
    let seen_row = |did: &str| {
        (
            format!("{SEEN_PREFIX}ctx").into_bytes(),
            serde_json::to_vec(did).unwrap(),
        )
    };

    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    assert_eq!(
        restore_state_rows(&ks, &[withdrawn_row(true), seen_row(SVC_DID)])
            .await
            .unwrap()
            .written,
        2,
        "into an empty store, both come back"
    );
    assert_eq!(kind(&ks).await, Some(true));
    assert_eq!(
        restore_state_rows(&ks, &[withdrawn_row(false), seen_row("did:other")])
            .await
            .unwrap()
            .written,
        1,
        "a withdrawal replaces the halt; the store's seen row stays"
    );
    assert_eq!(kind(&ks).await, Some(false));
    assert_eq!(
        ks.get::<String>(format!("{SEEN_PREFIX}ctx").into_bytes())
            .await
            .unwrap()
            .as_deref(),
        Some(SVC_DID)
    );
    assert_eq!(
        restore_state_rows(&ks, &[withdrawn_row(true)])
            .await
            .unwrap()
            .written,
        0,
        "a halt never replaces a withdrawal"
    );
    assert_eq!(kind(&ks).await, Some(false));
    assert_eq!(
        restore_state_rows(&ks, &[]).await.unwrap().written,
        0,
        "a backup without a record removes nothing"
    );
    assert!(withdrawal_recorded(&store, SVC_DID).await.unwrap());
    assert_eq!(
        restore_state_rows(&ks, &[(b"identity:current".to_vec(), b"x".to_vec())])
            .await
            .unwrap()
            .written,
        0,
        "nothing but the key pull's own rows is restored"
    );

    // A record of another DID in the store is never replaced by the
    // backup's: which DID the service operates as is not known to a restore
    // (an environment override may set it), and replacing the record could
    // restart the DID it stops.
    let other = |did: &str| {
        (
            WITHDRAWN_KEY.as_bytes().to_vec(),
            serde_json::to_vec(&WithdrawnRecord {
                did: did.into(),
                at: 2,
                reason: "r".into(),
                halt: true,
            })
            .unwrap(),
        )
    };
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    restore_state_rows(&ks, &[other("did:other")])
        .await
        .unwrap();
    for carried in [withdrawn_row(true), withdrawn_row(false)] {
        assert_eq!(
            restore_state_rows(&ks, &[carried]).await.unwrap().written,
            0
        );
    }
    assert!(withdrawal_recorded(&store, "did:other").await.unwrap());
    assert!(!withdrawal_recorded(&store, SVC_DID).await.unwrap());

    // A record that does not parse is refused, and nothing is written.
    let garbled = (WITHDRAWN_KEY.as_bytes().to_vec(), b"{not json".to_vec());
    let fresh = fjall_store().await;
    let fresh_ks = fresh.keyspace(KS_IDENTITY).unwrap();
    assert!(
        restore_state_rows(&fresh_ks, &[seen_row(SVC_DID), garbled])
            .await
            .is_err()
    );
    assert!(state_rows(&fresh_ks).await.unwrap().is_empty());
}

/// A restart after a withdrawal stays withdrawn: the record is read at boot,
/// before any listener, and the identity stops operating again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restart_after_a_withdrawal_stays_withdrawn() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );

    let restarted = ServiceIdentity::from_signing_secret(&fx.did, fx.signing.clone())
        .await
        .unwrap();
    assert!(!restarted.withdrawn());
    let identity_config = crate::server::config::IdentityConfig {
        mode: crate::server::config::IdentityMode::Vta,
        ..Default::default()
    };
    attach(&restarted, &identity_config, &vta(), &fx.store).await;
    assert!(restarted.withdrawn());
    assert!(restarted.suspended_for_revocation());
    assert!(
        restarted.secret(&format!("{}#key-0", fx.did)).is_none(),
        "no live key survives the restart"
    );
    assert!(
        restarted
            .key_pull()
            .unwrap()
            .listener_needs_stopping(&restarted)
    );

    let other = ServiceIdentity::from_signing_secret(SVC_DID, Secret::generate_ed25519(None, None))
        .await
        .unwrap();
    assert!(
        !restore_withdrawal(&other, &fx.store).await,
        "the record is for the withdrawn DID only"
    );
}

// ---------------------------------------------------------------------------
// Backoff and limits
// ---------------------------------------------------------------------------

/// Failed attempts back off, doubling to the cap, and stop at the bound; a
/// reload that finds a different set missing starts again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn failed_attempts_back_off_and_are_bounded() {
    let fx = Bare::new(Some(credential())).await;
    let ctx = fx.ctx();
    let fetcher = Scripted::failing("the VTA is unreachable");
    let pull = pull_with(fetcher.clone(), 3);

    assert_eq!(
        pull.tick_at(&ctx, 1_000).await,
        PullOutcome::Idle,
        "nothing wanted"
    );
    pull.note_reload(&fx.identity, Some(&refused()));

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
    pull.note_reload(&fx.identity, Some(&refused()));
    assert_eq!(pull.tick_at(&ctx, 10_001).await, PullOutcome::Idle);
    // A different set missing: a new question.
    let other = identity::ReloadOutcome::Refused {
        reason: format!("no key for {}#key-3", fx.did),
    };
    pull.note_reload(&fx.identity, Some(&other));
    assert!(failed(&pull.tick_at(&ctx, 10_002).await));
    assert_eq!(fetcher.calls(), 4);
}

/// A VTA that legitimately withholds the wanted key answers with nothing
/// new: that counts and backs off like a failure, so it is asked at most
/// `max_attempts` times — not every tick, each a full key export.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_bundle_with_nothing_new_backs_off_and_is_bounded() {
    let fx = Rotation::new().await;
    let doc = response(
        &fx.did,
        &[
            (format!("{}#key-0", fx.did), "ed25519", &fx.signing),
            (format!("{}#key-1", fx.did), "x25519", &fx.old_ka),
        ],
    )
    .await;
    let fetcher = Scripted::document(doc);
    let pull = fx.wanting(fetcher.clone()).await;
    let now = now_epoch();

    assert_eq!(pull.tick_at(&fx.ctx(), now).await, PullOutcome::NothingNew);
    assert_eq!(pull.tick_at(&fx.ctx(), now + 15).await, PullOutcome::Idle);
    assert_eq!(
        pull.tick_at(&fx.ctx(), now + 30).await,
        PullOutcome::NothingNew
    );
    // The reload still finds the same key missing: the count stands.
    fx.reload().await;
    assert_eq!(pull.state().attempts, 2);
    assert_eq!(pull.tick_at(&fx.ctx(), now + 60).await, PullOutcome::Idle);
    assert_eq!(
        pull.tick_at(&fx.ctx(), now + 90).await,
        PullOutcome::NothingNew
    );
    assert_eq!(pull.tick_at(&fx.ctx(), now + 290).await, PullOutcome::Idle);
    assert_eq!(fetcher.calls(), 3, "bounded at max_attempts");
}

/// An install counts against the question too: only a reload that finds
/// nothing missing ends it.
#[test]
fn an_install_the_next_reload_still_finds_short_counts_as_an_attempt() {
    let pull = pull_with(Scripted::failing("unused"), 3);
    pull.state().want = Some(BTreeSet::from([
        "did:webvh:x:example.com:svc#key-2".to_string()
    ]));
    pull.record(&PullOutcome::Installed { notes: Vec::new() }, 1_000);
    assert_eq!(pull.state().attempts, 1);
    assert_eq!(pull.state().not_before, 1_030);
    pull.record(&PullOutcome::NothingNew, 1_030);
    assert_eq!(pull.state().attempts, 2);
    assert_eq!(pull.state().not_before, 1_090);
    // Nothing wanted: an attempt on `interval_secs` neither counts nor waits.
    pull.state().want = None;
    pull.state().attempts = 0;
    pull.state().not_before = 0;
    pull.record(&PullOutcome::NothingNew, 2_000);
    assert_eq!(pull.state().attempts, 0);
    assert_eq!(pull.state().not_before, 0);
}

/// A fetch that does not answer is abandoned at the timeout, never waited on.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_fetch_that_does_not_answer_times_out() {
    let fx = Bare::new(Some(credential())).await;
    let pull = pull_as(&impatient(), Arc::new(Silent));
    pull.note_reload(&fx.identity, Some(&refused()));
    let started = std::time::Instant::now();
    let outcome = pull.tick_at(&fx.ctx(), 1_000).await;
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
    let fx = Bare::new(None).await;
    let fetcher = Scripted::failing("never asked");
    let pull = pull_with(fetcher.clone(), 3);
    pull.note_reload(&fx.identity, Some(&refused()));
    assert_eq!(pull.tick_at(&fx.ctx(), 1_000).await, PullOutcome::Idle);
    assert_eq!(fetcher.calls(), 0);
}

/// One tick at a time.
#[test]
fn ticks_do_not_overlap() {
    let pull = pull_with(Scripted::failing("unused"), 3);
    let first = pull.try_begin().expect("free");
    assert!(pull.try_begin().is_none());
    drop(first);
    assert!(pull.try_begin().is_some());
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

// ---------------------------------------------------------------------------
// Reading a reply
// ---------------------------------------------------------------------------

fn expectation(vta: &str, now: u64) -> ReplyExpectation<'_> {
    ReplyExpectation {
        vta_did: vta,
        requester_did: ADMIN_DID,
        now,
    }
}

async fn read(doc: Value, now: u64) -> Result<Reply, ReadError> {
    let vta = vta_did();
    read_reply(
        ReplyDocument::new(doc),
        &expectation(&vta, now),
        &TrustTaskVmResolver::did_key_only(),
    )
    .await
}

fn unbelieved(reply: Result<Reply, ReadError>) -> Option<String> {
    match reply {
        Ok(Reply::Refused { unbelieved, .. }) => unbelieved,
        Ok(Reply::Bundle(_)) => None,
        Err(ReadError::Unbelieved(why)) => Some(why),
        Err(ReadError::Nonconformant(why)) => panic!("nonconformant: {why}"),
    }
}

/// The invariants "verified" rests on, checked here over the document as
/// received (the SDK checks the first two too): a proof that verifies, by
/// the VTA's DID; no other `issuer`; the requester as `recipient`; a fresh
/// `issuedAt`.
#[tokio::test]
async fn replies_are_believed_only_from_the_vta_to_us_now() {
    let now = now_epoch();
    let ed = Secret::generate_ed25519(None, None);
    let did = "did:webvh:QmSvc:example.com:svc";
    let good = response(did, &[(format!("{did}#key-0"), "ed25519", &ed)]).await;

    let Ok(Reply::Bundle(bundle)) = read(good.clone(), now).await else {
        panic!("a reply from the VTA to us, now, is read");
    };
    assert_eq!(bundle.did, did);
    assert_eq!(
        bundle.secrets[0].private_key_multibase.as_str(),
        ed.get_private_keymultibase().unwrap()
    );
    let Ok(Reply::Refused {
        code,
        unbelieved: None,
    }) = read(refusal(WITHDRAWN_CODE).await, now).await
    else {
        panic!("a refusal from the VTA to us, now, is believed");
    };
    assert_eq!(code, WITHDRAWN_CODE);

    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let why = unbelieved(read(unsigned, now).await).expect("no proof");
    assert!(why.contains("no proof"), "{why}");
    let why = unbelieved(read(refusal_body(WITHDRAWN_CODE, now), now).await).expect("no proof");
    assert!(why.contains("no proof"), "{why}");

    let mut tampered = good.clone();
    tampered["payload"]["did"] = json!("did:webvh:QmOther:example.com:other");
    let why = unbelieved(read(tampered, now).await).expect("tampered");
    assert!(why.contains("does not verify"), "{why}");

    let other = Secret::generate_ed25519(None, None);
    let forged = signed_by(&other, refusal_body(WITHDRAWN_CODE, now)).await;
    let why = unbelieved(read(forged, now).await).expect("another signer");
    assert!(why.contains("not the VTA"), "{why}");

    for issuer in [json!("did:key:z6MkSomeoneElse"), json!({ "id": vta_did() })] {
        let mut in_anothers_name = refusal_body(WITHDRAWN_CODE, now);
        in_anothers_name["issuer"] = issuer;
        let in_anothers_name = signed_by(&vta_secret(), in_anothers_name).await;
        let why = unbelieved(read(in_anothers_name, now).await).expect("another issuer");
        assert!(why.contains("issued by"), "{why}");
    }
    // `issuer` is optional: a reply that names none is its signer's.
    let mut unnamed = refusal_body(WITHDRAWN_CODE, now);
    unnamed.as_object_mut().unwrap().remove("issuer");
    let unnamed = signed_by(&vta_secret(), unnamed).await;
    assert_eq!(unbelieved(read(unnamed, now).await), None);

    let mut misaddressed = refusal_body(WITHDRAWN_CODE, now);
    misaddressed["recipient"] = json!("did:key:z6MkSomeoneElse");
    let misaddressed = signed_by(&vta_secret(), misaddressed).await;
    let why = unbelieved(read(misaddressed, now).await).expect("another recipient");
    assert!(why.contains("addressed to"), "{why}");

    let stale = signed_by(&vta_secret(), refusal_body(WITHDRAWN_CODE, now - 3_600)).await;
    let why = unbelieved(read(stale, now).await).expect("stale");
    assert!(why.contains("issued at"), "{why}");
}

/// A believed reply is still checked against the pinned 1.0 response schema
/// before anything reads it.
#[tokio::test]
async fn a_believed_reply_must_match_the_pinned_schema() {
    let now = now_epoch();
    let did = "did:webvh:QmSvc:example.com:svc";
    let extra = signed_by(
        &vta_secret(),
        envelope(
            &format!("{TASK}#response"),
            json!({ "did": did, "secrets": [], "note": "unexpected" }),
            now,
        ),
    )
    .await;
    assert!(matches!(
        read(extra, now).await,
        Err(ReadError::Nonconformant(why)) if why.contains("schema")
    ));
    let other = signed_by(
        &vta_secret(),
        envelope("https://example.com/other/1.0#response", json!({}), now),
    )
    .await;
    assert!(matches!(
        read(other, now).await,
        Err(ReadError::Nonconformant(_))
    ));
    let empty = signed_by(
        &vta_secret(),
        envelope(
            &format!("{TASK}#response"),
            json!({ "did": did, "secrets": [] }),
            now,
        ),
    )
    .await;
    assert!(
        matches!(read(empty, now).await, Ok(Reply::Bundle(b)) if b.secrets.is_empty()),
        "an empty bundle is not an error (the spec says MAY be empty)"
    );
}

// ---------------------------------------------------------------------------
// The boot pull, the way back, what is counted
// ---------------------------------------------------------------------------

/// At boot the pull asks once whatever is wanted, so a withdrawal the VTA
/// still asserts is learnt again after a restart — even one the service
/// crashed before writing down.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_boot_pull_runs_whatever_is_wanted() {
    let fx = Rotation::new().await;
    // Nothing wanted: the reload before the rotation was published.
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);
    let pull = KeyPull::new(&config(3), &vta(), fetcher.clone()).unwrap();
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert!(pull.state().want.is_none());
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn,
        "the restart learnt the withdrawal again"
    );
    assert_eq!(fetcher.calls(), 1);
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
}

/// The boot pull ends on a believed answer, and retries a failure under the
/// same backoff and bound.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_boot_pull_backs_off_and_ends_on_an_answer() {
    let fx = Bare::new(Some(credential())).await;
    let failing = Scripted::failing("the VTA is unreachable");
    let pull = KeyPull::new(&config(2), &vta(), failing.clone()).unwrap();
    let failed = |o: &PullOutcome| matches!(o, PullOutcome::Failed { .. });
    assert!(failed(&pull.tick_at(&fx.ctx(), 1_000).await));
    assert_eq!(pull.tick_at(&fx.ctx(), 1_010).await, PullOutcome::Idle);
    assert!(failed(&pull.tick_at(&fx.ctx(), 1_030).await));
    assert_eq!(pull.tick_at(&fx.ctx(), 5_000).await, PullOutcome::Idle);
    assert_eq!(failing.calls(), 2, "bounded");

    let fx = Bare::new(Some(credential())).await;
    let answering = Scripted::document(refusal("vta/contexts/secrets:notReleasable").await);
    let pull = KeyPull::new(&config(3), &vta(), answering.clone()).unwrap();
    let now = now_epoch();
    assert_ne!(pull.tick_at(&fx.ctx(), now).await, PullOutcome::Idle);
    assert!(!pull.state().probe_pending, "a believed answer ends it");
    assert_eq!(
        pull.tick_at(&fx.ctx(), now + 1_000).await,
        PullOutcome::Idle
    );
    assert_eq!(answering.calls(), 1);
}

/// The way back for the same DID once the VTA has rotated it to a fresh key
/// set: refused while the store holds a withdrawn (tombstoned) key or keys
/// the current document does not list, done once it holds the new set.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_is_cleared_only_onto_a_fresh_key_set_the_document_lists() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    let (document, _) =
        identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
            .await
            .unwrap();
    let held = |signing: &Secret, ka: &Secret| ServerSecrets {
        signing_key: signing.get_private_keymultibase().unwrap(),
        key_agreement_key: ka.get_private_keymultibase().unwrap(),
        jwt_signing_key: String::new(),
        vta_credential: Some(credential()),
        retired: Vec::new(),
        operating_keys: Default::default(),
    };

    // Nothing held (the purge): refused.
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("signing and key-agreement"), "{refused}");

    // The withdrawn keys put back: refused, they are tombstoned for good.
    fx.secret_store.replace(held(&fx.signing, &fx.new_ka));
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("revoked"), "{refused}");

    // A fresh set the document does not list: refused.
    let (signing, ka) = (
        Secret::generate_ed25519(None, None),
        Secret::generate_x25519(None, None).unwrap(),
    );
    fx.secret_store.replace(held(&signing, &ka));
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("current"), "{refused}");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // The VTA rotates the DID onto that fresh set.
    let mut rotated = document.clone();
    for vm in rotated["verificationMethod"].as_array_mut().unwrap() {
        let id = vm["id"].as_str().unwrap().to_string();
        if id.ends_with("#key-0") {
            vm["publicKeyMultibase"] = json!(signing.get_public_keymultibase().unwrap());
        } else {
            vm["publicKeyMultibase"] = json!(ka.get_public_keymultibase().unwrap());
        }
    }

    // An old messaging key the document no longer lists, held beside the
    // fresh pair: refused, by name — it must not come back to decrypt.
    let mut with_old = held(&signing, &ka);
    with_old.operating_keys = vec![crate::server::secret_store::OperatingKey {
        kid: format!("{}#old-messaging", fx.did),
        role: crate::server::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: Secret::generate_x25519(None, None)
            .unwrap()
            .get_private_keymultibase()
            .unwrap(),
    }]
    .into();
    fx.secret_store.replace(with_old);
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &rotated)
        .await
        .unwrap_err();
    assert!(refused.contains("#old-messaging"), "{refused}");

    // A document whose signing key carries no publicKeyMultibase: refused,
    // never taken as unchecked.
    fx.secret_store.replace(held(&signing, &ka));
    let mut unkeyed = rotated.clone();
    for vm in unkeyed["verificationMethod"].as_array_mut().unwrap() {
        if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
            vm.as_object_mut().unwrap().remove("publicKeyMultibase");
        }
    }
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &unkeyed)
        .await
        .unwrap_err();
    assert!(refused.contains("signing key"), "{refused}");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());

    // The fresh pair alone, which the document lists: cleared.
    clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &rotated)
        .await
        .expect("cleared onto the fresh set");
    assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    let restarted = ServiceIdentity::from_signing_secret(&fx.did, signing.clone())
        .await
        .unwrap();
    assert!(!restore_withdrawal(&restarted, &fx.store).await);
    assert!(
        fx.remembered()
            .await
            .contains(&fx.signing.get_public_keymultibase().unwrap()),
        "the withdrawn keys stay revoked"
    );
    assert!(
        clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &rotated)
            .await
            .is_err(),
        "nothing left to clear"
    );
}

/// A withdrawn identity reloads nothing, whatever a document says.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawn_identity_reloads_nothing() {
    let fx = Rotation::new().await;
    fx.identity.withdraw("test".into()).await;
    let outcome = fx.reload().await;
    assert!(
        matches!(&outcome, identity::ReloadOutcome::Refused { reason } if reason.contains("stopped operating")),
        "{outcome:?}"
    );
    assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
}

/// What is wanted is the set of missing kids, not the reload's words.
#[test]
fn the_missing_kids_are_read_out_of_the_reasons() {
    let did = "did:webvh:QmSvc:example.com:svc";
    assert_eq!(
        kids_named(
            did,
            &format!("no key for {did}#key-2 (version 7); {did}#op-1. and `{did}#key-2`")
        ),
        BTreeSet::from([format!("{did}#key-2"), format!("{did}#op-1")])
    );
    assert!(kids_named(did, "did:webvh:QmOther:example.com:x#key-0").is_empty());
}

/// A withdrawal takes what is live for the tombstone, drops every key and
/// suspends signing, then writes it down: when the secret store is written
/// (the purge, the last write) the identity is withdrawn and holds no key,
/// and the record is in the store once the tick returns.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_drops_the_keys_before_it_is_written_down() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    let seen_live = Arc::new(StdMutex::new(None));
    {
        let identity = fx.identity.clone();
        let kids = [format!("{}#key-0", fx.did), format!("{}#key-1", fx.did)];
        let seen_live = seen_live.clone();
        *fx.secret_store.on_set.lock().unwrap() = Some(Box::new(move || {
            let any_live = kids.iter().any(|kid| identity.secret(kid).is_some());
            *seen_live.lock().unwrap() = Some((any_live, identity.withdrawn()));
            false
        }));
    }
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    assert_eq!(
        *seen_live.lock().unwrap(),
        Some((false, true)),
        "at the purge every key has already left memory and signing is suspended: \
         capture, drop, then persist"
    );
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert!(fx.identity.secret(&format!("{}#key-0", fx.did)).is_none());
    assert!(fx.identity.withdrawn());
}

/// A write that never completes (a stalled remote store) does not hold the
/// keys open: the persist gives up within `timeout_secs`, the keys are
/// dropped, and the withdrawal stays pending, retried on the next tick.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_whose_writes_stall_still_drops_the_keys() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting_as(
            &impatient(),
            Scripted::document(refusal(WITHDRAWN_CODE).await),
        )
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    *fx.secret_store.on_set.lock().unwrap() = Some(Box::new(|| true));

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.secret(&format!("{}#key-0", fx.did)).is_none());
    assert!(!fx.decrypts(&format!("{}#key-1", fx.did)).await);
    assert!(pull.state().pending_withdrawal.is_some(), "still pending");

    // The store recovers: the retry writes it down.
    *fx.secret_store.on_set.lock().unwrap() = None;
    // This pull still gives up after a second, which a busy machine can need.
    let mut outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    for _ in 0..60 {
        if outcome == PullOutcome::Withdrawn {
            break;
        }
        outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    }
    assert_eq!(outcome, PullOutcome::Withdrawn);
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
}

/// The tombstone write itself failing: nothing is recorded or purged, the
/// keys still leave memory at once, and the next tick writes it all down.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_whose_tombstone_cannot_be_written_is_retried() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);
    let pull = fx.wanting(fetcher.clone()).await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    let allowed = Arc::new(AtomicUsize::new(0));
    let failing = fx.store.failing_writes_in(KS_IDENTITY, allowed.clone());
    let ctx = PullContext {
        store: &failing,
        ..fx.ctx()
    };
    let now = now_epoch();

    let first = pull.tick_at(&ctx, now).await;
    assert!(
        matches!(&first, PullOutcome::Failed { reason } if reason.contains("remembered")),
        "{first:?}"
    );
    assert!(fx.identity.withdrawn());
    assert!(fx.identity.secret(&format!("{}#key-0", fx.did)).is_none());
    assert!(!fx.decrypts(&format!("{}#key-1", fx.did)).await);
    assert!(
        !fx.remembered()
            .await
            .contains(&fx.signing.get_public_keymultibase().unwrap()),
        "the tombstone did not land"
    );
    assert!(!withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert!(
        !fx.secret_store.snapshot().signing_key.is_empty(),
        "nothing purged before the tombstone holds"
    );

    allowed.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(pull.tick_at(&ctx, now).await, PullOutcome::Withdrawn);
    assert_eq!(
        fetcher.calls(),
        1,
        "the retry writes; it does not ask again"
    );
    assert!(
        fx.remembered()
            .await
            .contains(&fx.signing.get_public_keymultibase().unwrap())
    );
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
}

/// A withdrawal whose writes are cancelled part-way — the service shutting
/// down mid-persist — leaves no key in the resolver: every key left memory
/// before anything was waited on, decryption keys included.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_cancelled_mid_persist_leaves_no_key_live() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    *fx.secret_store.on_set.lock().unwrap() = Some(Box::new(|| true));
    let ctx = fx.ctx();
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        pull.tick_at(&ctx, now_epoch()),
    )
    .await;
    assert!(cancelled.is_err(), "cancelled while the purge hung");
    assert!(fx.identity.withdrawn());
    for kid in ["#key-0", "#key-1"] {
        let kid = format!("{}{kid}", fx.did);
        assert!(fx.identity.secret(&kid).is_none(), "{kid} still live");
        assert!(!fx.decrypts(&kid).await, "{kid} still decrypts");
    }
    assert!(pull.state().pending_withdrawal.is_some());
}

/// While the DID document lists a post-quantum key, `vta/contexts/secrets/1.0`
/// is never asked — neither for keys that are wanted nor at boot: it would
/// release that key in the clear before it could be refused.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hybrid_document_never_sends_a_1_0_request() {
    let pq = Secret::generate_ml_dsa_65(None, None);
    let pq_public = pq.get_public_keymultibase().unwrap();
    let fx = Bare::with_document(Some(credential()), |doc, did| {
        let kid = format!("{did}#op-pq");
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": kid,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pq_public,
            }));
        doc["authentication"]
            .as_array_mut()
            .unwrap()
            .push(json!(kid));
    })
    .await;
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);

    // Keys wanted.
    let pull = pull_with(fetcher.clone(), 3);
    pull.note_reload(&fx.identity, Some(&refused()));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("#op-pq")),
        "{outcome:?}"
    );

    // The boot check, nothing wanted.
    let boot = KeyPull::new(&config(3), &vta(), fetcher.clone()).unwrap();
    let outcome = boot.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Refused { .. }),
        "{outcome:?}"
    );
    assert!(!boot.state().probe_pending, "the boot check is over");
    assert_eq!(
        boot.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Idle
    );

    assert_eq!(fetcher.calls(), 0, "nothing was sent to the VTA");
    assert!(!fx.identity.withdrawn());
}

/// A withdrawal is never cleared for a deactivated DID.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_is_not_cleared_for_a_deactivated_did() {
    use didwebvh_rs::log_entry::LogEntryMethods;
    use didwebvh_rs::parameters::Parameters;
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    let mnemonic = identity::mnemonic_from_did(&fx.did).unwrap();
    let log = String::from_utf8(
        fx.store
            .keyspace(crate::server::store::KS_DIDS)
            .unwrap()
            .get_raw(crate::did_ops::content_log_key(&mnemonic))
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let mut state = crate::server::identity_rotate::load_validated_state(&log).unwrap();
    let document = state
        .log_entries()
        .last()
        .unwrap()
        .log_entry
        .get_state()
        .clone();
    let mut signer = fx.signing.clone();
    let pk = signer.get_public_keymultibase().unwrap();
    signer.id = format!("did:key:{pk}#{pk}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    state
        .create_log_entry(
            None,
            &document,
            &Parameters {
                deactivated: Some(true),
                update_keys: Some(Arc::new(Vec::new())),
                ..Default::default()
            },
            &signer,
        )
        .await
        .unwrap();
    let deactivated = state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    host(&fx.store, &fx.did, &deactivated).await;

    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("deactivated"), "{refused}");
    assert!(withdrawal_recorded(&fx.store, &fx.did).await.unwrap());
}

// ---------------------------------------------------------------------------
// The classical-only gate, the listener stop, durability, the lock
// ---------------------------------------------------------------------------

fn multikey(codec: u64, len: usize) -> String {
    affinidi_encoding::encode_multikey(codec, &vec![7u8; len])
}

fn doc_with(methods: Value, relationships: Value) -> Value {
    let mut doc = json!({ "id": "did:example:svc", "verificationMethod": methods });
    for (k, v) in relationships.as_object().unwrap() {
        doc[k] = v.clone();
    }
    doc
}

/// Only methods shown to be Ed25519, X25519 or P-256 by their
/// `publicKeyMultibase` pass; everything else, and every malformed shape, is
/// named — failing closed.
#[test]
fn the_classical_only_check_fails_closed() {
    let ed = Secret::generate_ed25519(None, None)
        .get_public_keymultibase()
        .unwrap();
    let x = Secret::generate_x25519(None, None)
        .unwrap()
        .get_public_keymultibase()
        .unwrap();
    let vm = |frag: &str, key: Value| {
        let mut m = json!({ "id": format!("did:example:svc#{frag}"), "type": "Multikey" });
        if !key.is_null() {
            m["publicKeyMultibase"] = key;
        }
        m
    };

    // All classical, references relative and absolute: nothing named.
    let classical = doc_with(
        json!([vm("a", json!(ed)), vm("b", json!(x))]),
        json!({ "authentication": ["#a"], "keyAgreement": ["did:example:svc#b"] }),
    );
    assert!(non_classical_methods(&classical).is_empty());

    let named = |doc: Value, expect: &str| {
        let listed = non_classical_methods(&doc);
        assert!(
            listed.iter().any(|l| l.contains(expect)),
            "{expect} not named in {listed:?}"
        );
    };
    // A publicKeyJwk method.
    let mut jwk = vm("jwk", Value::Null);
    jwk["publicKeyJwk"] = json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA" });
    named(doc_with(json!([jwk]), json!({})), "#jwk");
    // A JWK beside a classical multibase: not shown to be only that key.
    let mut both = vm("both", json!(ed));
    both["publicKeyJwk"] = json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA" });
    named(doc_with(json!([both]), json!({})), "#both");
    // A missing and an undecodable multibase.
    named(
        doc_with(json!([vm("none", Value::Null)]), json!({})),
        "#none",
    );
    named(
        doc_with(json!([vm("bad", json!("z!!!"))]), json!({})),
        "#bad",
    );
    // secp256k1 and P-384.
    named(
        doc_with(
            json!([vm(
                "k1",
                json!(multikey(affinidi_encoding::SECP256K1_PUB, 33))
            )]),
            json!({}),
        ),
        "#k1",
    );
    named(
        doc_with(
            json!([vm("p384", json!(multikey(affinidi_encoding::P384_PUB, 49)))]),
            json!({}),
        ),
        "#p384",
    );
    // A post-quantum method embedded in a relationship.
    let pq = Secret::generate_ml_dsa_65(None, None)
        .get_public_keymultibase()
        .unwrap();
    named(
        doc_with(
            json!([]),
            json!({ "authentication": [vm("pq", json!(pq))] }),
        ),
        "#pq",
    );
    // A reference nothing defines.
    named(
        doc_with(
            json!([vm("a", json!(ed))]),
            json!({ "assertionMethod": ["#ghost"] }),
        ),
        "#ghost",
    );
    // Values that are not arrays, and an entry that is neither shape.
    named(
        doc_with(json!({ "id": "x" }), json!({})),
        "verificationMethod is not an array",
    );
    named(
        doc_with(json!([vm("a", json!(ed))]), json!({ "keyAgreement": "#a" })),
        "keyAgreement is not an array",
    );
    named(
        doc_with(
            json!([vm("a", json!(ed))]),
            json!({ "authentication": [42] }),
        ),
        "neither a method nor a reference",
    );
}

/// Removing a withdrawn identity's listener: done or already gone is
/// success; anything else is an error, so the stop is retried.
#[test]
fn a_withdrawn_listener_that_cannot_be_removed_is_an_error() {
    use crate::server::didcomm_profile::withdrawn_listener_removed;
    use affinidi_messaging_didcomm_service::DIDCommServiceError;
    assert!(withdrawn_listener_removed(Ok(())).is_ok());
    assert!(
        withdrawn_listener_removed(Err(DIDCommServiceError::ListenerNotFound("l".into()))).is_ok(),
        "already gone"
    );
    assert!(withdrawn_listener_removed(Err(DIDCommServiceError::Handler("boom".into()))).is_err());
}

/// The tombstone and record are made durable before the purge: a store
/// whose persist fails leaves the keys in the secret store, and the
/// withdrawal pending.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_is_made_durable_before_the_purge() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    let failing = fx.store.failing_persist();
    let ctx = PullContext {
        store: &failing,
        ..fx.ctx()
    };
    let first = pull.tick_at(&ctx, now_epoch()).await;
    assert!(
        matches!(&first, PullOutcome::Failed { reason } if reason.contains("durable")),
        "{first:?}"
    );
    assert!(
        !fx.secret_store.snapshot().signing_key.is_empty(),
        "no purge before the persist"
    );
    assert!(pull.state().pending_withdrawal.is_some());
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    assert!(fx.secret_store.snapshot().signing_key.is_empty());
}

/// A reload that was waiting for the rotation lock when the identity was
/// withdrawn loads nothing.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_reload_waiting_for_the_lock_loads_nothing_once_withdrawn() {
    let fx = Rotation::new().await;
    let guard = fx.identity.rotation_guard().await;
    let reload = reload_service_identity(
        &fx.identity,
        &fx.store,
        &fx.secret_store,
        None,
        protocols(),
        3600,
    );
    let withdraw = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        fx.identity.withdraw("test".into()).await;
        drop(guard);
    };
    let (outcome, ()) = tokio::join!(reload, withdraw);
    assert!(
        matches!(&outcome, Ok(identity::ReloadOutcome::Refused { reason }) if reason.contains("stopped operating")),
        "{outcome:?}"
    );
}

/// A withdrawal drops every retired generation with the keys, so their
/// mediator drains stop.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_forgets_the_retired_generations() {
    let fx = Rotation::new().await;
    let pull = fx.wanting(Scripted::document(fx.bundle().await)).await;
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Installed { .. }
    ));
    fx.reload().await;
    assert!(fx.identity.generations().len() >= 2, "a retired generation");
    pull.begin_withdrawal(&fx.ctx(), now_epoch()).await;
    assert_eq!(fx.identity.generations().len(), 1, "only the current one");
}

/// A document that cannot be read is not shown to be classical: the pull
/// fails without asking the VTA.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unreadable_document_asks_nothing() {
    let store = fjall_store().await;
    let identity = ServiceIdentity::from_signing_secret(
        "did:example:unhosted",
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
        server_did: Some("did:example:unhosted"),
        retain_secs: 3600,
    };
    let fetcher = Scripted::document(refusal(WITHDRAWN_CODE).await);
    let pull = pull_with(fetcher.clone(), 3);
    pull.note_reload(&identity, Some(&refused()));
    let outcome = pull.tick_at(&ctx, now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("cannot be read")),
        "{outcome:?}"
    );
    assert_eq!(fetcher.calls(), 0);
}

/// A hosted log that does not validate is not taken as "not deactivated":
/// the clear refuses rather than falling back to the network.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hosted_log_that_does_not_validate_refuses_the_clear() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    let (document, _) =
        identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
            .await
            .unwrap();
    host(&fx.store, &fx.did, "{\"not\": \"a log\"}").await;
    assert!(
        identity::own_log_deactivated(&fx.store, &fx.did)
            .await
            .is_err()
    );
    let refused = clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .unwrap_err();
    assert!(refused.contains("cannot be read or validated"), "{refused}");
}

/// Every door that loads or installs a key refuses a key a halt refused —
/// they all read it through the remembered set (`revocation::remembered`,
/// under `RevokedSet::load*`) — and nothing destroys it: `purge` with that
/// set strips nothing.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn every_door_refuses_a_halted_key_and_none_destroys_it() {
    let fx = Rotation::new().await;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Halted { .. }
    ));
    let signing = fx.signing.get_public_keymultibase().unwrap();
    let (document, _) =
        identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
            .await
            .unwrap();

    // The loaders every door uses: rotation, import-log and the SCID alias
    // (`load`), the clear (`load_for`), import-secrets and import-sealed
    // (`load_for_import`, also `install_bundle`'s).
    let loaded = RevokedSet::load(&fx.store, Some(&fx.did), Some(&document), None)
        .await
        .unwrap();
    assert!(loaded.contains(&signing));
    let for_did = RevokedSet::load_for(&fx.store, Some(&fx.did), Some(&document))
        .await
        .unwrap();
    assert!(for_did.contains(&signing));
    let for_import =
        RevokedSet::load_for_import(&fx.store, &fx.did, Some(&document), Some(&fx.did), true)
            .await
            .unwrap();
    assert!(for_import.contains(&signing));

    // Nothing destroys it.
    let mut held = fx.secret_store.snapshot();
    let report = revocation::purge(&mut held, &for_did);
    assert!(!report.changed(), "a halted key is never purged");
    assert!(!held.signing_key.is_empty());

    // install_bundle, end to end: a bundle with the halted signing key is
    // refused.
    let entry = |kid: &str, key_type: KeyType, key: &Secret| vta_sdk::did_secrets::SecretEntry {
        key_id: format!("{}{kid}", fx.did),
        key_type,
        private_key_multibase: key.get_private_keymultibase().unwrap(),
    };
    let bundle = DidSecretsBundle {
        did: fx.did.clone(),
        secrets: vec![
            entry("#key-0", KeyType::Ed25519, &fx.signing),
            entry("#key-2", KeyType::X25519, &fx.new_ka),
        ],
    };
    let refused = crate::server::key_import::install_bundle(
        &fx.store,
        &fx.secret_store,
        &bundle,
        crate::server::key_import::InstallTarget {
            document: Some(&document),
            server_did: Some(&fx.did),
            now: now_epoch(),
            retain_secs: 3600,
        },
        Some(&held),
        &Default::default(),
    )
    .await;
    assert!(refused.is_err(), "the halted key is not installed");

    // A reload of an identity that is not (yet) withdrawn loads none of them.
    let restarted = load_identity(Some(&fx.did), None, protocols(), &held, &fx.store)
        .await
        .expect("the identity loads, without its halted keys");
    let _ = reload_service_identity(
        &restarted,
        &fx.store,
        &fx.secret_store,
        None,
        protocols(),
        3600,
    )
    .await;
    assert!(restarted.secret(&format!("{}#key-0", fx.did)).is_none());
    assert!(
        restarted
            .secrets_resolver
            .get_secret(&format!("{}#key-0", fx.did))
            .await
            .is_none()
    );
}

/// A reload already holding the rotation lock when the service stops puts no
/// key back: `stop` takes every key out of the resolver before the lock, and
/// a withdrawn identity's `secrets()` and rotation insert nothing. Held
/// mid-reload by a barrier on its secret-store read, not a sleep.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_reload_mid_way_when_the_service_stops_puts_no_key_back() {
    let fx = Rotation::new().await;
    // The new key-agreement key is installed but not yet loaded: the reload
    // below would rotate onto it and put it in the resolver.
    let pull = fx.wanting(Scripted::document(fx.bundle().await)).await;
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Installed { .. }
    ));
    let gate = Arc::new(Gate::default());
    *fx.secret_store.get_gate.lock().unwrap() = Some(gate.clone());
    let reload = {
        let identity = fx.identity.clone();
        let store = fx.store.clone();
        let secret_store = fx.secret_store.clone();
        tokio::spawn(async move {
            reload_service_identity(&identity, &store, &secret_store, None, protocols(), 3600).await
        })
    };
    // The reload holds the rotation lock, paused in its secret-store read.
    gate.reached.notified().await;

    // What `stop` does before it waits for the lock.
    fx.identity.withdraw("test".into()).await;
    identity::unresolve_live(&fx.identity).await;
    let kids: Vec<String> = ["#key-0", "#key-1", "#key-2"]
        .iter()
        .map(|k| format!("{}{k}", fx.did))
        .collect();
    for kid in &kids {
        assert!(!fx.decrypts(kid).await, "{kid} decrypts after the stop");
    }

    // The reload goes on and finishes: it re-adds nothing.
    gate.release.notify_one();
    let _ = reload.await.unwrap();
    for kid in &kids {
        assert!(!fx.decrypts(kid).await, "the reload put {kid} back");
    }
    assert!(fx.identity.secrets().is_empty());
}

// ---------------------------------------------------------------------------
// vta/contexts/secrets/2.0
// ---------------------------------------------------------------------------

#[cfg(feature = "store-fjall")]
/// One entry of a 2.0 release's cleartext.
fn sealed_entry(kid: &str, kind: &str, private: &str, state: &str, hold: Option<u64>) -> Value {
    let mut e = json!({
        "keyId": kid,
        "keyType": kind,
        "privateKeyMultibase": private,
        "state": state,
    });
    if let Some(at) = hold {
        e["holdUntil"] = json!(crate::server::time::rfc3339_at(at));
    }
    e
}

#[cfg(feature = "store-fjall")]
/// `secret`'s private key as a 2.0 bundle carries it: multibase, but the
/// `MLKEM768-X25519` seed (`xwing_seed`) as unprefixed base64url.
fn private_of(secret: &Secret) -> String {
    secret.get_private_keymultibase().unwrap()
}

#[cfg(feature = "store-fjall")]
/// A 2.0 release of `did` at `version` carrying `entries`, made as the SDK
/// makes one: a signed request with a fresh `sealingKey`, the cleartext
/// sealed v3 to it in a `#response` the test VTA signs, bound to the request
/// and opened by `vta-sdk`'s `DetachedTrustTasks`.
async fn release(did: &str, version: u64, entries: Vec<Value>) -> ContextSecretsRelease {
    use vta_sdk::client::ClientIdentity;
    use vta_sdk::client::detached::DetachedTrustTasks;
    use vta_sdk::sealed_transfer::{
        AssertionProof, ContextSecretsPayload, ContextSecretsSealed, InMemoryNonceStore,
        MlKem1024PublicKey, ProducerAssertion, Recipient, SealedPayloadV1, armor, seal_payload_to,
    };
    let (client_did, seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let tasks = DetachedTrustTasks::new(ClientIdentity {
        client_did: client_did.clone(),
        private_key_multibase: seed,
        vta_did: vta_did(),
        verification_method: None,
        ml_dsa_65: None,
    });
    let mut request = tasks
        .context_secrets_sealed_request("svc-context")
        .await
        .unwrap();
    let payload: ContextSecretsPayload = serde_json::from_value(json!({
        "did": did, "bundleVersion": version, "secrets": entries,
    }))
    .unwrap();
    let cleartext = ContextSecretsSealed::new(payload);
    let digest = cleartext.bundle_digest().unwrap();
    let bundle = seal_payload_to(
        &Recipient::MlKem1024(MlKem1024PublicKey::from_multibase(request.sealing_key()).unwrap()),
        *uuid::Uuid::new_v4().as_bytes(),
        ProducerAssertion {
            producer_did: vta_did(),
            proof: AssertionProof::PinnedOnly,
        },
        &SealedPayloadV1::ContextSecrets(Box::new(cleartext)),
        &InMemoryNonceStore::new(),
    )
    .await
    .unwrap();
    let body = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!("{TASK_SEALED}#response"),
        "issuer": vta_did(),
        "recipient": client_did,
        "threadId": request.request().id(),
        "issuedAt": crate::server::time::rfc3339_at(now_epoch()),
        "payload": {
            "did": did,
            "bundleVersion": version,
            "bundleDigest": digest,
            "sealedSecrets": armor::encode(&bundle),
        },
    });
    let reply = signed_by(&vta_secret(), body).await;
    tasks
        .open_context_secrets_sealed_reply(&mut request, reply, Some(did))
        .await
        .expect("the release opens")
}

#[cfg(feature = "store-fjall")]
/// What the VTA releases of [`Rotation`]'s rotated document: its signing key
/// and the new key-agreement key, active.
async fn rotation_release(fx: &Rotation, version: u64, extra: Vec<Value>) -> ContextSecretsRelease {
    let mut entries = vec![
        sealed_entry(
            &format!("{}#key-0", fx.did),
            "ed25519",
            &private_of(&fx.signing),
            "active",
            None,
        ),
        sealed_entry(
            &format!("{}#key-2", fx.did),
            "x25519",
            &private_of(&fx.new_ka),
            "active",
            None,
        ),
    ];
    entries.extend(extra);
    release(&fx.did, version, entries).await
}

/// A level-1 service whose hosted log then raises it to a hybrid key set:
/// ML-DSA-65 beside its Ed25519 key under `authentication`, ML-KEM-1024 and
/// an `MLKEM768-X25519` key beside its X25519 key under `keyAgreement`, and a
/// TSP service naming the X-Wing key as its `encryptionKey` — keys the
/// service does not hold, which only a 2.0 release may carry.
#[cfg(feature = "store-fjall")]
struct Hybrid {
    did: String,
    signing: Secret,
    ka: Secret,
    op_pq: Secret,
    kem: Secret,
    xwing_seed: [u8; 32],
    store: Store,
    secret_store: MemSecretStore,
    identity: Arc<ServiceIdentity>,
}

#[cfg(feature = "store-fjall")]
impl Hybrid {
    async fn new() -> Self {
        use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).unwrap();
        let doc = build_did_document(
            "example.com",
            "hybrid",
            &signing.get_public_keymultibase().unwrap(),
            &DidDocumentOptions {
                key_agreement_multibase: Some(&ka.get_public_keymultibase().unwrap()),
                ..DidDocumentOptions::default()
            },
        );
        let (_scid, v1) = create_log_entry(&doc, &signing).await.unwrap();
        let head = crate::server::own_did_entry::own_log_head(&v1, &signing).unwrap();
        let did = head.document["id"].as_str().unwrap().to_string();
        let store = fjall_store().await;
        host(&store, &did, &v1).await;
        let secrets = ServerSecrets {
            signing_key: private_of(&signing),
            key_agreement_key: private_of(&ka),
            jwt_signing_key: private_of(&Secret::generate_ed25519(None, None)),
            vta_credential: Some(credential()),
            retired: Vec::new(),
            operating_keys: Default::default(),
        };
        let identity = load_identity(Some(&did), None, protocols(), &secrets, &store)
            .await
            .expect("boots at level 1");
        let secret_store = MemSecretStore::new(secrets);
        reload_service_identity(&identity, &store, &secret_store, None, protocols(), 3600)
            .await
            .expect("establishes generation 0");

        let op_pq = Secret::generate_ml_dsa_65(Some(&format!("{did}#op-pq")), None);
        let kem = Secret::generate_ml_kem_1024(Some(&format!("{did}#kem")), None);
        let xwing_seed = [7u8; 32];
        let xwing =
            Secret::generate_mlkem768_x25519(Some(&format!("{did}#xwing")), Some(&xwing_seed));
        let mut v2_doc = head.document.clone();
        let method = |secret: &Secret| {
            json!({
                "id": secret.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
            })
        };
        let methods = v2_doc["verificationMethod"].as_array_mut().unwrap();
        methods.extend([method(&op_pq), method(&kem), method(&xwing)]);
        v2_doc["authentication"]
            .as_array_mut()
            .unwrap()
            .push(json!(op_pq.id));
        let ka_list = v2_doc["keyAgreement"].as_array_mut().unwrap();
        ka_list.extend([json!(kem.id), json!(xwing.id)]);
        let services = v2_doc
            .as_object_mut()
            .unwrap()
            .entry("service")
            .or_insert_with(|| json!([]));
        services.as_array_mut().unwrap().push(json!({
            "id": format!("{did}#tsp"),
            "type": "TSPTransport",
            "serviceEndpoint": "did:example:mediator",
            "encryptionKey": xwing.id,
        }));
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (v2, _) =
            crate::server::own_did_entry::append_own_document_entry(&v1, &signing, &v2_doc)
                .await
                .unwrap();
        host(&store, &did, &v2).await;
        Self {
            did,
            signing,
            ka,
            op_pq,
            kem,
            xwing_seed,
            store,
            secret_store,
            identity,
        }
    }

    fn kid(&self, fragment: &str) -> String {
        format!("{}#{fragment}", self.did)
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

    /// The hybrid key set the document lists, active.
    fn active(&self) -> Vec<Value> {
        vec![
            sealed_entry(
                &self.kid("key-0"),
                "ed25519",
                &private_of(&self.signing),
                "active",
                None,
            ),
            sealed_entry(
                &self.kid("key-1"),
                "x25519",
                &private_of(&self.ka),
                "active",
                None,
            ),
            sealed_entry(
                &self.kid("op-pq"),
                "mldsa65",
                &private_of(&self.op_pq),
                "active",
                None,
            ),
            sealed_entry(
                &self.kid("kem"),
                "mlkem1024",
                &private_of(&self.kem),
                "active",
                None,
            ),
            sealed_entry(
                &self.kid("xwing"),
                "mlkem768x25519",
                &multibase::encode(multibase::Base::Base64Url, self.xwing_seed),
                "active",
                None,
            ),
        ]
    }

    async fn resolves(&self, kid: &str) -> bool {
        self.identity
            .secrets_resolver
            .get_secret(kid)
            .await
            .is_some()
    }
}

#[cfg(feature = "store-fjall")]
/// The boot pull of a pull whose context `fetcher` answers.
fn booting(fetcher: Arc<dyn KeyFetcher>) -> Arc<KeyPull> {
    KeyPull::new(&config(3), &vta(), fetcher).expect("configured")
}

/// The version is chosen from what the VTA serves: 2.0 whenever it is
/// served; 1.0 only for a classical-only document, of a VTA serving no 2.0,
/// for a context never asked with 2.0.
#[test]
fn the_version_is_2_0_whenever_served_and_1_0_only_for_a_classical_document() {
    let served = |uris: &[&str]| uris.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let both = served(&[TASK_SEALED, TASK]);
    let classical = served(&[TASK]);
    let none = served(&["https://trusttasks.org/spec/vta/contexts/secrets/changed/0.2"]);
    let policy = |classical_allowed, sealed_seen| VersionPolicy {
        classical_allowed,
        sealed_seen,
    };
    for p in [
        policy(true, false),
        policy(false, false),
        policy(true, true),
        policy(false, true),
    ] {
        assert_eq!(p.choose(&both), Choice::Sealed, "{p:?}");
        assert!(matches!(p.choose(&none), Choice::None(_)), "{p:?}");
    }
    assert_eq!(policy(true, false).choose(&classical), Choice::Classical);
    assert!(
        matches!(policy(false, false).choose(&classical), Choice::None(_)),
        "a hybrid document never asks 1.0"
    );
    assert!(
        matches!(policy(true, true).choose(&classical), Choice::None(_)),
        "a context asked with 2.0 is never asked with 1.x again"
    );
}

/// A hybrid key set arrives over 2.0: installed through the shared path, and
/// after the reload its ML-DSA-65, ML-KEM-1024 and X-Wing keys are in the
/// resolver the messaging profile shares, the coverage the boot check reads
/// has no gap, a staged X-Wing key is named for TSP decryption, and a staged
/// ML-DSA key is held but never loaded to sign.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_2_0_hybrid_release_installs_and_reaches_the_profile_and_the_tsp_kids() {
    let fx = Hybrid::new().await;
    let reloaded = fx.reload().await;
    assert!(
        !fx.identity.coverage_gaps().is_empty(),
        "the TSP service names an X-Wing key the service lacks: {reloaded:?}"
    );
    let (staged_xwing_seed, staged_pq) = ([8u8; 32], Secret::generate_ml_dsa_65(None, None));
    let mut entries = fx.active();
    entries.push(sealed_entry(
        &fx.kid("xwing-next"),
        "mlkem768x25519",
        &multibase::encode(multibase::Base::Base64Url, staged_xwing_seed),
        "staged",
        None,
    ));
    entries.push(sealed_entry(
        &fx.kid("op-pq-next"),
        "mldsa65",
        &private_of(&staged_pq),
        "staged",
        None,
    ));
    let fetcher = Scripted::sealed(vec![Ok(release(&fx.did, 3, entries).await)]);
    let pull = booting(fetcher.clone());
    fx.identity.attach_key_pull(pull.clone());

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert_eq!((fetcher.sealed_calls(), fetcher.calls()), (1, 0));
    assert!(pull.seen_holding(&fx.ctx()).await.unwrap());
    assert!(pull.sealed_seen(&fx.store).await.unwrap());
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(3)
    );
    let held = fx.secret_store.snapshot();
    for fragment in ["op-pq", "kem", "xwing", "xwing-next", "op-pq-next"] {
        assert!(
            held.operating_keys
                .iter()
                .any(|k| k.kid == fx.kid(fragment)),
            "{fragment} is stored"
        );
    }

    let reloaded = fx.reload().await;
    assert!(
        matches!(reloaded, identity::ReloadOutcome::KeySetChanged { .. }),
        "the document is unchanged, but the keys installed for it are loaded: {reloaded:?}"
    );
    for fragment in ["key-0", "key-1", "op-pq", "kem", "xwing", "xwing-next"] {
        assert!(fx.resolves(&fx.kid(fragment)).await, "{fragment} is loaded");
    }
    assert!(
        !fx.resolves(&fx.kid("op-pq-next")).await,
        "a staged signing key is never loaded: it may not sign"
    );
    assert_eq!(
        fx.identity.tsp_decryption_kids(),
        vec![fx.kid("xwing-next")],
        "TSP decrypts with the staged X-Wing key the document does not list yet"
    );
    assert!(
        fx.identity.coverage_gaps().is_empty(),
        "the boot-time coverage check holds after the runtime install: {:?}",
        fx.identity.coverage_gaps()
    );
}

/// A hybrid document never sends 1.0: not to a VTA serving only 1.0 (nothing
/// is asked), and not to one serving both (2.0 is). A classical document of
/// a context once asked with 2.0 is never asked with 1.0 either.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hybrid_document_never_sends_1_0_and_a_sealed_context_stays_sealed() {
    let fx = Hybrid::new().await;
    let only_1_0 = Scripted::serving(&[TASK], Vec::new());
    let pull = booting(only_1_0.clone());
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("#op-pq")),
        "{outcome:?}"
    );
    assert_eq!((only_1_0.calls(), only_1_0.sealed_calls()), (0, 0));
    assert_eq!(
        only_1_0.policies.lock().unwrap()[0],
        VersionPolicy {
            classical_allowed: false,
            sealed_seen: false
        }
    );

    let both = Scripted::sealed(vec![Err(VtaError::KeysNotReleasable("policy".into()))]);
    let pull = booting(both.clone());
    let _ = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert_eq!((both.calls(), both.sealed_calls()), (0, 1));

    // A classical document, its context asked with 2.0 before (a restart
    // reads it from the store), and a VTA that now serves only 1.0.
    let bare = Bare::new(Some(credential())).await;
    let earlier = booting(Scripted::sealed(Vec::new()));
    earlier.record_sealed(&bare.store).await.unwrap();
    let only_1_0 = Scripted::serving(&[TASK], Vec::new());
    let pull = booting(only_1_0.clone());
    let outcome = pull.tick_at(&bare.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("never asked with 1.x")),
        "{outcome:?}"
    );
    assert_eq!(only_1_0.calls(), 0, "no 1.0 request was sent");
}

/// A release that does not match the DID document (producer item 6) installs
/// nothing: here the ML-DSA key released under `#op-pq` is not the one the
/// document publishes there.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_release_that_fails_check_against_installs_nothing() {
    let fx = Hybrid::new().await;
    let before = fx.secret_store.snapshot();
    let mut entries = fx.active();
    entries[2] = sealed_entry(
        &fx.kid("op-pq"),
        "mldsa65",
        &private_of(&Secret::generate_ml_dsa_65(None, None)),
        "active",
        None,
    );
    let pull = booting(Scripted::sealed(vec![Ok(
        release(&fx.did, 1, entries).await
    )]));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("item 6")),
        "{outcome:?}"
    );
    let after = fx.secret_store.snapshot();
    assert_eq!(after.signing_key, before.signing_key);
    assert!(after.operating_keys.is_empty() && after.retired.is_empty());
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        None
    );
}

/// `bundleVersion` only rises: a release lower than the one installed is
/// refused whole.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_lower_bundle_version_is_refused() {
    let fx = Rotation::new().await;
    let fetcher = Scripted::sealed(vec![
        Ok(rotation_release(&fx, 5, Vec::new()).await),
        Ok(rotation_release(
            &fx,
            4,
            vec![sealed_entry(
                &format!("{}#key-3", fx.did),
                "x25519",
                &private_of(&Secret::generate_x25519(None, None).unwrap()),
                "staged",
                None,
            )],
        )
        .await),
    ]);
    let pull = booting(fetcher.clone());
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Installed { .. }
    ));
    let installed = fx.secret_store.snapshot();
    pull.state().probe_pending = true;
    let outcome = pull.tick_at(&fx.ctx(), now_epoch() + 10_000).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("lower")),
        "{outcome:?}"
    );
    let after = fx.secret_store.snapshot();
    assert_eq!(after.key_agreement_key, installed.key_agreement_key);
    assert!(
        !after
            .operating_keys
            .iter()
            .any(|k| k.kid.ends_with("#key-3"))
    );
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(5)
    );
}

/// Holder item 7: a key a higher `bundleVersion` made to the holder of record
/// (it carries a staged key) no longer carries is withdrawn — remembered
/// revoked and destroyed at once — and the reload loads it no more.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_key_dropped_by_a_higher_bundle_version_is_destroyed() {
    let fx = Rotation::new().await;
    let staged = Secret::generate_x25519(None, None).unwrap();
    let staged_kid = format!("{}#key-3", fx.did);
    let fetcher = Scripted::sealed(vec![
        Ok(rotation_release(
            &fx,
            1,
            vec![sealed_entry(
                &staged_kid,
                "x25519",
                &private_of(&staged),
                "staged",
                None,
            )],
        )
        .await),
        Ok(rotation_release(&fx, 2, vec![next_staged(&fx, "key-4")]).await),
    ]);
    let pull = booting(fetcher.clone());
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Installed { .. }
    ));
    let _ = fx.reload().await;
    assert!(fx.decrypts(&staged_kid).await, "the staged key decrypts");

    pull.state().probe_pending = true;
    let outcome = pull.tick_at(&fx.ctx(), now_epoch() + 10_000).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let held = fx.secret_store.snapshot();
    assert!(
        !revocation::held_keys(&held).contains(&staged.get_public_keymultibase().unwrap()),
        "the dropped key is gone from the secret store"
    );
    assert!(
        fx.remembered()
            .await
            .contains(&staged.get_public_keymultibase().unwrap()),
        "and remembered revoked, so every door refuses it"
    );
    assert_eq!(
        held.key_agreement_key,
        private_of(&fx.new_ka),
        "the keys it still carries stay"
    );
    let _ = fx.reload().await;
    assert!(!fx.decrypts(&staged_kid).await);
    assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await);
}

/// A retiring key-agreement key is held to decrypt only, until its
/// `holdUntil`, in an entry of its own; a retiring signing key is not kept.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_retiring_key_is_held_to_decrypt_until_its_hold() {
    let fx = Rotation::new().await;
    let hold = now_epoch() + 7_200;
    let old_kid = format!("{}#key-1", fx.did);
    let old_signing = Secret::generate_ed25519(None, None);
    let fetcher = Scripted::sealed(vec![Ok(rotation_release(
        &fx,
        1,
        vec![
            sealed_entry(
                &old_kid,
                "x25519",
                &private_of(&fx.old_ka),
                "retiring",
                Some(hold),
            ),
            sealed_entry(
                &format!("{}#key-9", fx.did),
                "ed25519",
                &private_of(&old_signing),
                "retiring",
                Some(hold),
            ),
        ],
    )
    .await)]);
    let pull = booting(fetcher);
    assert!(matches!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Installed { .. }
    ));
    let held = fx.secret_store.snapshot();
    let entry = held
        .retired
        .iter()
        .find(|r| r.ka_kid == old_kid)
        .expect("a retired entry of its own");
    assert_eq!(entry.expires_at, Some(hold));
    assert_eq!(entry.operating_keys.len(), 1);
    assert!(
        !held
            .retired
            .iter()
            .filter(|r| r.ka_kid != old_kid)
            .any(|r| r.key_agreement_key == private_of(&fx.old_ka)
                || r.operating_keys.iter().any(|k| k.kid == old_kid)),
        "held once, so only its own hold ends it"
    );
    assert!(
        !revocation::held_keys(&held).contains(&old_signing.get_public_keymultibase().unwrap()),
        "a retiring signing key is not kept"
    );
    let _ = fx.reload().await;
    assert!(fx.decrypts(&old_kid).await, "decrypts during its hold");
}

/// Each refusal of a 2.0 request maps as the specification says, and none
/// but a withdrawal changes any state.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn each_2_0_refusal_maps_to_its_outcome() {
    for (error, expect) in [
        (VtaError::KeysNotReleasable("policy".into()), "refused"),
        (VtaError::KeysExposed("a 1.x response".into()), "exposed"),
        (VtaError::ClassicalReplyProof("classical".into()), "failed"),
        (VtaError::UnsignedReply("unsigned".into()), "failed"),
        (VtaError::Protocol("threadId".into()), "failed"),
    ] {
        let fx = Rotation::new().await;
        let before = fx.secret_store.snapshot();
        let pull = booting(Scripted::sealed(vec![Err(error)]));
        let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
        match expect {
            "refused" => assert!(
                matches!(outcome, PullOutcome::Refused { .. }),
                "{outcome:?}"
            ),
            "exposed" => assert!(
                matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("rotate")),
                "{outcome:?}"
            ),
            _ => assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}"),
        }
        let after = fx.secret_store.snapshot();
        assert_eq!(after.signing_key, before.signing_key, "{expect}");
        assert_eq!(after.key_agreement_key, before.key_agreement_key);
        assert!(!fx.identity.withdrawn());
        assert!(fx.remembered().await.is_empty());
    }

    // `ContextKeysWithdrawn` feeds the withdrawal: destroyed when the
    // context was seen to hold the DID, a halt otherwise.
    let fx = Rotation::new().await;
    let pull = booting(Scripted::sealed(vec![Err(VtaError::ContextKeysWithdrawn(
        "withdrawn".into(),
    ))]));
    pull.record_seen(&fx.store, &fx.did).await.unwrap();
    assert_eq!(
        pull.tick_at(&fx.ctx(), now_epoch()).await,
        PullOutcome::Withdrawn
    );
    assert!(fx.identity.withdrawn());
    assert!(fx.secret_store.snapshot().signing_key.is_empty());

    let fx = Rotation::new().await;
    let refused = || Err(VtaError::ContextKeysWithdrawn("withdrawn".into()));
    let pull = booting(Scripted::sealed(vec![refused(), refused()]));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(matches!(outcome, PullOutcome::Halted { .. }), "{outcome:?}");
    assert!(fx.identity.withdrawn());
    assert!(
        !fx.secret_store.snapshot().signing_key.is_empty(),
        "a halt destroys nothing"
    );
}

/// A key a halt refused, arriving in a 2.0 release in any state, refuses the
/// whole release.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_halted_key_in_a_2_0_release_is_refused() {
    let fx = Rotation::new().await;
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    revocation::remember_halted(
        &ks,
        &RevokedSet::from_keys([fx.new_ka.get_public_keymultibase().unwrap()]),
    )
    .await
    .unwrap();
    let before = fx.secret_store.snapshot();
    let pull = booting(Scripted::sealed(vec![Ok(rotation_release(
        &fx,
        1,
        Vec::new(),
    )
    .await)]));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("refuses for good")),
        "{outcome:?}"
    );
    assert_eq!(
        fx.secret_store.snapshot().key_agreement_key,
        before.key_agreement_key
    );
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        None
    );
}

/// A backup carries the sealed and `bundleVersion` rows, and a restore only
/// raises a `bundleVersion`.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restore_carries_the_2_0_rows_and_only_raises_the_bundle_version() {
    let source = fjall_store().await;
    let pull = booting(Scripted::sealed(Vec::new()));
    pull.record_sealed(&source).await.unwrap();
    record_bundle_version(&source, SVC_DID, 7).await.unwrap();
    let rows = state_rows(&source.keyspace(KS_IDENTITY).unwrap())
        .await
        .unwrap();

    let target = fjall_store().await;
    record_bundle_version(&target, SVC_DID, 9).await.unwrap();
    let ks = target.keyspace(KS_IDENTITY).unwrap();
    restore_state_rows(&ks, &rows).await.unwrap();
    assert!(pull.sealed_seen(&target).await.unwrap());
    assert_eq!(
        stored_bundle_version(&target, SVC_DID).await.unwrap(),
        Some(9),
        "never lowered"
    );

    let fresh = fjall_store().await;
    restore_state_rows(&fresh.keyspace(KS_IDENTITY).unwrap(), &rows)
        .await
        .unwrap();
    assert_eq!(
        stored_bundle_version(&fresh, SVC_DID).await.unwrap(),
        Some(7)
    );
}

/// A fresh staged X25519 key of [`Rotation`]'s DID under `fragment`.
#[cfg(feature = "store-fjall")]
fn next_staged(fx: &Rotation, fragment: &str) -> Value {
    sealed_entry(
        &format!("{}#{fragment}", fx.did),
        "x25519",
        &private_of(&Secret::generate_x25519(None, None).unwrap()),
        "staged",
        None,
    )
}

/// [`Rotation`]'s old key-agreement key, retiring until `hold`.
#[cfg(feature = "store-fjall")]
fn old_retiring(fx: &Rotation, hold: u64) -> Value {
    sealed_entry(
        &format!("{}#key-1", fx.did),
        "x25519",
        &private_of(&fx.old_ka),
        "retiring",
        Some(hold),
    )
}

/// Install version 1 (`first`), then version 2 (`second`), a day later.
#[cfg(feature = "store-fjall")]
async fn two_releases(fx: &Rotation, first: Vec<Value>, second: ContextSecretsRelease) {
    let fetcher = Scripted::sealed(vec![Ok(rotation_release(fx, 1, first).await), Ok(second)]);
    let pull = booting(fetcher);
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    pull.state().probe_pending = true;
    let outcome = pull.tick_at(&fx.ctx(), now_epoch() + 10_000).await;
    assert!(
        matches!(
            outcome,
            PullOutcome::Installed { .. } | PullOutcome::NothingNew
        ),
        "{outcome:?}"
    );
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(2)
    );
}

/// trust-tasks-tf#1686: an all-`active` release at a higher `bundleVersion`
/// does not show holder status, so a held retiring key it omits keeps its
/// hold until `holdUntil` (a version rise with the same keys is normal for a
/// non-holder).
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_all_active_higher_release_leaves_a_retiring_key_until_its_hold() {
    let fx = Rotation::new().await;
    let hold = now_epoch() + 86_400;
    let old_kid = format!("{}#key-1", fx.did);
    two_releases(
        &fx,
        vec![old_retiring(&fx, hold)],
        rotation_release(&fx, 2, Vec::new()).await,
    )
    .await;
    let held = fx.secret_store.snapshot();
    let entry = held
        .retired
        .iter()
        .find(|r| r.ka_kid == old_kid)
        .expect("still held");
    assert_eq!(entry.expires_at, Some(hold), "its hold is not ended early");
    assert!(
        !fx.remembered()
            .await
            .contains(&fx.old_ka.get_public_keymultibase().unwrap())
    );
    let _ = fx.reload().await;
    assert!(fx.decrypts(&old_kid).await);
}

/// trust-tasks-tf#1686: a release carrying a staged key was made to the
/// holder of record, so a held retiring key it omits is withdrawn.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_release_carrying_a_staged_key_withdraws_an_omitted_retiring_key() {
    let fx = Rotation::new().await;
    let hold = now_epoch() + 86_400;
    let old_kid = format!("{}#key-1", fx.did);
    two_releases(
        &fx,
        vec![old_retiring(&fx, hold)],
        rotation_release(&fx, 2, vec![next_staged(&fx, "key-3")]).await,
    )
    .await;
    let old_public = fx.old_ka.get_public_keymultibase().unwrap();
    let held = fx.secret_store.snapshot();
    assert!(!revocation::held_keys(&held).contains(&old_public));
    assert!(fx.remembered().await.contains(&old_public));
    let _ = fx.reload().await;
    assert!(!fx.decrypts(&old_kid).await);
}

/// Nothing changed: no key is remembered revoked or destroyed, and the
/// `bundleVersion` recorded is still `version`.
#[cfg(feature = "store-fjall")]
async fn assert_nothing_withdrawn(fx: &Rotation, before: &ServerSecrets, version: u64) {
    let after = fx.secret_store.snapshot();
    assert_eq!(after.signing_key, before.signing_key);
    assert_eq!(after.key_agreement_key, before.key_agreement_key);
    assert_eq!(after.operating_keys.len(), before.operating_keys.len());
    assert_eq!(after.retired.len(), before.retired.len());
    assert!(fx.remembered().await.is_empty(), "nothing is remembered");
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(version)
    );
}

/// An empty release at a higher `bundleVersion` leaves out the keys the DID
/// document lists and the service runs on: an error, not a withdrawal. Every
/// key stays and goes on being used, the `bundleVersion` is not recorded, and
/// the VTA is asked again, past `max_attempts`, until it releases them.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_empty_release_keeps_every_key_and_is_asked_again() {
    let fx = Rotation::new().await;
    let hold = now_epoch() + 86_400;
    let mut answers = vec![Ok(rotation_release(
        &fx,
        1,
        vec![old_retiring(&fx, hold), next_staged(&fx, "key-3")],
    )
    .await)];
    for _ in 0..5 {
        answers.push(Ok(release(&fx.did, 2, Vec::new()).await));
    }
    answers.push(Ok(rotation_release(&fx, 2, Vec::new()).await));
    let fetcher = Scripted::sealed(answers);
    let pull = booting(fetcher.clone());
    let mut now = now_epoch();
    let outcome = pull.tick_at(&fx.ctx(), now).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    let before = fx.secret_store.snapshot();

    pull.state().probe_pending = true;
    for attempt in 0..5 {
        now += 10_000;
        let outcome = pull.tick_at(&fx.ctx(), now).await;
        assert!(
            matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("incomplete")),
            "attempt {attempt}: {outcome:?}"
        );
        assert_nothing_withdrawn(&fx, &before, 1).await;
        let _ = fx.reload().await;
        assert!(fx.identity.signing_suspension().is_none(), "still signs");
        assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await);
    }

    now += 10_000;
    let outcome = pull.tick_at(&fx.ctx(), now).await;
    assert!(
        matches!(
            outcome,
            PullOutcome::Installed { .. } | PullOutcome::NothingNew
        ),
        "{outcome:?}"
    );
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(2)
    );
    assert_eq!(
        pull.tick_at(&fx.ctx(), now + 10_000).await,
        PullOutcome::Idle,
        "a complete release ends the question"
    );
}

/// `unavailable` is asked again past `max_attempts`, every key kept: the VTA
/// answers it while a change of the DID is unfinished, however long that
/// takes.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn unavailable_is_asked_again_until_the_vta_releases() {
    let fx = Rotation::new().await;
    let mut answers = vec![Ok(rotation_release(&fx, 1, Vec::new()).await)];
    for _ in 0..5 {
        answers.push(Err(VtaError::Unavailable { retry_after: None }));
    }
    answers.push(Ok(rotation_release(&fx, 1, Vec::new()).await));
    let pull = booting(Scripted::sealed(answers));
    let mut now = now_epoch();
    let first = pull.tick_at(&fx.ctx(), now).await;
    assert!(matches!(first, PullOutcome::Installed { .. }), "{first:?}");
    let _ = fx.reload().await;
    let before = fx.secret_store.snapshot();
    pull.state().probe_pending = true;
    for attempt in 0..5 {
        now += 10_000;
        let outcome = pull.tick_at(&fx.ctx(), now).await;
        assert!(
            matches!(&outcome, PullOutcome::Failed { .. }),
            "attempt {attempt}: {outcome:?}"
        );
        assert_nothing_withdrawn(&fx, &before, 1).await;
    }
    now += 10_000;
    let outcome = pull.tick_at(&fx.ctx(), now).await;
    assert!(
        matches!(
            outcome,
            PullOutcome::Installed { .. } | PullOutcome::NothingNew
        ),
        "{outcome:?}"
    );
    assert_eq!(
        pull.tick_at(&fx.ctx(), now + 10_000).await,
        PullOutcome::Idle,
        "a release ends the question"
    );
}

/// The DID is raised: the document lists the held signing key under a new id
/// and a key-agreement key the service does not hold, and the VTA releases
/// no key yet. Signing stops, the service says it is out of order, and the
/// signing key is kept; the release that brings the keys puts it right, also
/// after a restart.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_empty_release_during_a_raise_keeps_the_signing_key() {
    let mut fx = Rotation::new().await;
    let first = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
    assert!(matches!(first, PullOutcome::Installed { .. }), "{first:?}");
    let _ = fx.reload().await;
    assert!(ServiceIdentity::healthy(Some(&fx.identity), true));
    let before = fx.secret_store.snapshot();

    let raised_ka = Secret::generate_x25519(None, None).unwrap();
    let ka_public = raised_ka.get_public_keymultibase().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    fx.publish(|doc, did| {
        let signing_kid = format!("{did}#op-1");
        let ka_kid = format!("{did}#msg-1");
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
                vm["id"] = json!(signing_kid);
            } else {
                vm["id"] = json!(ka_kid);
                vm["publicKeyMultibase"] = json!(ka_public);
            }
        }
        doc["authentication"] = json!([signing_kid]);
        doc["assertionMethod"] = json!([signing_kid]);
        doc["keyAgreement"] = json!([ka_kid]);
    })
    .await;
    let _ = fx.reload().await;
    assert!(fx.identity.signing_suspension().is_some());
    assert!(
        !ServiceIdentity::healthy(Some(&fx.identity), true),
        "a service that cannot sign is not healthy"
    );

    let outcome = fx.pull(release(&fx.did, 2, Vec::new()).await).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("incomplete")),
        "{outcome:?}"
    );
    assert_nothing_withdrawn(&fx, &before, 1).await;
    fx.restart().await;
    assert_nothing_withdrawn(&fx, &before, 1).await;
    assert!(
        fx.identity.key_agreement_missing(),
        "a restart does not pass off the old key-agreement key as the listed one"
    );
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));

    let entries = vec![
        sealed_entry(
            &format!("{}#op-1", fx.did),
            "ed25519",
            &private_of(&fx.signing),
            "active",
            None,
        ),
        sealed_entry(
            &format!("{}#msg-1", fx.did),
            "x25519",
            &private_of(&raised_ka),
            "active",
            None,
        ),
    ];
    let outcome = fx.pull(release(&fx.did, 2, entries).await).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    assert!(fx.identity.signing_suspension().is_none(), "signs again");
    assert!(fx.decrypts(&format!("{}#msg-1", fx.did)).await);
    assert!(ServiceIdentity::healthy(Some(&fx.identity), true));
}

/// A release to the holder of record that leaves out a key the document
/// lists is incomplete too, whatever else it carries.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_release_without_a_listed_pair_key_withdraws_nothing() {
    let fx = Rotation::new().await;
    let first = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
    assert!(matches!(first, PullOutcome::Installed { .. }), "{first:?}");
    let _ = fx.reload().await;
    let before = fx.secret_store.snapshot();
    let signing = sealed_entry(
        &format!("{}#key-0", fx.did),
        "ed25519",
        &private_of(&fx.signing),
        "active",
        None,
    );
    for entries in [
        vec![signing.clone()],
        vec![signing, next_staged(&fx, "key-3")],
        vec![next_staged(&fx, "key-3")],
    ] {
        let outcome = fx.pull(release(&fx.did, 2, entries).await).await;
        assert!(
            matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("incomplete")),
            "{outcome:?}"
        );
        assert_nothing_withdrawn(&fx, &before, 1).await;
    }
}

/// A key the DID log revokes is destroyed and refused, as the last of its
/// kind too: an incomplete release does not bring it back.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_key_the_log_revokes_is_destroyed_whatever_the_release_lacks() {
    let fx = Rotation::new().await;
    let first = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
    assert!(matches!(first, PullOutcome::Installed { .. }), "{first:?}");
    let _ = fx.reload().await;
    let public = fx.new_ka.get_public_keymultibase().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    fx.publish(|doc, _| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-2")) {
                vm["revoked"] = json!("2026-01-01T00:00:00Z");
            }
        }
    })
    .await;
    let _ = fx.reload().await;
    let _ = fx.pull(release(&fx.did, 2, Vec::new()).await).await;
    let _ = fx.reload().await;
    assert!(!revocation::held_keys(&fx.secret_store.snapshot()).contains(&public));
    assert!(fx.remembered().await.contains(&public));
    assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
    let refused = fx.pull(rotation_release(&fx, 3, Vec::new()).await).await;
    assert!(
        matches!(refused, PullOutcome::Refused { .. }),
        "{refused:?}"
    );
}

// ---------------------------------------------------------------------------
// The pull and suspended keys
// ---------------------------------------------------------------------------

#[cfg(feature = "store-fjall")]
impl Rotation {
    /// Publish a further entry of the hosted log, its document changed by
    /// `change` (given the document and the DID).
    async fn publish(&self, change: impl FnOnce(&mut Value, &str)) {
        let mnemonic = identity::mnemonic_from_did(&self.did).unwrap();
        let log = self
            .store
            .keyspace(crate::server::store::KS_DIDS)
            .unwrap()
            .get_raw(crate::did_ops::content_log_key(&mnemonic))
            .await
            .unwrap()
            .unwrap();
        let log = String::from_utf8(log).unwrap();
        let mut doc = crate::server::own_did_entry::own_log_head(&log, &self.signing)
            .unwrap()
            .document;
        change(&mut doc, &self.did);
        let (next, _) =
            crate::server::own_did_entry::append_own_document_entry(&log, &self.signing, &doc)
                .await
                .unwrap();
        host(&self.store, &self.did, &next).await;
    }

    /// Start again from what the stores hold.
    async fn restart(&mut self) {
        let secrets = self.secret_store.snapshot();
        self.identity = load_identity(Some(&self.did), None, protocols(), &secrets, &self.store)
            .await
            .expect("starts");
        let _ = self.reload().await;
    }

    async fn pull(&self, release: ContextSecretsRelease) -> PullOutcome {
        booting(Scripted::sealed(vec![Ok(release)]))
            .tick_at(&self.ctx(), now_epoch())
            .await
    }

    fn holds(&self, key: &Secret) -> bool {
        revocation::held_keys(&self.secret_store.snapshot()).contains(&public_of(key))
    }

    fn signs(&self) -> bool {
        self.identity.signing_suspension().is_none()
            && self
                .identity
                .secret(&self.identity.current().signing_kid)
                .is_some()
    }
}

#[cfg(feature = "store-fjall")]
fn public_of(key: &Secret) -> String {
    key.get_public_keymultibase().unwrap()
}

/// A method marked revoked that gives no key.
#[cfg(feature = "store-fjall")]
fn revoke_unreadably(doc: &mut Value, did: &str) {
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": format!("{did}#lost"), "type": "Multikey", "controller": did,
            "revoked": "2026-12-26T00:00:00Z",
        }));
}

/// A key suspended on an unverified document's word, arriving in a pull of
/// either version, is refused as an import of it is: nothing is installed,
/// destroyed or lifted, across a restart. Once an operator lifts it, the same
/// pull installs it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_pull_that_brings_a_suspended_key_installs_nothing_until_it_is_lifted() {
    let mut fx = Rotation::with(true).await;
    let public = public_of(&fx.new_ka);
    let mut suspended = RevokedSet::default();
    suspended.add_suspended([&public]);
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    revocation::remember(&ks, &suspended).await.unwrap();

    for when in ["running", "restarted"] {
        let outcome = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
        assert!(
            matches!(&outcome, PullOutcome::Refused { reason }
                if reason.contains("identity-lift-suspension")),
            "{when}: {outcome:?}"
        );
        let bare = install_fetched(
            &fx.ctx(),
            &take_bundle(&mut fx.bundle().await["payload"]).unwrap(),
        )
        .await;
        assert!(
            matches!(bare, PullOutcome::Failed { .. }),
            "{when}: {bare:?}"
        );
        assert!(!fx.holds(&fx.new_ka) && fx.holds(&fx.old_ka), "{when}");
        assert!(fx.remembered().await.is_suspended_only(&public), "{when}");
        assert_eq!(
            stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
            None
        );
        fx.restart().await;
        assert!(fx.signs(), "{when}");
    }

    revocation::lift_suspension(&fx.store, &fx.did, None, &public)
        .await
        .unwrap();
    let outcome = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await);
    fx.restart().await;
    assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await);
}

/// While the history revokes a key that cannot be read, a release's active
/// keys install and work, and its staged and retiring keys, which the latest
/// entry does not publish, are held suspended, across a restart. The entry
/// that publishes the staged one makes it usable.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_pull_that_brings_an_uncleared_key_holds_it_until_an_entry_publishes_it() {
    let mut fx = Rotation::new().await;
    fx.publish(revoke_unreadably).await;
    let staged = Secret::generate_x25519(None, None).unwrap();
    let staged_kid = format!("{}#key-3", fx.did);
    let extra = vec![
        sealed_entry(&staged_kid, "x25519", &private_of(&staged), "staged", None),
        old_retiring(&fx, now_epoch() + 86_400),
    ];
    let outcome = fx.pull(rotation_release(&fx, 1, extra).await).await;
    let PullOutcome::Installed { notes } = &outcome else {
        panic!("{outcome:?}");
    };
    let said = notes
        .iter()
        .filter(|n| n.contains("suspended until"))
        .count();
    assert_eq!(said, 2, "the staged and the retiring one: {notes:?}");

    let _ = fx.reload().await;
    for when in ["running", "restarted"] {
        assert!(fx.signs(), "{when}");
        assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await, "{when}");
        for (key, kid) in [
            (&staged, &staged_kid),
            (&fx.old_ka, &format!("{}#key-1", fx.did)),
        ] {
            assert!(!fx.decrypts(kid).await, "{kid} is suspended, {when}");
            assert!(fx.holds(key), "{kid} is kept, {when}");
            assert!(
                fx.remembered().await.is_uncleared_only(&public_of(key)),
                "{when}"
            );
        }
        fx.restart().await;
    }

    fx.publish(|doc, did| {
        let kid = format!("{did}#key-3");
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": kid, "type": "Multikey", "controller": did,
                "publicKeyMultibase": public_of(&staged),
            }));
        doc["keyAgreement"].as_array_mut().unwrap().push(json!(kid));
    })
    .await;
    let _ = fx.reload().await;
    assert!(fx.decrypts(&staged_kid).await, "cleared by the entry");
    fx.restart().await;
    assert!(fx.decrypts(&staged_kid).await, "and after a restart");
    assert!(!fx.decrypts(&format!("{}#key-1", fx.did)).await);
}

/// Signing suspended because the latest entry no longer publishes the held
/// signing key: the pull asks, brings the keys it does publish, and the
/// reload signs again. The identity recovers with no operator.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_pull_recovers_a_service_whose_signing_key_is_uncleared() {
    let mut fx = Rotation::new().await;
    let next = Secret::generate_ed25519(None, None);
    fx.publish(|doc, did| {
        revoke_unreadably(doc, did);
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
                vm["publicKeyMultibase"] = json!(public_of(&next));
            }
        }
    })
    .await;
    let entries = vec![
        sealed_entry(
            &format!("{}#key-0", fx.did),
            "ed25519",
            &private_of(&next),
            "active",
            None,
        ),
        sealed_entry(
            &format!("{}#key-2", fx.did),
            "x25519",
            &private_of(&fx.new_ka),
            "active",
            None,
        ),
    ];
    let fetcher = Scripted::sealed(vec![Ok(release(&fx.did, 1, entries).await)]);
    let pull = fx.wanting(fetcher).await;
    assert!(!fx.signs(), "suspended");
    assert!(!fx.identity.suspended_for_revocation());
    assert!(fx.holds(&fx.signing), "kept meanwhile");

    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    for when in ["running", "restarted"] {
        assert!(fx.signs(), "{when}");
        assert_eq!(
            fx.identity
                .secret(&fx.identity.current().signing_kid)
                .unwrap()
                .get_public_keymultibase()
                .unwrap(),
            public_of(&next),
            "{when}"
        );
        assert!(fx.decrypts(&format!("{}#key-2", fx.did)).await, "{when}");
        fx.restart().await;
    }
}

/// Signing suspended on an unverified document's word: a pull neither lifts
/// it nor destroys the key, and one that brings a new key set takes effect at
/// the next start, as an import does.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_pull_does_not_lift_an_operators_suspension_of_the_signing_key() {
    let mut fx = Rotation::with(true).await;
    let old = public_of(&fx.signing);
    let mut suspended = RevokedSet::default();
    suspended.add_suspended([&old]);
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    revocation::remember(&ks, &suspended).await.unwrap();
    let _ = fx.reload().await;
    assert!(!fx.signs() && fx.identity.suspended_for_revocation());

    // The same key again: refused, kept, still suspended.
    let outcome = fx.pull(rotation_release(&fx, 1, Vec::new()).await).await;
    assert!(
        matches!(outcome, PullOutcome::Refused { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    assert!(!fx.signs() && fx.holds(&fx.signing));
    assert!(fx.remembered().await.is_suspended_only(&old));

    let next = Secret::generate_ed25519(None, None);
    fx.publish(|doc, _| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
                vm["publicKeyMultibase"] = json!(public_of(&next));
            }
        }
    })
    .await;
    let entry = |frag: &str, kind: &str, key: &Secret| {
        sealed_entry(
            &format!("{}#{frag}", fx.did),
            kind,
            &private_of(key),
            "active",
            None,
        )
    };
    let entries = vec![
        entry("key-0", "ed25519", &next),
        entry("key-1", "x25519", &fx.old_ka),
        entry("key-2", "x25519", &fx.new_ka),
    ];
    let outcome = fx.pull(release(&fx.did, 1, entries).await).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    assert!(!fx.signs(), "not lifted in place");
    fx.restart().await;
    assert!(fx.signs(), "the new key set signs from the next start");
    assert!(
        fx.remembered().await.is_suspended_only(&old),
        "still suspended"
    );
}

/// Which held keys an all-active release withdraws by omission is read from
/// the DID document for an operating key. An unverified document that lists a
/// held staged key suspends it; a validated one withdraws it. The current
/// pair needs no document.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unverified_document_never_has_an_omitted_key_destroyed() {
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let staged = Secret::generate_x25519(None, None).unwrap();
    let did = "did:web:svc.example.com";
    let kid = format!("{did}#next");
    let held = ServerSecrets {
        signing_key: private_of(&signing),
        key_agreement_key: private_of(&ka),
        jwt_signing_key: String::new(),
        vta_credential: None,
        retired: Vec::new(),
        operating_keys: vec![OperatingKey {
            kid: kid.clone(),
            role: crate::server::secret_store::OperatingKeyRole::Messaging,
            key_type: vta_sdk::keys::KeyType::X25519,
            private: private_of(&staged),
        }]
        .into(),
    };
    let document = json!({ "id": did, "keyAgreement": [{ "id": kid }] });
    let none = RevokedSet::default();
    let dropped = omitted_keys(&held, &document, &[], &none, &none, false);
    assert!(dropped.is_suspended_only(&public_of(&staged)));
    for current in [&signing, &ka] {
        assert!(dropped.destroyable().contains(&public_of(current)));
    }
    let mut after = held.clone();
    revocation::purge(&mut after, &dropped);
    assert_eq!(after.operating_keys.len(), 1, "kept");

    let dropped = omitted_keys(&held, &document, &[], &none, &none, true);
    assert!(dropped.destroyable().contains(&public_of(&staged)));
}

/// A halt refuses every key held for good, a suspended one included though it
/// is not live: neither a lift nor an entry publishing it brings it back, and
/// it does not stand in the way of the operator's clear.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_halt_refuses_the_suspended_keys_too() {
    let fx = Rotation::new().await;
    fx.publish(revoke_unreadably).await;
    let _ = fx.reload().await;
    let old = public_of(&fx.old_ka);
    assert!(fx.remembered().await.is_uncleared_only(&old));

    let refused = || Err(VtaError::ContextKeysWithdrawn("withdrawn".into()));
    let pull = booting(Scripted::sealed(vec![refused(), refused()]));
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(matches!(outcome, PullOutcome::Halted { .. }), "{outcome:?}");
    for when in ["halted", "restarted"] {
        let known = fx.remembered().await;
        assert!(known.is_halted_only(&old), "{when}");
        assert!(!known.is_uncleared_only(&old), "{when}");
        assert!(known.uncleared().is_empty(), "{when}");
        assert!(fx.holds(&fx.old_ka), "kept until the clear, {when}");
        let secrets = fx.secret_store.snapshot();
        let started = load_identity(Some(&fx.did), None, protocols(), &secrets, &fx.store).await;
        for kid in ["key-0", "key-1"] {
            let kid = format!("{}#{kid}", fx.did);
            assert!(
                started.as_ref().is_none_or(|i| i.secret(&kid).is_none()),
                "{kid} is refused, {when}"
            );
        }
    }

    // The VTA rotates; the fresh set is imported, the old key still retired.
    let signing = Secret::generate_ed25519(None, None);
    fx.publish(|doc, _| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
                vm["publicKeyMultibase"] = json!(public_of(&signing));
            }
        }
    })
    .await;
    let mut secrets = fx.secret_store.snapshot();
    secrets.signing_key = private_of(&signing);
    secrets.key_agreement_key = private_of(&fx.new_ka);
    secrets.retired = vec![crate::server::secret_store::RetiredKeys {
        ka_kid: format!("{}#key-1", fx.did),
        key_agreement_key: private_of(&fx.old_ka),
        signing_kid: String::new(),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at: None,
    }];
    fx.secret_store.replace(secrets);
    let document = own_document(&fx).await;
    clear_withdrawal(&fx.store, &fx.secret_store, &fx.did, &document)
        .await
        .expect("cleared");
    assert!(!fx.holds(&fx.old_ka), "destroyed by the clear");
    let mut fx = fx;
    fx.restart().await;
    assert!(fx.signs());
    assert!(!fx.decrypts(&format!("{}#key-1", fx.did)).await);
}

#[cfg(feature = "store-fjall")]
async fn own_document(fx: &Rotation) -> Value {
    identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
        .await
        .unwrap()
        .0
}

// ---------------------------------------------------------------------------
// A reply answers the request it was sent for
// ---------------------------------------------------------------------------

/// What the stub VTA puts in its reply's `threadId`.
#[cfg(feature = "store-fjall")]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Thread {
    /// The request's `id`, as every VTA release sets it on results and
    /// refusals alike.
    Request,
    Another,
    Absent,
}

/// The fetcher's own exchange ([`exchange`]) with a VTA at `url`, over the
/// SDK's client as in service; only the session set-up is left out.
#[cfg(feature = "store-fjall")]
struct OverHttp(String);

#[cfg(feature = "store-fjall")]
#[async_trait::async_trait]
impl KeyFetcher for OverHttp {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String> {
        let (url, versions, did) = (
            self.0.clone(),
            request.versions,
            request.expected_did.clone(),
        );
        let sealed = request.sealed.clone();
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let admin = Secret::generate_ed25519(None, Some(&[9u8; 32]));
                    let identity = vta_sdk::client::ClientIdentity::did_key(
                        did_key_of(&admin),
                        private_of(&admin),
                        vta_did(),
                    );
                    let client =
                        vta_sdk::client::VtaClient::authenticated(&url, identity, "token".into())
                            .await;
                    exchange(
                        &Link::default(),
                        &client,
                        ("svc-context", &did),
                        versions,
                        &sealed,
                        Duration::from_secs(10),
                    )
                    .await
                })
        })
        .await
        .unwrap()
    }

    async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String> {
        Ok(Some(request.expected_did.clone()))
    }
}

/// A VTA over HTTP serving `vta/contexts/secrets/1.0`, answering it with
/// `kind` and `payload`, signed, addressed to the requester and fresh, its
/// `threadId` as `thread` says. Its URL.
#[cfg(feature = "store-fjall")]
async fn stub_vta(kind: String, payload: Value, thread: Thread) -> String {
    let answer = move |axum::Json(request): axum::Json<Value>| {
        let (kind, payload) = (kind.clone(), payload.clone());
        async move {
            let asked = request["type"].as_str().unwrap().to_string();
            let discovery = asked != TASK;
            let (kind, payload) = if discovery {
                (
                    format!("{asked}#response"),
                    json!({ "supportedTypes": [TASK], "frameworkVersion": "0.2.0" }),
                )
            } else {
                (kind, payload)
            };
            let mut reply = envelope(&kind, payload, now_epoch());
            reply["recipient"] = request["issuer"].clone();
            match thread {
                _ if discovery => reply["threadId"] = request["id"].clone(),
                Thread::Request => reply["threadId"] = request["id"].clone(),
                Thread::Another => reply["threadId"] = json!("urn:uuid:another-request"),
                Thread::Absent => {}
            }
            axum::Json(signed_by(&vta_secret(), reply).await)
        }
    };
    let app = axum::Router::new().route("/trust-tasks", axum::routing::post(answer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

/// A signed, fresh reply addressed to this service is still not believed when
/// it does not name the request in its `threadId`: a refusal then neither
/// halts the service nor destroys a key, and a result installs nothing. It is
/// a failed attempt, retried. The same replies, naming the request, act.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_reply_that_does_not_name_the_request_changes_nothing() {
    let admin = Secret::generate_ed25519(None, Some(&[9u8; 32]));
    let credential = BASE64.encode(
        serde_json::to_vec(&json!({
            "did": did_key_of(&admin),
            "privateKeyMultibase": private_of(&admin),
            "vtaDid": vta_did(),
        }))
        .unwrap(),
    );
    for thread in [Thread::Another, Thread::Absent, Thread::Request] {
        for refuses in [true, false] {
            let fx = Rotation::new().await;
            let mut secrets = fx.secret_store.snapshot();
            secrets.vta_credential = Some(credential.clone());
            fx.secret_store.replace(secrets);
            let (kind, payload) = if refuses {
                (
                    trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI.to_string(),
                    json!({ "code": WITHDRAWN_CODE, "message": "refused", "retryable": false }),
                )
            } else {
                let mut bundle = fx.bundle().await;
                (format!("{TASK}#response"), bundle["payload"].take())
            };
            let pull = booting(Arc::new(OverHttp(stub_vta(kind, payload, thread).await)));
            // As if the context had held the DID: a believed refusal would
            // destroy the keys, the worst a wrong one could do.
            pull.record_seen(&fx.store, &fx.did).await.unwrap();
            let before = fx.secret_store.snapshot();
            let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
            let case = format!("{thread:?}, refusal: {refuses}: {outcome:?}");
            let after = fx.secret_store.snapshot();
            if thread == Thread::Request {
                if refuses {
                    assert_eq!(outcome, PullOutcome::Withdrawn, "{case}");
                    assert!(!fx.holds(&fx.signing), "{case}");
                } else {
                    assert!(matches!(outcome, PullOutcome::Installed { .. }), "{case}");
                    assert!(fx.holds(&fx.new_ka), "{case}");
                }
                continue;
            }
            assert!(
                matches!(&outcome, PullOutcome::Failed { reason } if reason.contains("threadId")),
                "{case}"
            );
            assert!(!fx.identity.withdrawn(), "{case}");
            assert_eq!(after.signing_key, before.signing_key, "{case}");
            assert_eq!(after.key_agreement_key, before.key_agreement_key, "{case}");
            assert!(!fx.holds(&fx.new_ka), "{case}");
            assert!(fx.remembered().await.is_empty(), "{case}");
            assert!(pull.state().probe_pending, "it is asked again, {case}");
        }
    }
}

// ---------------------------------------------------------------------------
// What a newer release withdraws, and when
// ---------------------------------------------------------------------------

#[cfg(feature = "store-fjall")]
async fn sealed_pull_at(ctx: &PullContext<'_>, r: ContextSecretsRelease, at: u64) -> PullOutcome {
    booting(Scripted::sealed(vec![Ok(r)]))
        .tick_at(ctx, at)
        .await
}

/// A newer release that brings a new key but leaves out the signing key the
/// document lists is incomplete: the new key is installed and nothing is
/// withdrawn. The service still signs, also after a reload, and takes the next
/// good release.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_incomplete_release_withdraws_nothing_and_brings_its_new_key() {
    let fx = Hybrid::new().await;
    let all = fx.active();
    let kem = fx.kid("kem");
    let first = all
        .iter()
        .filter(|e| e["keyId"] != kem.as_str())
        .cloned()
        .collect();
    let v1 = release(&fx.did, 1, first).await;
    let outcome = sealed_pull_at(&fx.ctx(), v1, now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;

    let before = fx.secret_store.snapshot();
    for first in [true, false] {
        // Of its keys only the new one, and the held key-agreement key.
        let some = [&kem, &fx.kid("key-1")];
        let some = all
            .iter()
            .filter(|e| some.iter().any(|k| e["keyId"] == k.as_str()));
        let v2 = release(&fx.did, 2, some.cloned().collect()).await;
        let outcome = sealed_pull_at(&fx.ctx(), v2, now_epoch()).await;
        let expected = match &outcome {
            PullOutcome::Installed { .. } => first,
            PullOutcome::Failed { reason } => !first && reason.contains("No key is withdrawn"),
            _ => false,
        };
        assert!(expected, "{outcome:?}");
        let known = RevokedSet::load_for(&fx.store, Some(&fx.did), None)
            .await
            .unwrap();
        assert!(known.is_empty(), "nothing is remembered revoked");
        assert_eq!(
            fx.secret_store.snapshot().signing_key,
            before.signing_key,
            "nor destroyed"
        );
        let kept = fx.secret_store.snapshot();
        assert!(before.operating_keys.len() >= 2);
        for key in before.operating_keys.iter() {
            let same = |k: &OperatingKey| k.kid == key.kid && k.private == key.private;
            assert!(kept.operating_keys.iter().any(same), "{}", key.kid);
        }
        assert!(kept.retired.is_empty(), "none is moved to the retired ones");
        let _ = fx.reload().await;
        assert!(fx.resolves(&fx.kid("key-0")).await);
        assert!(fx.identity.signing_suspension().is_none(), "still signs");
        assert!(fx.resolves(&kem).await);
    }
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(1)
    );

    let v3 = release(&fx.did, 3, all).await;
    let outcome = sealed_pull_at(&fx.ctx(), v3, now_epoch()).await;
    assert!(matches!(outcome, PullOutcome::NothingNew), "{outcome:?}");
}

/// The same for a held post-quantum key peers rely on: a newer release
/// without it, the document still listing it, is incomplete, and the service
/// goes on decrypting with it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_release_without_a_relied_on_post_quantum_key_withdraws_nothing() {
    let fx = Hybrid::new().await;
    let all = fx.active();
    let v1 = release(&fx.did, 1, all.clone()).await;
    let outcome = sealed_pull_at(&fx.ctx(), v1, now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    let xwing = fx.kid("xwing");
    let without = all
        .iter()
        .filter(|e| e["keyId"] != xwing.as_str())
        .cloned()
        .collect();
    let v2 = release(&fx.did, 2, without).await;
    let outcome = sealed_pull_at(&fx.ctx(), v2, now_epoch()).await;
    assert!(
        matches!(&outcome, PullOutcome::Failed { reason } if reason.contains(&xwing)),
        "{outcome:?}"
    );
    let _ = fx.reload().await;
    assert!(fx.resolves(&xwing).await);
    assert_eq!(
        stored_bundle_version(&fx.store, &fx.did).await.unwrap(),
        Some(1)
    );
}

/// The withdrawn keys are remembered before the secret store is written, so
/// when that write fails they leave memory at once, and the next attempt
/// destroys them.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawn_key_leaves_memory_though_the_secret_store_fails() {
    let fx = Rotation::new().await;
    let staged = Secret::generate_x25519(None, None).unwrap();
    let kid = format!("{}#key-3", fx.did);
    let entry = sealed_entry(&kid, "x25519", &private_of(&staged), "staged", None);
    let v1 = rotation_release(&fx, 1, vec![entry]).await;
    let _ = fx.pull(v1).await;
    let _ = fx.reload().await;
    assert!(fx.decrypts(&kid).await);

    let next = next_staged(&fx, "key-4");
    // The install's write, and the purge that follows its failure.
    fx.secret_store.failing_sets.store(2, Ordering::SeqCst);
    let v2 = rotation_release(&fx, 2, vec![next.clone()]).await;
    let outcome = fx.pull(v2).await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    assert!(!fx.decrypts(&kid).await, "at once, with no reload");
    assert!(fx.remembered().await.contains(&public_of(&staged)));
    assert!(fx.signs(), "the other keys stay");
    assert!(fx.holds(&staged), "the store could not be written");

    let v2 = rotation_release(&fx, 2, vec![next]).await;
    let outcome = fx.pull(v2).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert!(!fx.holds(&staged), "destroyed by the next attempt");
}

/// A staged key-agreement key goes live by a new document; the key it
/// replaces is out of the pair slot, decrypts until its time is over, and is
/// then gone from the store. Whichever comes first, the reload or the
/// release, and whether or not the release is made to the holder of record.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_replaced_pair_key_keeps_its_hold_and_no_longer() {
    for (holder, reload_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let what = format!("holder {holder}, reload first {reload_first}");
        let mut fx = Rotation::new().await;
        let next = Secret::generate_x25519(None, None).unwrap();
        let k2 = format!("{}#key-2", fx.did);
        let k3 = format!("{}#key-3", fx.did);
        let staged = sealed_entry(&k3, "x25519", &private_of(&next), "staged", None);
        let v1 = rotation_release(&fx, 1, vec![staged]).await;
        let _ = fx.pull(v1).await;
        let _ = fx.reload().await;
        assert!(fx.decrypts(&k2).await && fx.decrypts(&k3).await, "{what}");

        fx.publish(|doc, did| {
            for vm in doc["verificationMethod"].as_array_mut().unwrap() {
                if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-2")) {
                    vm["id"] = json!(format!("{did}#key-3"));
                    vm["publicKeyMultibase"] = json!(public_of(&next));
                }
            }
            doc["keyAgreement"] = json!([format!("{did}#key-3")]);
        })
        .await;
        if reload_first {
            let _ = fx.reload().await;
        }
        let hold = now_epoch() + 86_400;
        let mut entries = vec![
            sealed_entry(
                &format!("{}#key-0", fx.did),
                "ed25519",
                &private_of(&fx.signing),
                "active",
                None,
            ),
            sealed_entry(&k3, "x25519", &private_of(&next), "active", None),
        ];
        if holder {
            let old = private_of(&fx.new_ka);
            entries.push(sealed_entry(&k2, "x25519", &old, "retiring", Some(hold)));
        }
        let outcome = fx.pull(release(&fx.did, 2, entries).await).await;
        assert!(
            matches!(
                outcome,
                PullOutcome::Installed { .. } | PullOutcome::NothingNew
            ),
            "{what}: {outcome:?}"
        );
        let _ = fx.reload().await;

        let old = public_of(&fx.new_ka);
        assert!(!fx.remembered().await.contains(&old), "{what}");
        assert!(fx.decrypts(&k2).await, "{what}: in its hold");
        let stored = fx.secret_store.snapshot();
        assert_eq!(stored.key_agreement_key, private_of(&next), "{what}");
        let filed: Vec<_> = stored
            .retired
            .iter()
            .filter(|r| {
                r.key_agreement_key == private_of(&fx.new_ka)
                    || r.operating_keys.iter().any(|k| k.kid == k2)
            })
            .map(|r| r.expires_at)
            .collect();
        // Once, with the VTA's hold, else its own grace period.
        if holder {
            assert_eq!(filed, [Some(hold)], "{what}");
        } else {
            let grace_ends = now_epoch() + 3600;
            assert!(
                matches!(filed[..], [Some(at)] if (grace_ends - 60..=grace_ends).contains(&at)),
                "{what}: {filed:?}"
            );
        }
        fx.restart().await;
        assert!(fx.decrypts(&k2).await, "{what}: after a restart too");

        // The retired entry ends: nothing else holds the key.
        let mut after = fx.secret_store.snapshot();
        after.retired.clear();
        fx.secret_store.replace(after);
        assert!(!fx.holds(&fx.new_ka), "{what}");
    }
}

/// An all-active release says nothing of staged keys, so the held ones stay
/// staged (a signing key too) though the release brings a new key; one the
/// document has taken up is not one of them.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_staged_key_stays_when_an_all_active_release_brings_a_new_key() {
    let fx = Hybrid::new().await;
    let all = fx.active();
    let kem = fx.kid("kem");
    let sign = Secret::generate_ml_dsa_65(Some(&fx.kid("op-next")), None);
    let agree = Secret::generate_x25519(None, None).unwrap();
    let mut first: Vec<Value> = all
        .iter()
        .filter(|e| e["keyId"] != kem.as_str())
        .cloned()
        .collect();
    for (frag, kind, key) in [("op-next", "mldsa65", &sign), ("ka-next", "x25519", &agree)] {
        first.push(sealed_entry(
            &fx.kid(frag),
            kind,
            &private_of(key),
            "staged",
            None,
        ));
    }
    let v1 = release(&fx.did, 1, first).await;
    let _ = sealed_pull_at(&fx.ctx(), v1, now_epoch()).await;
    let _ = fx.reload().await;
    let v2 = release(&fx.did, 2, all.clone()).await;
    let outcome = sealed_pull_at(&fx.ctx(), v2, now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    let held = fx.secret_store.snapshot();
    for frag in ["kem", "op-next", "ka-next"] {
        assert!(
            held.operating_keys.iter().any(|k| k.kid == fx.kid(frag)),
            "{frag} is held"
        );
    }
    assert!(held.retired.is_empty(), "nothing was filed as retired");
    let _ = fx.reload().await;
    assert!(fx.resolves(&fx.kid("ka-next")).await);
    assert!(
        !fx.resolves(&fx.kid("op-next")).await,
        "a staged key never signs"
    );
    let staged = staged_keys(&fx.store, &fx.did).await.unwrap();
    assert_eq!(staged.len(), 2);

    // Taken up by the document, it is staged no more.
    let mut document = own_document_of(&fx).await;
    let methods = document["verificationMethod"].as_array_mut().unwrap();
    methods.push(json!({ "id": fx.kid("ka-next") }));
    let kept = |document: &Value| {
        staged_still_held(
            &fx.identity,
            &held,
            document,
            &[],
            &staged,
            &RevokedSet::default(),
        )
        .len()
    };
    assert_eq!(kept(&document), 1);
}

#[cfg(feature = "store-fjall")]
async fn own_document_of(fx: &Hybrid) -> Value {
    identity::own_document_versioned(&fx.store, &fx.did, &fx.identity.did_resolver)
        .await
        .unwrap()
        .0
}

/// Asked with 2.0, and no answer in time: the context is still never asked
/// with 1.x again, since the record is made before the request goes out.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_2_0_request_that_times_out_still_ends_1_x() {
    struct AskedThenSilent;
    #[async_trait::async_trait]
    impl KeyFetcher for AskedThenSilent {
        async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String> {
            request.sealed.record().await?;
            std::future::pending().await
        }

        async fn context_did(&self, request: &FetchRequest) -> Result<Option<String>, String> {
            Ok(Some(request.expected_did.clone()))
        }
    }
    let fx = Rotation::new().await;
    let pull = KeyPull::new(&impatient(), &vta(), Arc::new(AskedThenSilent)).unwrap();
    let outcome = pull.tick_at(&fx.ctx(), now_epoch()).await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    assert!(pull.sealed_seen(&fx.store).await.unwrap());

    let only_1_0 = Scripted::serving(&[TASK], Vec::new());
    let outcome = booting(only_1_0.clone())
        .tick_at(&fx.ctx(), now_epoch())
        .await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("never asked with 1.x")),
        "{outcome:?}"
    );
    assert_eq!(only_1_0.calls(), 0);
}

/// A record nobody makes, because the pull gave up, asks nothing.
#[tokio::test]
async fn a_2_0_request_that_cannot_be_recorded_is_not_sent() {
    let (notice, asking) = SealedNotice::channel();
    drop(asking);
    assert!(notice.record().await.is_err());

    let (notice, mut asking) = SealedNotice::channel();
    let (answer, ()) = tokio::join!(notice.record(), async {
        let reply = asking.recv().await.unwrap();
        reply.send(Err("disk full".into())).unwrap();
    });
    assert!(answer.unwrap_err().contains("disk full"));
}

/// As [`a_2_0_request_that_cannot_be_recorded_is_not_sent`], on a store that
/// takes the record and cannot persist it: the next attempt finds the row and
/// must not take it for a record a restart keeps.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_2_0_request_is_not_sent_on_a_record_that_was_never_persisted() {
    let fx = Rotation::new().await;
    let failing = fx.store.failing_persist_after(0);
    for attempt in 0..2 {
        let release = rotation_release(&fx, 1, Vec::new()).await;
        let vta = Scripted::sealed(vec![Ok(release)]);
        let ctx = PullContext {
            store: &failing,
            ..fx.ctx()
        };
        let outcome = booting(vta.clone()).tick_at(&ctx, now_epoch()).await;
        assert!(
            matches!(outcome, PullOutcome::Failed { .. }),
            "attempt {attempt}: {outcome:?}"
        );
        assert_eq!(
            vta.sealed_calls.load(Ordering::SeqCst),
            0,
            "attempt {attempt}"
        );
    }
    // Persisted at last: asked.
    let release = rotation_release(&fx, 1, Vec::new()).await;
    let vta = Scripted::sealed(vec![Ok(release)]);
    let outcome = booting(vta.clone()).tick_at(&fx.ctx(), now_epoch()).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert_eq!(vta.sealed_calls.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "store-fjall")]
impl Rotation {
    /// One entry of a release: `key` under `fragment`.
    fn entry(&self, fragment: &str, key: &Secret, state: &str) -> Value {
        use affinidi_tdk::secrets_resolver::secrets::KeyType;
        let kind = match key.get_key_type() {
            KeyType::Ed25519 => "ed25519",
            KeyType::MlDsa44 => "mldsa44",
            KeyType::MlDsa65 => "mldsa65",
            KeyType::MlDsa87 => "mldsa87",
            _ => "x25519",
        };
        sealed_entry(
            &format!("{}#{fragment}", self.did),
            kind,
            &private_of(key),
            state,
            None,
        )
    }

    /// The document gives `#key-2`, the key-agreement key, the key `next`.
    async fn replace_key_agreement_in_place(&self, next: &Secret) {
        let public = public_of(next);
        self.publish(|doc, _| {
            for vm in doc["verificationMethod"].as_array_mut().unwrap() {
                if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-2")) {
                    vm["publicKeyMultibase"] = json!(public);
                }
            }
        })
        .await;
    }

    /// The document replaces `#key-2`, the key-agreement key, by `next` as
    /// `#key-3`.
    async fn replace_key_agreement(&self, next: &Secret) {
        let public = public_of(next);
        self.publish(|doc, did| {
            for vm in doc["verificationMethod"].as_array_mut().unwrap() {
                if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-2")) {
                    vm["id"] = json!(format!("{did}#key-3"));
                    vm["publicKeyMultibase"] = json!(public);
                }
            }
            doc["keyAgreement"] = json!([format!("{did}#key-3")]);
        })
        .await;
    }

    /// Following `#key-2`, installed from release 1.
    async fn following() -> Self {
        let fx = Self::new().await;
        let release = rotation_release(&fx, 1, Vec::new()).await;
        let outcome = fx.pull(release).await;
        assert!(
            matches!(outcome, PullOutcome::Installed { .. }),
            "{outcome:?}"
        );
        fx.reload().await;
        assert!(fx.signs());
        fx
    }

    /// Release 2: the signing key, `next` as the key-agreement key, and
    /// `more`; the replaced key is left out.
    async fn release_replacing(&self, next: &Secret, more: Vec<Value>) -> ContextSecretsRelease {
        let mut entries = vec![
            self.entry("key-0", &self.signing, "active"),
            self.entry("key-3", next, "active"),
        ];
        entries.extend(more);
        release(&self.did, 2, entries).await
    }
}

/// The document replaces the key-agreement key by one not held, and the
/// holder of record's next release brings it and leaves out the old one,
/// which is destroyed. Signing stops for that revoked key only until the
/// reload moves on to the new one: no restart is needed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn signing_resumes_once_the_revoked_key_belongs_to_a_replaced_generation() {
    for restarted in [false, true] {
        let mut fx = Rotation::following().await;
        let next = Secret::generate_x25519(None, None).unwrap();
        let staged = Secret::generate_x25519(None, None).unwrap();
        fx.replace_key_agreement(&next).await;
        let refused = fx.reload().await;
        assert!(
            matches!(refused, identity::ReloadOutcome::Refused { .. }),
            "{refused:?}"
        );
        if restarted {
            // Started with no key-agreement key at all, as after a revoked
            // one was deleted.
            let mut secrets = fx.secret_store.snapshot();
            secrets.key_agreement_key.clear();
            secrets.operating_keys = Default::default();
            fx.secret_store.set(&secrets).await.unwrap();
            fx.restart().await;
            assert!(fx.identity.key_agreement_missing());
        }

        let release = fx
            .release_replacing(&next, vec![fx.entry("key-4", &staged, "staged")])
            .await;
        let outcome = fx.pull(release).await;
        assert!(
            matches!(outcome, PullOutcome::Installed { .. }),
            "{outcome:?}"
        );
        let outcome = fx.reload().await;
        if !restarted {
            assert!(
                matches!(outcome, identity::ReloadOutcome::Rotated { .. }),
                "{outcome:?}"
            );
        }

        assert!(fx.signs(), "{:?}", fx.identity.signing_suspension());
        let signing_kid = format!("{}#key-0", fx.did);
        assert!(
            fx.decrypts(&signing_kid).await,
            "the signing key is back in the resolver the listener shares"
        );
        assert!(!fx.identity.key_agreement_missing());
        assert!(ServiceIdentity::healthy(Some(&fx.identity), true));
        assert!(fx.decrypts(&format!("{}#key-3", fx.did)).await);
        assert!(!fx.holds(&fx.new_ka), "the withdrawn key is destroyed");
        assert!(!fx.decrypts(&format!("{}#key-2", fx.did)).await);
        assert!(
            matches!(fx.reload().await, identity::ReloadOutcome::Unchanged),
            "and it stays so"
        );
        assert!(fx.signs());
    }
}

/// Moving on from the revoked key lifts nothing else: not while the document
/// advertises a key that is not held, and never a suspension made for another
/// reason, whichever came first.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn only_the_outgoing_keys_revocation_is_lifted() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Also {
        Halt,
        Unverified,
    }
    for (also, first) in [
        (Also::Halt, true),
        (Also::Halt, false),
        (Also::Unverified, true),
        (Also::Unverified, false),
    ] {
        let fx = Rotation::following().await;
        let next = Secret::generate_x25519(None, None).unwrap();
        let staged = Secret::generate_x25519(None, None).unwrap();
        let suspend = || async {
            match also {
                Also::Halt => fx.identity.suspend_for_halt(&["signing"]).await,
                Also::Unverified => fx.identity.suspend_for_unverified(&["signing"]).await,
            }
        };
        fx.replace_key_agreement(&next).await;
        fx.reload().await;
        if first {
            suspend().await;
        }
        let release = fx
            .release_replacing(&next, vec![fx.entry("key-4", &staged, "staged")])
            .await;
        fx.pull(release).await;
        if !first {
            suspend().await;
        }
        let outcome = fx.reload().await;
        assert!(
            matches!(outcome, identity::ReloadOutcome::Rotated { .. }),
            "{outcome:?}"
        );
        assert!(
            fx.identity.suspended_for_revocation() && !fx.signs(),
            "{also:?}, first: {first}"
        );
    }
}

/// A document that stops listing the signing key while a revocation already
/// suspends signing is remembered beside it: moving on from the revoked key
/// does not make the service sign with a key a newer document retired, though
/// an older one that lists it is put back.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_document_cause_beside_a_revocation_outlasts_it() {
    let fx = Rotation::following().await;
    let next = Secret::generate_x25519(None, None).unwrap();
    let staged = Secret::generate_x25519(None, None).unwrap();
    fx.replace_key_agreement(&next).await;
    fx.reload().await;
    let mnemonic = identity::mnemonic_from_did(&fx.did).unwrap();
    let key = crate::did_ops::content_log_key(&mnemonic);
    let dids = fx.store.keyspace(crate::server::store::KS_DIDS).unwrap();
    let listing_it = dids.get_raw(key.clone()).await.unwrap().unwrap();
    let release = fx
        .release_replacing(&next, vec![fx.entry("key-4", &staged, "staged")])
        .await;
    fx.pull(release).await;
    fx.identity.suspend_for_revocation(&["key agreement"]).await;

    let other = public_of(&Secret::generate_ed25519(None, None));
    fx.publish(|doc, did| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-0")) {
                vm["id"] = json!(format!("{did}#key-7"));
                vm["publicKeyMultibase"] = json!(other);
            }
        }
        for role in ["authentication", "assertionMethod"] {
            doc[role] = json!([format!("{did}#key-7")]);
        }
    })
    .await;
    fx.reload().await;
    assert!(!fx.signs(), "the newer document retired the key");

    dids.insert_raw(key, listing_it).await.unwrap();
    fx.reload().await;
    assert!(!fx.signs(), "an older document does not bring it back");
}

/// While the document advertises a further key that is not held, the revoked
/// one's suspension stays; the reload that finds every key held lifts it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_suspension_stays_while_an_advertised_key_is_missing() {
    let fx = Rotation::following().await;
    let next = Secret::generate_x25519(None, None).unwrap();
    let tsp = Secret::generate_x25519(None, None).unwrap();
    fx.replace_key_agreement(&next).await;
    let tsp_public = public_of(&tsp);
    fx.publish(|doc, did| {
        let kid = format!("{did}#key-9");
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": kid, "type": "Multikey", "controller": did, "publicKeyMultibase": tsp_public,
            }));
        doc["keyAgreement"].as_array_mut().unwrap().push(json!(kid));
        doc["service"] = json!([{
            "id": format!("{did}#tsp"), "type": "TSPTransport", "encryptionKey": kid,
            "serviceEndpoint": "https://example.com/tsp",
        }]);
    })
    .await;
    fx.reload().await;

    let staged = Secret::generate_x25519(None, None).unwrap();
    let staged = || fx.entry("key-4", &staged, "staged");
    let release = fx.release_replacing(&next, vec![staged()]).await;
    let outcome = fx.pull(release).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    fx.reload().await;
    assert!(!fx.identity.coverage_gaps().is_empty());
    assert!(!fx.signs(), "the document still advertises #key-9");

    let release = fx
        .release_replacing(&next, vec![staged(), fx.entry("key-9", &tsp, "active")])
        .await;
    let outcome = fx.pull(release).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    fx.reload().await;
    assert!(fx.identity.coverage_gaps().is_empty());
    assert!(fx.signs(), "{:?}", fx.identity.signing_suspension());
}

/// A crash in the reload that takes up a staged key, after the secret store
/// was written and before the new generation was: the replaced key still
/// decrypts after the restart, until its grace period ends.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_crash_between_the_reload_writes_keeps_the_replaced_keys_grace_period() {
    let mut fx = Rotation::new().await;
    let next = Secret::generate_x25519(None, None).unwrap();
    let staged = vec![fx.entry("key-3", &next, "staged")];
    let release = rotation_release(&fx, 1, staged).await;
    fx.pull(release).await;
    fx.reload().await;

    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    let rows = || ks.prefix_iter_raw(b"identity:".to_vec());
    let before = rows().await.unwrap();
    fx.replace_key_agreement(&next).await;
    let started = now_epoch();
    let outcome = fx.reload().await;
    assert!(
        matches!(outcome, identity::ReloadOutcome::Rotated { .. }),
        "{outcome:?}"
    );
    // The crash: the service's own store as it was before the reload.
    for (key, _) in rows().await.unwrap() {
        ks.remove(key).await.unwrap();
    }
    for (key, value) in before {
        ks.insert_raw(key, value).await.unwrap();
    }

    let old_kid = format!("{}#key-2", fx.did);
    fx.restart().await;
    assert!(fx.decrypts(&old_kid).await, "within its grace period");
    assert!(fx.decrypts(&format!("{}#key-3", fx.did)).await);
    let entry = fx
        .secret_store
        .snapshot()
        .retired
        .iter()
        .find(|r| r.ka_kid == old_kid)
        .and_then(|r| r.expires_at)
        .expect("filed with its own expiry");
    assert!((started + 3600..=now_epoch() + 3600).contains(&entry));

    // Past it: gone after a start, whatever the store still holds.
    let mut secrets = fx.secret_store.snapshot();
    for retired in &mut secrets.retired {
        retired.expires_at = Some(now_epoch() - 1);
    }
    fx.secret_store.set(&secrets).await.unwrap();
    fx.restart().await;
    assert!(!fx.decrypts(&old_kid).await);
}

// -- the loop every service runs --------------------------------------------

/// A service whose messaging is not up.
#[cfg(feature = "store-fjall")]
#[derive(Clone)]
struct Service {
    fx: Arc<Rotation>,
    config: Arc<crate::server::config::IdentityConfig>,
    reloads: Arc<AtomicUsize>,
    /// How many more times opening the secret store panics.
    panics: Arc<AtomicUsize>,
}

#[cfg(feature = "store-fjall")]
impl Service {
    async fn new() -> Self {
        Self {
            fx: Arc::new(Rotation::new().await),
            config: Arc::default(),
            reloads: Arc::default(),
            panics: Arc::default(),
        }
    }

    /// Run the loop. Dropping the sender, or sending, stops it.
    fn start(
        &self,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let run = tokio::spawn(crate::server::key_pull_loop::run(self.clone(), stopped));
        (stop, run)
    }
}

#[cfg(feature = "store-fjall")]
#[async_trait::async_trait]
impl crate::server::own_mediator::MessagingHost for Service {
    const LISTENER_ID: &'static str = "test";

    fn identity(&self) -> Option<&Arc<ServiceIdentity>> {
        Some(&self.fx.identity)
    }
    fn store(&self) -> &Store {
        &self.fx.store
    }
    fn messaging(&self) -> Option<&affinidi_messaging_didcomm_service::DIDCommService> {
        None
    }
    async fn start_service(
        &self,
        _listeners: Vec<affinidi_messaging_didcomm_service::ListenerConfig>,
        _shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<affinidi_messaging_didcomm_service::DIDCommService, AppError> {
        Err(AppError::Internal("no messaging in this test".into()))
    }
}

#[cfg(feature = "store-fjall")]
#[async_trait::async_trait]
impl crate::server::key_pull_loop::KeyPullHost for Service {
    fn identity_config(&self) -> &crate::server::config::IdentityConfig {
        &self.config
    }
    fn server_did(&self) -> Option<&str> {
        Some(&self.fx.did)
    }
    fn open_secret_store(&self) -> Result<Box<dyn SecretStore>, AppError> {
        let panics = self.panics.load(Ordering::SeqCst);
        if panics > 0 {
            self.panics.store(panics - 1, Ordering::SeqCst);
            panic!("the store panics");
        }
        Ok(Box::new(self.fx.secret_store.clone()))
    }
    async fn reload_identity(&self) -> Result<(), AppError> {
        self.reloads.fetch_add(1, Ordering::SeqCst);
        self.fx.reload().await;
        Ok(())
    }
}

/// The loop fetches at once, installs, and reloads the service onto the key
/// its document lists, without waiting for the reload interval.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_loop_installs_the_fetched_keys_and_reloads() {
    let service = Service::new().await;
    let fx = &service.fx;
    fx.wanting(Scripted::document(fx.bundle().await)).await;
    let (stop, run) = service.start();
    let new_kid = format!("{}#key-2", fx.did);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !fx.decrypts(&new_kid).await {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the rotated key is taken up");
    assert_eq!(service.reloads.load(Ordering::SeqCst), 1);
    stop.send(true).unwrap();
    run.await.unwrap();
}

/// A loop that panics starts again and does its work; it stops when asked to,
/// also while it waits to start again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_loop_starts_again_after_a_panic() {
    let service = Service::new().await;
    let fx = &service.fx;
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    assert!(
        crate::server::key_pull_loop::spawn(&service, stopped).is_none(),
        "no key pull configured"
    );
    fx.wanting(Scripted::document(fx.bundle().await)).await;
    service.panics.store(1, Ordering::SeqCst);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let run = crate::server::key_pull_loop::spawn(&service, stopped).expect("configured");
    let new_kid = format!("{}#key-2", fx.did);
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while !fx.decrypts(&new_kid).await {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the rotated key is taken up after the panic");
    stop.send(true).unwrap();
    run.await.unwrap();

    service.panics.store(usize::MAX, Ordering::SeqCst);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let run = crate::server::key_pull_loop::spawn(&service, stopped).expect("configured");
    while service.panics.load(Ordering::SeqCst) == usize::MAX {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    stop.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), run)
        .await
        .expect("stopped")
        .unwrap();
}

/// A VTA that does not answer does not hold a shutdown up.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_loop_stops_with_a_fetch_in_flight() {
    let service = Service::new().await;
    let pull = KeyPull::new(&config(3), &vta(), Arc::new(Silent)).unwrap();
    service.fx.identity.attach_key_pull(pull.clone());
    let (stop, run) = service.start();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while pull.try_begin().is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the first tick starts at once");
    stop.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), run)
        .await
        .expect("stopped without waiting for the VTA")
        .unwrap();
}

/// Keys withdrawn while messaging is still starting: its listener may yet
/// come up, so the loop goes on looking for one to stop.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_withdrawal_before_messaging_is_up_still_stops_the_listener_later() {
    let service = Service::new().await;
    let fx = &service.fx;
    let pull = fx
        .wanting(Scripted::document(refusal(WITHDRAWN_CODE).await))
        .await;
    crate::server::key_pull_loop::pull_keys(&service).await;
    assert!(fx.identity.withdrawn());
    assert_eq!(service.reloads.load(Ordering::SeqCst), 0);
    assert!(pull.listener_needs_stopping(&fx.identity));
}

#[cfg(feature = "store-fjall")]
#[path = "key_change_tests.rs"]
mod key_change;
