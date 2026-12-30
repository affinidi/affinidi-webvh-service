//! A running control plane follows its own DID document with no restart: a new
//! mediator, and transports it starts to list.
//!
//! Real parts: the control plane's `AppState`, its identity loaded from its
//! own did:webvh log in its store, its messaging service, its reload
//! (`identity_rotation::reload_now`), and two spawned mediators. A peer is an
//! [`AdminClient`] on one of the mediators whose resolver holds the document
//! version the test gives it, as a peer with a cached copy does.
//!
//! The one stand-in: the service DID's public address is not served, so a task
//! keeps its current document in the service's own resolver, where a real
//! service would fetch it.

use std::sync::Arc;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_messaging_didcomm_service::ListenerState;
use affinidi_messaging_test_mediator::{TestMediator, TestMediatorHandle};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use did_hosting_common::did_ops::content_log_key;
use did_hosting_common::server::acl::{AclEntry, Role, store_acl_entry};
use did_hosting_common::server::config::{FeaturesConfig, SecretsConfig, StoreConfig};
use did_hosting_common::server::domain::DomainScope;
use did_hosting_common::server::identity::{ServiceIdentity, load_identity};
use did_hosting_common::server::key_pull::KeyPull;
use did_hosting_common::server::key_pull_loop;
use did_hosting_common::server::own_mediator;
use did_hosting_common::server::proven_document;
use did_hosting_common::server::secret_store::{SecretBackend, ServerSecrets};
use did_hosting_common::server::store::Store;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use did_hosting_common::tasks::did_management::domain;
use did_hosting_control::server::AppState;
use didwebvh_rs::log_entry::LogEntryMethods;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use trust_tasks_rs::Payload;

#[path = "support/mod.rs"]
mod support;
use support::{AdminClient, Via, ok, wait_until};

const HOST: &str = "service.example";
const MNEMONIC: &str = "node";
const CONNECT: Duration = Duration::from_secs(20);

/// The service's DID: its log, the keys it is signed with and the current
/// document.
struct OwnDid {
    log: didwebvh_rs::DIDWebVHState,
    signing: Secret,
    ka: Secret,
    did: String,
    version: u64,
}

/// The messaging services a document lists, at `mediator`.
fn services(tsp: bool, mediator: &str) -> Value {
    let didcomm = json!({
        "id": "#didcomm", "type": "DIDCommMessaging",
        "serviceEndpoint": [{ "uri": mediator, "accept": ["didcomm/v2"], "routingKeys": [] }]
    });
    let tsp_service = json!({ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": mediator });
    if tsp {
        json!([tsp_service, didcomm])
    } else {
        json!([didcomm])
    }
}

/// `services` with ids under `did`.
fn under(did: &str, mut services: Value) -> Value {
    for service in services.as_array_mut().unwrap() {
        service["id"] = json!(format!("{did}{}", service["id"].as_str().unwrap()));
    }
    services
}

impl OwnDid {
    async fn new(services: Value) -> Self {
        let signing = Secret::generate_ed25519(None, None);
        let ka = Secret::generate_x25519(None, None).expect("x25519");
        let mut own = Self {
            log: didwebvh_rs::DIDWebVHState::default(),
            signing,
            ka,
            did: String::new(),
            version: 0,
        };
        let id = format!("did:webvh:{{SCID}}:{HOST}:{MNEMONIC}");
        let key = |fragment: &str, secret: &Secret| {
            json!({
                "id": format!("{id}#{fragment}"), "type": "Multikey", "controller": id,
                "publicKeyMultibase": secret.get_public_keymultibase().unwrap()
            })
        };
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": id,
            "verificationMethod": [key("key-0", &own.signing), key("key-1", &own.ka)],
            "authentication": [format!("{id}#key-0")],
            "assertionMethod": [format!("{id}#key-0")],
            "keyAgreement": [format!("{id}#key-1")],
            "service": under(&id, services),
        });
        own.append(document).await;
        own.did = own.document()["id"].as_str().unwrap().to_string();
        own
    }

    /// Publish a new version that lists `services` and is otherwise the same.
    async fn relist(&mut self, services: Value) {
        let mut document = self.document();
        document["service"] = under(&self.did, services);
        self.append(document).await;
    }

    async fn append(&mut self, document: Value) {
        let public = self.signing.get_public_keymultibase().unwrap();
        let mut signer = self.signing.clone();
        signer.id = format!("did:key:{public}#{public}");
        let params = didwebvh_rs::parameters::Parameters {
            update_keys: (self.version == 0).then(|| Arc::new(vec![public.into()])),
            ..Default::default()
        };
        // An hour ago and counting: each entry is later than the one before.
        let at = affinidi_time::now() - Duration::from_secs(3600 - 60 * self.version);
        self.log
            .create_log_entry(Some(at), &document, &params, &signer)
            .await
            .expect("log entry");
        self.version += 1;
    }

    fn document(&self) -> Value {
        let last = self.log.log_entries().last().expect("an entry");
        last.log_entry.get_state().clone()
    }

    /// [`Self::document`] as whichever document type the caller needs.
    fn parsed<D: serde::de::DeserializeOwned>(&self) -> D {
        serde_json::from_value(self.document()).expect("a DID document")
    }

    async fn store(&self, store: &Store) {
        let jsonl: String = self
            .log
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).unwrap() + "\n")
            .collect();
        store
            .keyspace(did_hosting_common::server::store::KS_DIDS)
            .unwrap()
            .insert_raw(content_log_key(MNEMONIC), jsonl.into_bytes())
            .await
            .unwrap();
    }
}

struct Service {
    own: OwnDid,
    state: AppState,
    seeded: Arc<std::sync::Mutex<Value>>,
    seeder: tokio::task::JoinHandle<()>,
    shutdown: CancellationToken,
    mediators: Vec<TestMediatorHandle>,
    config: did_hosting_control::config::AppConfig,
    _dir: tempfile::TempDir,
}

async fn mediator() -> TestMediatorHandle {
    TestMediator::builder()
        .local_direct_delivery(true, false)
        .spawn()
        .await
        .expect("spawn test mediator")
}

/// Keep the document in `seeded` in `identity`'s resolver, whatever evicts it.
fn seed(
    identity: &ServiceIdentity,
    seeded: Arc<std::sync::Mutex<Value>>,
) -> tokio::task::JoinHandle<()> {
    let (did, mut resolver) = (identity.did.clone(), identity.did_resolver.clone());
    tokio::spawn(async move {
        loop {
            let document = seeded.lock().unwrap().clone();
            let document = serde_json::from_value(document).expect("a DID document");
            resolver.add_did_document(&did, document).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
}

impl Service {
    /// Start a control plane whose document lists `services(tsp, mediator 0)`,
    /// with `pin` (an index) as its `mediator_did`.
    async fn start(tsp: bool, pin: Option<usize>, features: FeaturesConfig) -> Self {
        let mediators = vec![mediator().await, mediator().await];
        let own = OwnDid::new(services(tsp, mediators[0].did())).await;
        let dir = tempfile::tempdir().expect("temp dir");
        let store = StoreConfig {
            data_dir: dir.path().join("data"),
            ..StoreConfig::default()
        };
        let config = did_hosting_control::config::AppConfig {
            features,
            server_did: Some(own.did.clone()),
            mediator_did: pin.map(|i| mediators[i].did().to_string()),
            public_url: Some(format!("https://{HOST}")),
            did_hosting_url: Some(format!("https://{HOST}")),
            server: Default::default(),
            log: Default::default(),
            store,
            fjall: Default::default(),
            auth: Default::default(),
            secrets: SecretsConfig {
                backend: Some(SecretBackend::Plaintext),
                confirm_plaintext: true,
                ..SecretsConfig::default()
            },
            vta: Default::default(),
            registry: Default::default(),
            trust_tasks: Default::default(),
            hosting: Default::default(),
            identity: Default::default(),
            replay: Default::default(),
            geoip: Default::default(),
            stats_flush: Default::default(),
            stats: Default::default(),
            config_path: dir.path().join("config.toml"),
        };
        for m in &mediators {
            m.seed_did_document(&own.did, own.parsed()).await;
            m.register_local_did(&own.did).await.expect("register");
        }
        let store = Store::open(&config.store).await.expect("open store");
        own.store(&store).await;
        let secrets = did_hosting_control::secret_store::create_secret_store(&config).unwrap();
        let multibase = |s: &Secret| s.get_private_keymultibase().unwrap();
        secrets
            .set(&ServerSecrets {
                signing_key: multibase(&own.signing),
                key_agreement_key: multibase(&own.ka),
                jwt_signing_key: multibase(&Secret::generate_ed25519(None, None)),
                vta_credential: None,
                retired: Vec::new(),
                operating_keys: Default::default(),
            })
            .await
            .unwrap();
        let seeded = Arc::new(std::sync::Mutex::new(own.document()));
        let shutdown = CancellationToken::new();
        let (state, seeder) = Self::run(&config, store, &seeded, &shutdown).await;
        Self {
            own,
            state,
            seeded,
            seeder,
            shutdown,
            mediators,
            config,
            _dir: dir,
        }
    }

    /// The control plane's own start-up, as far as messaging goes.
    async fn run(
        config: &did_hosting_control::config::AppConfig,
        store: Store,
        seeded: &Arc<std::sync::Mutex<Value>>,
        shutdown: &CancellationToken,
    ) -> (AppState, tokio::task::JoinHandle<()>) {
        let secrets = did_hosting_control::secret_store::create_secret_store(config)
            .unwrap()
            .get()
            .await
            .unwrap()
            .expect("secrets");
        let identity = load_identity(
            config.server_did.as_deref(),
            config.mediator_did.as_deref(),
            &config.features,
            &secrets,
            &store,
        )
        .await
        .expect("identity");
        let seeder = seed(&identity, seeded.clone());
        let mut state = AppState::build(
            config.clone(),
            store,
            None,
            Some(identity),
            Default::default(),
        )
        .await
        .expect("state");
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        state.trust_tasks_verifier =
            Some(Arc::new(TransportBoundVerifier::with_did_cache(resolver)));
        state.webauthn = None;
        let service = did_hosting_control::server::start_didcomm_service(&state, shutdown.clone())
            .await
            .expect("start messaging")
            .expect("a messaging service");
        state.didcomm_service.set(service).ok();
        own_mediator::follow(&state).await.expect("follow");
        (state, seeder)
    }

    fn identity(&self) -> &ServiceIdentity {
        self.state.identity.as_ref().unwrap()
    }

    fn mediator_in_use(&self) -> String {
        self.identity()
            .own_messaging()
            .connected()
            .expect("connected")
    }

    async fn connected(&self) {
        self.state
            .didcomm_service
            .get()
            .unwrap()
            .wait_connected("control", CONNECT)
            .await
            .expect("the main listener connects");
    }

    /// Publish a document that lists `services` and let the running service
    /// notice, as its publish hook or its timer does.
    async fn publish(&mut self, services: Value) {
        self.own.relist(services).await;
        self.reload().await;
    }

    async fn reload(&mut self) {
        self.own.store(&self.state.store).await;
        *self.seeded.lock().unwrap() = self.own.document();
        // A mediator the document does not list still has the old one cached:
        // with the new one it would relay to the new mediator, not queue.
        let listed = self.own.document().to_string();
        for m in self.mediators.iter().filter(|m| listed.contains(m.did())) {
            m.seed_did_document(&self.own.did, self.own.parsed()).await;
        }
        did_hosting_control::identity_rotation::reload_now(&self.state)
            .await
            .expect("reload");
    }

    /// Publish a document with a new key-agreement key, whose id is returned.
    async fn rotate_key_agreement(&mut self) -> String {
        // "Connected" is said once the request for live delivery is written,
        // not once the mediator has acted on it. That request is sealed with
        // the key this replaces, and a mediator that has the new document by
        // then refuses it and pushes nothing on this connection. An answer
        // shows that it was acted on.
        let peer = self.peer(0).await;
        self.answers(&peer, Via::Didcomm).await;

        let new = Secret::generate_x25519(None, None).unwrap();
        let store = did_hosting_control::secret_store::create_secret_store(&self.config).unwrap();
        let mut secrets = store.get().await.unwrap().unwrap();
        secrets.key_agreement_key = new.get_private_keymultibase().unwrap();
        store.set(&secrets).await.unwrap();
        let mut document = self.own.document();
        let id = format!("{}#key-2", self.own.did);
        document["verificationMethod"][1]["id"] = json!(id);
        document["verificationMethod"][1]["publicKeyMultibase"] =
            json!(new.get_public_keymultibase().unwrap());
        document["keyAgreement"] = json!([id]);
        self.own.append(document).await;
        self.reload().await;

        id
    }

    /// Stop the process and start it again on the same store.
    async fn restart(&mut self) {
        self.shutdown.cancel();
        let messaging = self.state.didcomm_service.get().unwrap();
        messaging.shutdown().await;
        own_mediator::stop_drains(&self.state).await;
        self.seeder.abort();
        // The same open store: fjall holds one handle per process.
        let store = self.state.store.clone();
        self.shutdown = CancellationToken::new();
        let (state, seeder) = Self::run(&self.config, store, &self.seeded, &self.shutdown).await;
        (self.state, self.seeder) = (state, seeder);
        self.connected().await;
    }

    /// A peer on mediator `at` that knows the service's document as it is now.
    async fn peer(&self, at: usize) -> AdminClient {
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let peer = AdminClient::start(&self.mediators[at], resolver).await;
        peer.messaging_resolver
            .clone()
            .add_did_document(&self.own.did, self.own.parsed())
            .await;
        store_acl_entry(
            &self.state.acl_ks,
            &AclEntry {
                did: peer.did.clone(),
                role: Role::Admin,
                label: None,
                created_at: 1,
                max_total_size: None,
                max_did_count: None,
                domains: DomainScope::All,
            },
        )
        .await
        .unwrap();
        peer
    }

    /// `peer` asks the service something over `via` and gets its answer.
    async fn answers(&self, peer: &AdminClient, via: Via) {
        let uri = domain::list::v0_1::Payload::TYPE_URI;
        let reply = peer.call(via, &self.own.did, "", uri, json!({})).await;
        ok(&reply, uri);
    }

    async fn drained(&self) -> Vec<String> {
        let drains = self.identity().own_messaging().drains();
        drains.into_iter().map(|d| d.mediator_did).collect()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.state.didcomm_service.get().unwrap().shutdown().await;
        own_mediator::stop_drains(&self.state).await;
        self.seeder.abort();
        for m in self.mediators {
            m.shutdown();
        }
    }
}

/// The document names a new mediator: the service moves there with no restart,
/// a peer holding the old document is still answered at the old one, before
/// and after a restart, and a peer with the new document at the new one.
#[tokio::test]
async fn a_new_mediator_in_the_document_is_followed_and_the_old_one_drained() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let (a, b) = (
        service.mediators[0].did().to_string(),
        service.mediators[1].did().to_string(),
    );
    assert_eq!(service.mediator_in_use(), a);
    let stale = service.peer(0).await;
    for via in [Via::Tsp, Via::Didcomm] {
        service.answers(&stale, via).await;
    }

    service.publish(services(true, &b)).await;
    service.connected().await;
    assert_eq!(service.mediator_in_use(), b);
    assert_eq!(service.drained().await, std::slice::from_ref(&a));
    let fresh = service.peer(1).await;
    for via in [Via::Tsp, Via::Didcomm] {
        service.answers(&fresh, via).await;
        service.answers(&stale, via).await;
    }

    service.restart().await;
    assert_eq!(service.mediator_in_use(), b, "remembered");
    assert_eq!(
        service.drained().await,
        std::slice::from_ref(&a),
        "and still drained"
    );
    service.answers(&stale, Via::Tsp).await;
    service.answers(&fresh, Via::Didcomm).await;

    // And back: the old mediator's drain gives way to the main listener.
    service.publish(services(true, &a)).await;
    service.connected().await;
    assert_eq!(service.mediator_in_use(), a);
    assert_eq!(service.drained().await, [b]);
    service.answers(&stale, Via::Tsp).await;
    service.answers(&fresh, Via::Tsp).await;
    service.stop().await;
}

/// A mediator that cannot be reached changes nothing but health; the next
/// document that names a working one is followed.
#[tokio::test]
async fn an_unreachable_mediator_leaves_the_service_where_it_is() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let a = service.mediator_in_use();
    let peer = service.peer(0).await;
    // A mediator that stopped: its DID resolves and nothing answers there.
    let gone = mediator().await;
    let gone_did = gone.did().to_string();
    gone.shutdown();

    service.publish(services(true, &gone_did)).await;
    assert_eq!(service.mediator_in_use(), a);
    assert_eq!(service.drained().await, Vec::<String>::new());
    let warnings = || ServiceIdentity::health_warnings(service.state.identity.as_deref());
    assert_eq!(warnings(), ["mediatorUnreachable"]);
    service.answers(&peer, Via::Tsp).await;

    let b = service.mediators[1].did().to_string();
    service.publish(services(true, &b)).await;
    service.connected().await;
    assert_eq!(service.mediator_in_use(), b);
    let warnings = ServiceIdentity::health_warnings(service.state.identity.as_deref());
    assert!(warnings.is_empty(), "{warnings:?}");
    service.stop().await;
}

/// `mediator_did` in the config pins the mediator: the document does not move
/// the service, and health says that they disagree.
#[tokio::test]
async fn a_pinned_mediator_wins_and_health_says_so() {
    let mut service = Service::start(true, Some(0), FeaturesConfig::default()).await;
    service.connected().await;
    let (a, b) = (service.mediator_in_use(), service.mediators[1].did());
    let listed = services(true, b);
    service.publish(listed).await;
    assert_eq!(service.mediator_in_use(), a);
    assert_eq!(
        ServiceIdentity::health_warnings(service.state.identity.as_deref()),
        ["mediatorPinned"]
    );
    service.publish(services(true, &a)).await;
    let warnings = ServiceIdentity::health_warnings(service.state.identity.as_deref());
    assert!(warnings.is_empty(), "{warnings:?}");
    service.stop().await;
}

/// A service that knows no mediator starts, and is reachable once its document
/// lists one.
#[tokio::test]
async fn the_first_mediator_is_taken_up_with_no_restart() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    // As a node whose document listed none when it started.
    service.own.relist(json!([])).await;
    service.own.store(&service.state.store).await;
    let identity = service.state.store.keyspace("identity").unwrap();
    for (key, _) in identity.prefix_iter_raw(Vec::new()).await.unwrap() {
        identity.remove(key).await.unwrap();
    }
    service.shutdown.cancel();
    service
        .state
        .didcomm_service
        .get()
        .unwrap()
        .shutdown()
        .await;
    service.seeder.abort();
    let store = service.state.store.clone();
    service.shutdown = CancellationToken::new();
    let (state, seeder) =
        Service::run(&service.config, store, &service.seeded, &service.shutdown).await;
    (service.state, service.seeder) = (state, seeder);
    assert_eq!(service.identity().own_messaging().connected(), None);

    let a = service.mediators[0].did().to_string();
    service.publish(services(true, &a)).await;
    service.connected().await;
    let peer = service.peer(0).await;
    service.answers(&peer, Via::Tsp).await;
    service.stop().await;
}

/// The document starts to list TSP. Not set in the config: served. `false`:
/// refused with an answer, health says why, and DIDComm goes on.
#[tokio::test]
async fn a_newly_listed_transport_is_served_or_refused_and_never_dropped() {
    for (setting, served) in [(None, true), (Some(false), false)] {
        let features = FeaturesConfig {
            tsp: setting,
            ..FeaturesConfig::default()
        };
        let mut service = Service::start(false, None, features).await;
        service.connected().await;
        assert!(!service.identity().protocols().tsp);
        let a = service.mediators[0].did().to_string();
        service.publish(services(true, &a)).await;
        service.connected().await;
        assert_eq!(service.identity().protocols().tsp, served);

        let peer = service.peer(0).await;
        if served {
            service.answers(&peer, Via::Tsp).await;
        } else {
            let uri = domain::list::v0_1::Payload::TYPE_URI;
            let reply = peer
                .call(Via::Tsp, &service.own.did, "", uri, json!({}))
                .await;
            assert_eq!(reply.payload["code"], "unavailable", "{:?}", reply.payload);
            assert_eq!(
                ServiceIdentity::health_warnings(service.state.identity.as_deref()),
                ["tspListedButOff"]
            );
        }
        service.answers(&peer, Via::Didcomm).await;
        service.stop().await;
    }
}

/// The document names a new key-agreement key: the running service decrypts
/// with it at once, and with the old one for eight days, as a peer may use a
/// cached document for a day and a mediator keep its message for seven.
#[tokio::test]
async fn a_superseded_key_decrypts_for_the_cache_time_and_the_mediators_expiry() {
    let mut service = Service::start(false, None, FeaturesConfig::default()).await;
    service.connected().await;
    let stale = service.peer(0).await;

    let id = service.rotate_key_agreement().await;
    let generations = service.identity().generations();
    assert_eq!(generations[0].ka_kid, id);
    let retired = &generations[1];
    assert_eq!(
        retired.expires_at.unwrap() - retired.retired_at.unwrap(),
        8 * 86_400
    );
    // Sealed to the old key. What the request did is checked, not its answer:
    // that is sealed from the new key, which the peer's messaging SDK does not
    // find in the document it has cached.
    let domain = "sealed-to-the-old-key.example";
    let create = stale.call(
        Via::Didcomm,
        &service.own.did,
        "",
        domain::create::v0_1::Payload::TYPE_URI,
        json!({ "name": domain, "setAsDefault": false }),
    );
    let created = wait_until(
        || async {
            let found =
                did_hosting_common::server::domain::get_domain(&service.state.store, domain);
            found.await.unwrap().is_some()
        },
        CONNECT,
        "the request sealed to the old key to be handled",
    );
    tokio::select! {
        reply = create => { ok(&reply, domain::create::v0_1::Payload::TYPE_URI); }
        () = created => {}
    }
    let fresh = service.peer(0).await;
    service.answers(&fresh, Via::Didcomm).await;
    service.stop().await;
}

fn health(service: &Service) -> Vec<&'static str> {
    ServiceIdentity::health_warnings(service.state.identity.as_deref())
}

impl Service {
    /// Read the service's document from the network from now on, as a service
    /// does whose DID is hosted elsewhere (a witness, a watcher, an edge).
    async fn host_elsewhere(&self) {
        let dids = did_hosting_common::server::store::KS_DIDS;
        let dids = self.state.store.keyspace(dids).unwrap();
        dids.remove(content_log_key(MNEMONIC)).await.unwrap();
    }

    /// Whoever serves the DID's log answers with `document` at `version`.
    async fn network_serves(&self, document: &Value, version: u64) {
        proven_document::pin_for_tests(&self.own.did, document.clone(), version);
        *self.seeded.lock().unwrap() = document.clone();
        // Until the resolver answers with it too.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    async fn reload_from_network(&self) {
        did_hosting_control::identity_rotation::reload_now(&self.state)
            .await
            .expect("reload");
    }
}

/// Whoever controls the web host a DID is published on can serve an older
/// document, or one it wrote itself where nothing proves otherwise. Neither
/// moves the service, running or at start-up.
#[tokio::test]
async fn an_older_or_unproven_document_never_moves_the_service() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let (a, b) = (
        service.mediators[0].did().to_string(),
        service.mediators[1].did().to_string(),
    );
    let old = service.own.document();
    service.own.relist(services(true, &b)).await;
    let new = service.own.document();
    service.host_elsewhere().await;

    // The new document, but its history cannot be read: only a resolver's
    // word that it is current, which is not taken.
    *service.seeded.lock().unwrap() = new.clone();
    service.reload_from_network().await;
    assert_eq!(service.mediator_in_use(), a);
    assert!(health(&service).is_empty(), "{:?}", health(&service));

    // Its history proves it: followed.
    service.network_serves(&new, 2).await;
    service.reload_from_network().await;
    service.connected().await;
    assert_eq!(service.mediator_in_use(), b);
    assert!(health(&service).is_empty(), "{:?}", health(&service));

    // The old one again, with a proof that it is the old one.
    service.network_serves(&old, 1).await;
    service.reload_from_network().await;
    assert_eq!(service.mediator_in_use(), b);
    assert_eq!(service.drained().await, std::slice::from_ref(&a));

    // And at start-up, where there is no session to compare with.
    service.restart().await;
    assert_eq!(service.mediator_in_use(), b);
    let recorded = service.identity().generations()[0].doc_version;
    assert_eq!(recorded, Some(2), "the highest seen is kept");
    service.stop().await;
}

/// The document changed while the service was down: it starts on the mediator
/// it had, and moves only once the new one has proved that it connects.
#[tokio::test]
async fn a_start_proves_the_new_mediator_too() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let a = service.mediator_in_use();
    let gone = mediator().await;
    let gone_did = gone.did().to_string();
    gone.shutdown();
    service.own.relist(services(true, &gone_did)).await;
    service.own.store(&service.state.store).await;
    service.restart().await;
    assert_eq!(service.mediator_in_use(), a);
    assert_eq!(health(&service), ["mediatorUnreachable"]);

    let b = service.mediators[1].did().to_string();
    service.own.relist(services(true, &b)).await;
    service.own.store(&service.state.store).await;
    let m = &service.mediators[1];
    m.seed_did_document(&service.own.did, service.own.parsed())
        .await;
    service.restart().await;
    assert_eq!(service.mediator_in_use(), b);
    assert_eq!(service.drained().await, [a]);
    service.stop().await;
}

/// `identity/retire/0.1` over messaging: the request is answered on the
/// listener that carried it, and the listener is still there afterwards.
#[tokio::test]
async fn retiring_a_generation_over_messaging_keeps_the_listener() {
    let mut service = Service::start(false, None, FeaturesConfig::default()).await;
    service.connected().await;
    service.rotate_key_agreement().await;
    service.connected().await;
    let old = service.identity().generations()[1].clone();
    let peer = service.peer(0).await;
    let uri = "https://trusttasks.org/spec/did-management/identity/retire/0.1";
    let retire = peer.call(
        Via::Didcomm,
        &service.own.did,
        "",
        uri,
        json!({ "generationId": old.id }),
    );
    let reply = tokio::time::timeout(Duration::from_secs(10), retire)
        .await
        .expect("answered, not waited out");
    ok(&reply, uri);
    assert_eq!(service.identity().generations().len(), 1);
    assert!(service.identity().secret(&old.ka_kid).is_none());
    service.connected().await;
    service.answers(&peer, Via::Didcomm).await;
    service.stop().await;
}

/// Once the VTA has withdrawn the keys, the next tick of the key pull takes
/// the main listener down, and no reload or mediator check puts it back.
#[tokio::test]
async fn a_withdrawal_stops_the_listener_for_good() {
    let mut service = Service::start(false, None, FeaturesConfig::default()).await;
    service.connected().await;
    let vta = did_hosting_common::server::config::VtaConfig {
        did: Some("did:web:vta.example".into()),
        context_id: Some("node".into()),
        ..Default::default()
    };
    let pull = KeyPull::for_vta(&Default::default(), &vta).expect("configured");
    service.identity().attach_key_pull(pull.clone());
    let messaging = service.state.didcomm_service.get().unwrap().clone();

    service.identity().withdraw("withdrawn".into()).await;
    assert!(pull.listener_needs_stopping(service.identity()));
    assert!(!messaging.list_listeners().await.is_empty(), "still up");
    key_pull_loop::pull_keys(&service.state).await;
    assert!(messaging.list_listeners().await.is_empty());
    assert!(!pull.listener_needs_stopping(service.identity()));

    service.reload().await;
    own_mediator::follow(&service.state).await.unwrap();
    assert!(messaging.list_listeners().await.is_empty());
    service.stop().await;
}

/// A main listener that is gone, for whatever reason and whatever is recorded
/// about it, is put back by the next reload; and a rebuild asked for by a
/// message that listener is handling runs to its end though the message's
/// handler is given up on.
#[tokio::test]
async fn a_missing_listener_is_put_back() {
    let mut service = Service::start(false, None, FeaturesConfig::default()).await;
    service.connected().await;
    let messaging = service.state.didcomm_service.get().unwrap().clone();
    messaging.remove_listener("control").await.unwrap();
    assert!(
        service.identity().own_messaging().connected().is_some(),
        "still recorded as connected"
    );
    service.reload().await;
    service.connected().await;

    let state = service.state.clone();
    let asked = tokio::spawn(async move { own_mediator::rebuild(&state).await });
    tokio::task::yield_now().await;
    asked.abort();
    let _ = asked.await;
    // Waits for the one started, if it was: both replace the same listener.
    own_mediator::rebuild(&service.state).await.unwrap();
    service.connected().await;
    let peer = service.peer(0).await;
    service.answers(&peer, Via::Didcomm).await;
    service.stop().await;
}

/// The mediator in use stops: health names it, and the peers of an old one
/// that is still drained are answered meanwhile.
#[tokio::test]
async fn a_mediator_that_dies_after_the_move_shows_in_health() {
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let stale = service.peer(0).await;
    let b = service.mediators[1].did().to_string();
    service.publish(services(true, &b)).await;
    service.connected().await;
    let now = did_hosting_common::server::auth::session::now_epoch();
    own_mediator::check_session(&service.state, now).await;
    assert!(health(&service).is_empty());

    service.mediators.pop().unwrap().shutdown();
    let messaging = service.state.didcomm_service.get().unwrap().clone();
    wait_until(
        || async {
            let listeners = messaging.list_listeners().await;
            listeners.iter().all(|l| l.state != ListenerState::Running)
        },
        CONNECT,
        "the listener to notice",
    )
    .await;
    own_mediator::check_session(&service.state, now).await;
    assert!(health(&service).is_empty(), "not for a moment's loss");
    own_mediator::check_session(&service.state, now + 61).await;
    assert_eq!(health(&service), ["mediatorDown"]);
    service.answers(&stale, Via::Tsp).await;
    service.stop().await;
}

/// The record of the mediators being drained cannot be read: nothing is
/// written over it, and it is used again once it can be.
#[tokio::test]
async fn drains_that_cannot_be_read_are_not_overwritten() {
    const DRAINS: &[u8] = b"identity:mediator-drains";
    let mut service = Service::start(true, None, FeaturesConfig::default()).await;
    service.connected().await;
    let (a, b) = (
        service.mediators[0].did().to_string(),
        service.mediators[1].did().to_string(),
    );
    service.publish(services(true, &b)).await;
    service.connected().await;
    let identity = service.state.store.keyspace("identity").unwrap();
    let recorded = identity.get_raw(DRAINS.to_vec()).await.unwrap().unwrap();
    let unreadable = b"not json".to_vec();
    identity
        .insert_raw(DRAINS.to_vec(), unreadable.clone())
        .await
        .unwrap();
    service.restart().await;
    // Moving back would record a drain.
    service.own.relist(services(true, &a)).await;
    service.own.store(&service.state.store).await;
    assert!(
        did_hosting_control::identity_rotation::reload_now(&service.state)
            .await
            .is_err()
    );
    let kept = identity.get_raw(DRAINS.to_vec()).await.unwrap();
    assert_eq!(kept, Some(unreadable));
    assert_eq!(service.mediator_in_use(), b);

    identity
        .insert_raw(DRAINS.to_vec(), recorded)
        .await
        .unwrap();
    service.reload().await;
    service.connected().await;
    assert_eq!(service.mediator_in_use(), a);
    assert_eq!(service.drained().await, [b]);
    service.stop().await;
}

/// A service that starts with a transport off that its own document lists says
/// so from the start, in health and by name, also when both are off.
#[tokio::test]
async fn a_transport_that_is_off_and_listed_shows_from_the_start() {
    for (didcomm, codes) in [
        (None, &["tspListedButOff"][..]),
        (Some(false), &["didcommListedButOff", "tspListedButOff"]),
    ] {
        let features = FeaturesConfig {
            didcomm,
            tsp: Some(false),
            ..FeaturesConfig::default()
        };
        let service = Service::start(true, None, features).await;
        assert_eq!(health(&service), codes);
        service.stop().await;
    }
}
