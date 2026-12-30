//! Distributed mode, end to end and in process: a control plane and a hosting
//! server (edge) wired together through each transport's real entry points.
//!
//! The control plane queues directives exactly as its admin paths do
//! (`server_push`), signs each one at delivery time exactly as the outbox
//! worker does (`outbox::signed_document`), and the document is handed to the
//! edge's TSP frame handler, DIDComm envelope handler or `POST
//! /api/trust-tasks`. The edge's signed reply goes back into the control
//! plane's entry point for the same transport, which settles the outbox entry.
//! Only the mediator hop is left out — both ends of it are the code under
//! test, and the frames that cross it are the ones built here.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use affinidi_data_integrity::DidKeyResolver;
use affinidi_messaging_didcomm::Message;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};

use did_hosting_common::did_ops::{DidRecord, content_log_key, did_key};
use did_hosting_common::didcomm_types::*;
use did_hosting_common::server::acl::{AclEntry, Role, store_acl_entry};
use did_hosting_common::server::config::StoreConfig;
use did_hosting_common::server::identity::ServiceIdentity;
use did_hosting_common::server::store::{KS_DIDS, Store};
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;

use crate::control_tasks::harness::{self, VIAS, Via};
use crate::server::AppState;

/// A control plane and one edge that trust each other.
struct Fleet {
    control: AppState,
    control_did: String,
    edge: did_hosting_server::server::AppState,
    edge_did: String,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn fleet() -> Fleet {
    let (control_did, control_key) = crate::signing::test_util::did_key_signer(&[90; 32]);
    let (edge_did, edge_key) = crate::signing::test_util::did_key_signer(&[92; 32]);

    // The control plane signs as a `did:key`, so the edge verifies it with no
    // resolution I/O.
    let (mut control, control_dir) = harness::state().await;
    let mut config = (*control.config).clone();
    config.server_did = Some(control_did.clone());
    control.config = Arc::new(config);
    control.identity = Some(
        ServiceIdentity::from_signing_secret(&control_did, control_key)
            .await
            .unwrap(),
    );
    // The edge is a registered Service, as `server/register` leaves it.
    store_acl_entry(
        &control.acl_ks,
        &AclEntry {
            did: edge_did.clone(),
            role: Role::Service,
            label: Some("edge".into()),
            created_at: 1,
            max_total_size: None,
            max_did_count: None,
            domains: did_hosting_common::server::domain::DomainScope::All,
        },
    )
    .await
    .unwrap();

    let (edge, edge_dir) = edge_state(&edge_did, edge_key, &control_did).await;
    Fleet {
        control,
        control_did,
        edge,
        edge_did,
        _dirs: (control_dir, edge_dir),
    }
}

async fn edge_state(
    edge_did: &str,
    edge_key: Secret,
    control_did: &str,
) -> (did_hosting_server::server::AppState, tempfile::TempDir) {
    use did_hosting_common::server::config::{
        AuthConfig, FeaturesConfig, LogConfig, SecretsConfig, ServerConfig, VtaConfig,
    };
    use did_hosting_server::config::{AppConfig, LimitsConfig, StatsConfig};

    let dir = tempfile::tempdir().unwrap();
    let store_config = StoreConfig {
        data_dir: PathBuf::from(dir.path()),
        ..StoreConfig::default()
    };
    let store = Store::open(&store_config).await.unwrap();
    let config = AppConfig {
        fjall: Default::default(),
        features: FeaturesConfig {
            tsp: Some(true),
            ..Default::default()
        },
        server_did: Some(edge_did.into()),
        mediator_did: None,
        public_url: Some("https://edge.example.com".into()),
        server: ServerConfig::default(),
        log: LogConfig::default(),
        store: store_config,
        auth: AuthConfig::default(),
        hosting: Default::default(),
        secrets: SecretsConfig::default(),
        limits: LimitsConfig::default(),
        replication: Default::default(),
        stats: StatsConfig::default(),
        control_did: Some(control_did.into()),
        vta: VtaConfig::default(),
        identity: Default::default(),
        replay: Default::default(),
        config_path: PathBuf::new(),
    };
    let state = did_hosting_server::server::AppState {
        store: store.clone(),
        dids_ks: store.keyspace(KS_DIDS).unwrap(),
        config: Arc::new(config),
        did_resolver: None,
        trust_tasks_verifier: Some(Arc::new(TransportBoundVerifier::with_resolver(Arc::new(
            DidKeyResolver,
        )))),
        secrets_resolver: None,
        identity: Some(
            ServiceIdentity::from_signing_secret(edge_did, edge_key)
                .await
                .unwrap(),
        ),
        didcomm_service: Arc::new(std::sync::OnceLock::new()),
        stats_collector: None,
        did_cache: Arc::new(did_hosting_server::cache::ContentCache::new(
            Duration::from_secs(60),
        )),
        gate_cache: None,
        trusted_proxy_cidrs: Arc::new(Vec::new()),
        replication: Arc::new(did_hosting_server::replication::ReplicationStatus::new(
            did_hosting_common::server::auth::session::now_epoch(),
        )),
        client_ips: Default::default(),
        trust_tasks_rate_limiter: Arc::new(
            did_hosting_common::server::rate_limit::IpRateLimiter::new(
                did_hosting_common::server::rate_limit::TRUST_TASKS_RATE_LIMIT_NAME,
                did_hosting_common::server::rate_limit::TRUST_TASKS_MAX_PER_WINDOW,
                did_hosting_common::server::rate_limit::TRUST_TASKS_WINDOW_SECS,
            ),
        ),
        sync_locks: Default::default(),
        replay_cache: Arc::new(did_hosting_common::server::replay::ReplayCache::new()),
    };
    (state, dir)
}

impl Fleet {
    async fn queued(&self) -> Vec<(String, Value)> {
        let rows = crate::outbox::list_pending_for_target(&self.control.store, &self.edge_did)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, e)| e)
            .collect::<Vec<_>>();
        let mut out = Vec::new();
        for e in rows {
            // What each row would be sent as now.
            if let Some(p) = crate::outbox::prepare(&self.control, &e).await.unwrap() {
                out.push((p.msg_type, p.body));
            }
        }
        out
    }

    /// The head of the edge's outbox.
    async fn head(&self) -> Option<(Vec<u8>, crate::outbox::OutboxEntry)> {
        crate::outbox::list_pending_for_target(&self.control.store, &self.edge_did)
            .await
            .unwrap()
            .into_iter()
            .next()
    }

    /// Deliver the head of the edge's outbox over `via` — signed at send time,
    /// recorded as awaiting its ack — and hand the edge's reply back to the
    /// control plane over the same transport. Returns the edge's reply.
    async fn pump(&self, via: Via) -> Value {
        let (key, entry) =
            crate::outbox::list_pending_for_target(&self.control.store, &self.edge_did)
                .await
                .unwrap()
                .into_iter()
                .next()
                .expect("an entry is queued");
        let signer =
            crate::signing::control_document_signer(&self.control, &self.control_did).unwrap();
        let prepared = crate::outbox::prepare(&self.control, &entry)
            .await
            .unwrap()
            .expect("something to send");
        let doc =
            crate::outbox::signed_document(&self.control_did, &self.edge_did, &prepared, &signer)
                .await
                .unwrap();
        crate::outbox::record_prepared_sent(
            &self.control.store,
            key,
            &prepared,
            &doc.id,
            doc.proof.as_ref().is_some_and(|p| p.is_set()),
        )
        .await
        .unwrap();
        let doc = serde_json::to_value(&doc).unwrap();

        let reply = self.to_edge(via, doc).await.expect("the edge answers");
        self.to_control(via, reply.clone()).await;
        reply
    }

    async fn to_edge(&self, via: Via, doc: Value) -> Option<Value> {
        match via {
            Via::Tsp => did_hosting_server::tsp::run_tsp_trust_task(
                &self.edge,
                &self.control_did,
                &serde_json::to_vec(&doc).unwrap(),
            )
            .await
            .unwrap()
            .map(|frame| serde_json::from_slice(&frame).unwrap()),
            Via::Didcomm => did_hosting_server::messaging::run_trust_tasks_envelope(
                &self.edge,
                Some(&self.control_did),
                &envelope(doc),
            )
            .await
            .map(|(_, body)| body),
            Via::Https => {
                use axum::response::IntoResponse;
                use http_body_util::BodyExt;
                let response = did_hosting_server::routes::trust_tasks::receive(
                    axum::extract::State(self.edge.clone()),
                    axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
                    axum::Extension(did_hosting_server::routes::trust_tasks::BodyLimit(
                        did_hosting_server::routes::TRUST_TASKS_BODY_LIMIT_BYTES,
                    )),
                    axum::http::HeaderMap::new(),
                    axum::body::Body::from(serde_json::to_vec(&doc).unwrap()),
                )
                .await
                .into_response();
                let ok = response.status().is_success();
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                ok.then(|| serde_json::from_slice(&bytes).unwrap())
            }
        }
    }

    /// The edge's reply, arriving at the control plane. Acknowledgements are
    /// terminal: nothing is answered.
    async fn to_control(&self, via: Via, reply: Value) {
        match via {
            Via::Tsp => {
                crate::tsp::run_tsp_trust_task(
                    &self.control,
                    &self.edge_did,
                    &serde_json::to_vec(&reply).unwrap(),
                )
                .await
                .unwrap();
            }
            Via::Didcomm => {
                crate::messaging::run_trust_tasks_envelope(
                    &self.control,
                    &self.edge_did,
                    &envelope(reply),
                )
                .await
                .unwrap();
            }
            Via::Https => {
                use axum::response::IntoResponse;
                let _ = crate::routes::trust_tasks::dispatch_trust_task(
                    None,
                    axum::extract::State(self.control.clone()),
                    None,
                    &axum::http::HeaderMap::new(),
                    axum::body::Bytes::from(serde_json::to_vec(&reply).unwrap()),
                )
                .await
                .into_response();
            }
        }
    }
}

fn envelope(doc: Value) -> Message {
    Message::build(
        uuid::Uuid::new_v4().to_string(),
        trust_tasks_didcomm::ENVELOPE_TYPE.to_string(),
        doc,
    )
    .finalize()
}

/// A one-entry `did.jsonl` on the edge's host, published at the control plane.
async fn publish(control: &AppState, mnemonic: &str) -> DidRecord {
    let secret = Secret::generate_ed25519(None, Some(&[7u8; 32]));
    let pk_mb = secret.get_public_keymultibase().unwrap();
    let mut signing = secret.clone();
    signing.id = format!("did:key:{pk_mb}#{pk_mb}");
    let doc = did_hosting_common::did::build_did_document(
        "edge.example.com",
        mnemonic,
        &pk_mb,
        &did_hosting_common::did::DidDocumentOptions::default(),
    );
    let params = didwebvh_rs::parameters::Parameters {
        update_keys: Some(Arc::new(vec![pk_mb.clone().into()])),
        ..Default::default()
    };
    let mut webvh = didwebvh_rs::DIDWebVHState::default();
    webvh
        .create_log_entry(
            Some(affinidi_time::now() - std::time::Duration::from_secs(3600)),
            &doc,
            &params,
            &signing,
        )
        .await
        .unwrap();
    let log = webvh
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let mut record = harness::seed_did(control, "did:key:owner", mnemonic).await;
    record.did_id = did_hosting_common::did_ops::extract_did_id(&log);
    record.version_count = 1;
    control
        .dids_ks
        .insert(did_key(mnemonic), &record)
        .await
        .unwrap();
    control
        .dids_ks
        .insert_raw(content_log_key(mnemonic), log.into_bytes())
        .await
        .unwrap();
    record
}

async fn queue_sync(fleet: &Fleet, record: &DidRecord) {
    let log = String::from_utf8(
        fleet
            .control
            .dids_ks
            .get_raw(content_log_key(&record.mnemonic))
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let body = crate::server_push::sync_update_body(record, log, None).unwrap();
    crate::outbox::enqueue(&fleet.control.store, &fleet.edge_did, MSG_SYNC_UPDATE, body)
        .await
        .unwrap();
}

/// The whole lifecycle, on each transport: a domain is replicated and
/// assigned, a DID is synced onto it, disabled, deleted, the domain unassigned
/// and purged — each directive applied on the edge, answered with a signed
/// `#response`, and settled in the control plane's outbox by that answer.
#[tokio::test]
async fn directives_replicate_and_settle_on_every_transport() {
    use did_hosting_common::server::{assignment, domain, pending_purge};

    for via in VIAS {
        let f = fleet().await;
        let entry = domain::DomainEntry {
            name: "edge.example.com".into(),
            label: None,
            scheme: domain::DomainUrlScheme::Https,
            status: domain::DomainStatus::Active,
            created_at: 1_700_000_000,
            default_domain: false,
            branding: None,
            witnesses: None,
            watchers: None,
            quota: None,
            well_known_enabled: false,
            disabled_at: None,
            purge_at: None,
        };

        did_hosting_common::server::domain::create_domain(&f.control.store, &entry)
            .await
            .unwrap();
        crate::server_push::send_domain_upsert(&f.control, &f.edge_did, &entry)
            .await
            .unwrap();
        let reply = f.pump(via).await;
        assert_eq!(
            reply["type"], MSG_REPLICA_DOMAIN_UPSERT_ACK,
            "{via:?} {reply}"
        );
        assert_eq!(
            domain::get_domain(&f.edge.store, "edge.example.com")
                .await
                .unwrap()
                .as_ref(),
            Some(&entry),
            "{via:?}: the edge holds the control plane's record, host settings included"
        );

        crate::server_push::send_domain_assign(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        let reply = f.pump(via).await;
        assert_eq!(
            reply["type"], MSG_REPLICA_DOMAIN_ASSIGN_ACK,
            "{via:?} {reply}"
        );
        assert!(
            assignment::get(&f.edge.store, "edge.example.com")
                .await
                .unwrap()
                .is_some()
        );

        let mut record = publish(&f.control, "alice").await;
        queue_sync(&f, &record).await;
        let reply = f.pump(via).await;
        assert_eq!(reply["type"], MSG_SYNC_UPDATE_ACK, "{via:?} {reply}");
        let held: DidRecord = f.edge.dids_ks.get(did_key("alice")).await.unwrap().unwrap();
        assert!(!held.disabled);

        // The disabled flag travels with the content.
        record.disabled = true;
        f.control
            .dids_ks
            .insert(did_key("alice"), &record)
            .await
            .unwrap();
        queue_sync(&f, &record).await;
        f.pump(via).await;
        let held: DidRecord = f.edge.dids_ks.get(did_key("alice")).await.unwrap().unwrap();
        assert!(held.disabled, "{via:?}: the disable reached the edge");

        crate::outbox::enqueue(
            &f.control.store,
            &f.edge_did,
            MSG_SYNC_DELETE,
            json!({ "mnemonic": "alice" }),
        )
        .await
        .unwrap();
        let reply = f.pump(via).await;
        assert_eq!(reply["payload"]["status"], "deleted", "{via:?} {reply}");

        crate::server_push::send_domain_unassign(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        let reply = f.pump(via).await;
        assert_eq!(reply["payload"]["status"], "scheduled", "{via:?} {reply}");
        assert!(
            pending_purge::get(&f.edge.store, "edge.example.com")
                .await
                .unwrap()
                .is_some()
        );

        crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        let reply = f.pump(via).await;
        assert_eq!(reply["payload"]["status"], "purged", "{via:?} {reply}");

        assert!(
            f.queued().await.is_empty(),
            "{via:?}: every directive was settled by the edge's signed answer"
        );
        let intents = crate::server_push::domain_intents(&f.control, &f.edge_did)
            .await
            .unwrap();
        assert!(
            intents
                .iter()
                .all(|i| i.op == crate::server_push::DomainOp::Assign),
            "{via:?}: the acknowledged unassign and purge are settled: {intents:?}"
        );
    }
}

/// An operator unassigns a domain and orders it purged while the edge is
/// unreachable, then changes their mind and re-assigns it. The re-assign drops
/// the queued purge (which, signed afresh at delivery, would otherwise pass the
/// edge's freshness check); the edge keeps the content.
#[tokio::test]
async fn a_reassign_drops_the_queued_purge() {
    let f = fleet().await;
    let domain = "edge.example.com";
    crate::server_push::send_domain_unassign(&f.control, &f.edge_did, domain)
        .await
        .unwrap();
    crate::server_push::send_domain_purge(&f.control, &f.edge_did, domain)
        .await
        .unwrap();
    crate::server_push::send_domain_assign(&f.control, &f.edge_did, domain)
        .await
        .unwrap();
    let queued: Vec<String> = f.queued().await.into_iter().map(|(t, _)| t).collect();
    assert_eq!(
        queued,
        vec![
            MSG_REPLICA_DOMAIN_UNASSIGN.to_string(),
            MSG_REPLICA_DOMAIN_ASSIGN.to_string()
        ]
    );
}

/// `node` resolves `did` to `document`.
#[cfg(test)]
async fn know(node: &ServiceIdentity, did: &str, document: affinidi_did_common::Document) {
    let mut cache = node.did_resolver.clone();
    cache.add_did_document(did, document).await;
}

/// [`fleet`] with both nodes hybrid: their DID documents list an ML-DSA key
/// beside the Ed25519 one and declare the posture, and each node verifies as
/// it does in service.
#[cfg(test)]
async fn hybrid_fleet() -> Fleet {
    let mut f = fleet().await;
    f.control_did = "did:web:control.example".into();
    f.edge_did = "did:web:edge.example".into();
    let (control, control_doc) = ServiceIdentity::hybrid_for_tests(&f.control_did, 90)
        .await
        .unwrap();
    let (edge, edge_doc) = ServiceIdentity::hybrid_for_tests(&f.edge_did, 92)
        .await
        .unwrap();
    for node in [&control, &edge] {
        know(node, &f.control_did, control_doc.clone()).await;
        know(node, &f.edge_did, edge_doc.clone()).await;
    }

    control.keep_proof_set_peers(&f.control.store).unwrap();
    edge.keep_proof_set_peers(&f.edge.store).unwrap();

    let mut config = (*f.control.config).clone();
    config.server_did = Some(f.control_did.clone());
    f.control.config = Arc::new(config);
    f.control.trust_tasks_verifier = cached_documents_verifier(&control);
    f.control.identity = Some(control);
    store_acl_entry(
        &f.control.acl_ks,
        &AclEntry {
            did: f.edge_did.clone(),
            role: Role::Service,
            label: Some("edge".into()),
            created_at: 1,
            max_total_size: None,
            max_did_count: None,
            domains: did_hosting_common::server::domain::DomainScope::All,
        },
    )
    .await
    .unwrap();

    let mut config = (*f.edge.config).clone();
    config.server_did = Some(f.edge_did.clone());
    config.control_did = Some(f.control_did.clone());
    f.edge.config = Arc::new(config);
    f.edge = f.edge.with_identity(Some(edge.clone()));
    f.edge.trust_tasks_verifier = cached_documents_verifier(&edge);
    f
}

/// `node`'s verifier in service, except that it never drops a cached document
/// to fetch it again: the test nodes' documents are in the cache only.
fn cached_documents_verifier(
    node: &ServiceIdentity,
) -> Option<Arc<did_hosting_common::server::trust_tasks::TransportBoundVerifier>> {
    did_hosting_common::server::trust_tasks::build_service_verifier(Some(node))
        .map(|verifier| Arc::new(verifier.without_forced_refresh()))
}

/// The cryptosuite of each of `doc`'s proofs.
fn cryptosuites(doc: &Value) -> Vec<&str> {
    doc["proof"]
        .as_array()
        .expect("a proof set")
        .iter()
        .map(|p| p["cryptosuite"].as_str().unwrap())
        .collect()
}

/// Two hybrid nodes that do not know each other yet: the first request goes
/// with one proof and is refused, the refusal, signed with both keys, teaches
/// its sender, and the outbox entry goes again with both. From then on every
/// request and every reply between them carries both, and each accepts the
/// other's.
#[tokio::test]
async fn hybrid_nodes_learn_to_sign_with_both_keys() {
    const BOTH: [&str; 2] = ["eddsa-jcs-2022", "mldsa65-jcs-2024"];
    for via in VIAS {
        let f = hybrid_fleet().await;
        crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        let refusal = f.pump(via).await;
        assert_eq!(
            refusal["payload"]["code"], "proofInvalid",
            "{via:?} {refusal}"
        );
        assert_eq!(cryptosuites(&refusal), BOTH, "{via:?}");
        let (_, entry) = f.head().await.expect("still queued");
        assert_eq!(
            crate::outbox::head_action(
                &entry,
                did_hosting_common::server::auth::session::now_epoch()
            ),
            crate::outbox::HeadAction::Send,
            "{via:?}: due at once"
        );
        // The directive, applied by the edge and settled by its reply.
        let reply = f.pump(via).await;
        assert_eq!(cryptosuites(&reply), BOTH, "{via:?} {reply}");
        assert!(f.queued().await.is_empty(), "{via:?}: settled");

        // The edge's own request, and the control plane's reply.
        let request = did_hosting_server::replication::list_request(&f.edge, None)
            .await
            .unwrap();
        assert_eq!(cryptosuites(&serde_json::to_value(&request).unwrap()), BOTH);
        let reply = f.ask_control(via, request.clone()).await.unwrap();
        assert_eq!(
            cryptosuites(&serde_json::to_value(&reply).unwrap()),
            BOTH,
            "{via:?}"
        );
        let verifier = did_hosting_server::messaging::state_verifier(&f.edge).unwrap();
        did_hosting_common::server::trust_tasks::verify_sender_bound(
            &reply,
            Some(&f.control_did),
            None,
            &f.edge_did,
            &verifier,
        )
        .await
        .unwrap_or_else(|e| panic!("{via:?}: the edge accepts the reply: {e}"));
    }
}

/// What the outbox makes of a refusal in an HTTPS reply: a final one settles
/// the entry, a retryable one is sent again after a wait, and one of the proof
/// goes again at once as a set, or waits when it was one. The same whichever
/// version of `trust-task-error` the edge's release answers with.
#[tokio::test]
async fn a_refusal_in_an_https_reply_is_settled_or_sent_again() {
    use crate::outbox::{HeadAction, head_action};
    use did_hosting_common::server::auth::session::now_epoch;
    use did_hosting_common::server::trust_tasks::{identity_document_signer, sign_document};
    use trust_tasks_rs::TrustTask;

    /// What the edge answers next (error version, code, retryable), and
    /// whether the document it got last carried a set.
    type Script = Arc<std::sync::Mutex<((&'static str, &'static str, bool), Option<bool>)>>;

    let mut f = hybrid_fleet().await;
    let script: Script = Arc::new(std::sync::Mutex::new((("", "", false), None)));
    let edge = f.edge.identity.clone().unwrap();
    let edge_did = f.edge_did.clone();
    let answer = {
        let script = script.clone();
        move |axum::Json(doc): axum::Json<TrustTask<Value>>| async move {
            let (version, code, retryable) = {
                let mut script = script.lock().unwrap();
                script.1 = Some(doc.proof.as_ref().unwrap().is_set());
                script.0
            };
            let refusal: TrustTask<Value> = serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": format!("https://trusttasks.org/spec/trust-task-error/{version}"),
                "threadId": doc.id,
                "issuer": edge_did,
                "recipient": doc.issuer,
                "issuedAt": did_hosting_common::server::time::rfc3339_at(now_epoch()),
                "payload": { "code": code, "retryable": retryable },
            }))
            .unwrap();
            let signer = identity_document_signer(&edge, &edge_did).unwrap();
            axum::Json(sign_document(&refusal, &signer).await.unwrap())
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/api", listener.local_addr().unwrap());
    let app = axum::Router::new().route("/api/trust-tasks", axum::routing::post(answer));
    let served = tokio::spawn(async move { axum::serve(listener, app).await });
    did_hosting_common::server::trust_tasks::send::allow_loopback_peer_endpoints_for_tests();

    // The edge's document names that endpoint and no messaging service.
    let control = f.control.identity.clone().unwrap();
    let (_, document) = ServiceIdentity::hybrid_for_tests(&f.edge_did, 92)
        .await
        .unwrap();
    let mut document = serde_json::to_value(document).unwrap();
    document["service"] = json!([{
        "id": format!("{}#tasks", f.edge_did),
        "type": "TrustTaskHTTPS",
        "serviceEndpoint": base,
    }]);
    know(
        &control,
        &f.edge_did,
        serde_json::from_value(document).unwrap(),
    )
    .await;
    f.control.did_resolver = Some(control.did_resolver.clone());
    let messaging = affinidi_messaging_didcomm_service::DIDCommService::start(
        affinidi_messaging_didcomm_service::DIDCommServiceConfig { listeners: vec![] },
        affinidi_messaging_didcomm_service::Router::new(),
        tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    f.control.didcomm_service = Arc::new(std::sync::OnceLock::from(messaging));

    // (what the edge answers, whether the document it answers is a set, and
    // whether its entry is then settled, due at once, or waits)
    #[derive(Debug, PartialEq)]
    enum Then {
        Settled,
        AtOnce,
        Waits,
    }
    let peers = control.proof_set_peers().unwrap().clone();
    for (refusal, set, then) in [
        (("0.6", "taskFailed", false), false, Then::Settled),
        (("0.6", "taskFailed", true), false, Then::Waits),
        (("0.1", "proof_invalid", false), false, Then::AtOnce),
        (("0.6", "proofInvalid", false), false, Then::AtOnce),
        (("0.1", "proof_invalid", false), true, Then::Waits),
        (("0.6", "proofInvalid", false), true, Then::Waits),
    ] {
        while let Some((key, _)) = f.head().await {
            crate::outbox::remove(&f.control.store, key).await.unwrap();
        }
        if !set {
            peers.forget(&f.edge_did).await.unwrap();
        }
        crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        *script.lock().unwrap() = (refusal, None);
        crate::outbox::run_tick(&f.control).await;
        assert_eq!(script.lock().unwrap().1, Some(set), "{refusal:?}");
        let found = match f.head().await {
            None => Then::Settled,
            Some((_, entry)) if head_action(&entry, now_epoch()) == HeadAction::Send => {
                Then::AtOnce
            }
            Some((_, entry)) => {
                assert!(entry.last_error.is_some(), "{refusal:?}: a hard failure");
                Then::Waits
            }
        };
        assert_eq!(found, then, "{refusal:?} set: {set}");
    }
    served.abort();
}

/// The other way round: an edge whose one proof the control plane refuses
/// learns from the refusal.
#[tokio::test]
async fn a_hybrid_edge_learns_from_the_control_planes_refusal() {
    for via in VIAS {
        let f = hybrid_fleet().await;
        let request = did_hosting_server::replication::list_request(&f.edge, None)
            .await
            .unwrap();
        assert!(!request.proof.as_ref().unwrap().is_set());
        let refusal = f.ask_control(via, request).await.unwrap();
        assert_eq!(refusal.payload["code"], "proofInvalid", "{via:?}");
        assert!(refusal.proof.as_ref().unwrap().is_set(), "{via:?}");
        assert!(
            f.to_edge(via, serde_json::to_value(&refusal).unwrap())
                .await
                .is_none(),
            "{via:?}: a refusal is not answered"
        );
        let request = did_hosting_server::replication::list_request(&f.edge, None)
            .await
            .unwrap();
        assert!(request.proof.as_ref().unwrap().is_set(), "{via:?}");
        let reply = f.ask_control(via, request).await.unwrap();
        assert!(reply.type_uri.is_response(), "{via:?} {reply:?}");
    }
}

/// Someone on the way removes the ML-DSA proof from a set. The edge refuses
/// what is left, once, and that refusal settles nothing: the entry stays
/// queued for its next attempt.
#[tokio::test]
async fn a_stripped_proof_set_does_not_settle_its_entry() {
    for via in VIAS {
        let f = hybrid_fleet().await;
        crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        f.pump(via).await; // each learns of the other
        let (key, entry) = f.head().await.unwrap();
        let prepared = crate::outbox::prepare(&f.control, &entry)
            .await
            .unwrap()
            .unwrap();
        let signer = crate::signing::control_document_signer(&f.control, &f.control_did).unwrap();
        let doc = crate::outbox::signed_document(&f.control_did, &f.edge_did, &prepared, &signer)
            .await
            .unwrap();
        crate::outbox::record_prepared_sent(&f.control.store, key, &prepared, &doc.id, true)
            .await
            .unwrap();
        let mut stripped = serde_json::to_value(&doc).unwrap();
        assert_eq!(cryptosuites(&stripped).len(), 2);
        stripped["proof"] = stripped["proof"][0].clone();
        let refusal = f.to_edge(via, stripped.clone()).await.expect("refused");
        assert!(f.to_edge(via, stripped).await.is_none(), "answered once");
        f.to_control(via, refusal).await;
        let (_, entry) = f.head().await.expect("still queued");
        assert_eq!(entry.awaiting_ack.as_deref(), Some(doc.id.as_str()));

        // The whole document is still accepted.
        let reply = f
            .to_edge(via, serde_json::to_value(&doc).unwrap())
            .await
            .expect("applied");
        f.to_control(via, reply).await;
        assert!(f.head().await.is_none(), "{via:?}: settled");
    }
}

/// A node whose DID document lists an ML-DSA key it does not hold cannot sign
/// a reply, so it runs no task: the entry stays queued, and a request is
/// answered `unavailable`.
#[tokio::test]
async fn a_node_without_its_listed_ml_dsa_key_runs_no_task() {
    for via in VIAS {
        let f = hybrid_fleet().await;
        crate::server_push::send_domain_assign(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        f.pump(via).await; // each learns of the other
        let (_, entry) = f.head().await.unwrap();
        let prepared = crate::outbox::prepare(&f.control, &entry)
            .await
            .unwrap()
            .unwrap();
        let signer = crate::signing::control_document_signer(&f.control, &f.control_did).unwrap();
        let doc = crate::outbox::signed_document(&f.control_did, &f.edge_did, &prepared, &signer)
            .await
            .unwrap();
        let lost = f.edge.identity.clone().unwrap();
        lost.lose_post_quantum_key_for_tests();
        let sent = serde_json::to_value(&doc).unwrap();
        assert!(f.to_edge(via, sent).await.is_none(), "{via:?}");
        let issued_at = doc.issued_at.as_ref().map(|t| t.system_time());
        assert!(
            !f.edge
                .replay_cache
                .contains(&f.control_did, &doc.id, issued_at),
            "{via:?}: not remembered, so it can be sent again"
        );

        let f = hybrid_fleet().await;
        let request = did_hosting_server::replication::list_request(&f.edge, None)
            .await
            .unwrap();
        let control = f.control.identity.clone().unwrap();
        control.lose_post_quantum_key_for_tests();
        let refusal = f.ask_control(via, request).await.unwrap();
        assert_eq!(refusal.payload["code"], "unavailable", "{via:?}");
    }
}

/// A set teaches only of a signer this service deals with: a stranger's leaves
/// no record.
#[tokio::test]
async fn a_strangers_proof_set_leaves_no_record() {
    use affinidi_did_common::posture::CryptoPosture;
    const STRANGER: &str = "did:web:stranger.example";
    let f = hybrid_fleet().await;
    let (stranger, document) = ServiceIdentity::hybrid_for_tests(STRANGER, 94)
        .await
        .unwrap();
    // It sends a set whoever asks.
    stranger.own_posture().note(CryptoPosture::Pq, None);
    let control = f.control.identity.as_ref().unwrap();
    know(control, STRANGER, document).await;
    let signed = async |from: &ServiceIdentity, did: &str| {
        did_hosting_common::server::trust_tasks::send::build_signed_request(
            // An open read, which a signer without an ACL entry may ask for.
            <did_hosting_common::tasks::did_management::server::info::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            did,
            &f.control_did,
            json!({}),
            &did_hosting_common::server::trust_tasks::identity_document_signer(from, did).unwrap(),
        )
        .await
        .unwrap()
    };
    let edge = f.edge.identity.as_deref().unwrap();
    edge.own_posture().note(CryptoPosture::Pq, None);
    for (from, did) in [(&*stranger, STRANGER), (edge, f.edge_did.as_str())] {
        let doc = signed(from, did).await;
        assert!(doc.proof.as_ref().unwrap().is_set());
        let reply =
            crate::tsp::run_tsp_trust_task(&f.control, did, &serde_json::to_vec(&doc).unwrap())
                .await
                .unwrap()
                .expect("answered");
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        // Answered, not refused: the set was verified.
        assert!(
            reply["type"].as_str().unwrap().ends_with("#response"),
            "{did}: {reply}"
        );
    }
    let known = control.proof_set_peers().unwrap().list().await.unwrap().0;
    let known: Vec<&str> = known.iter().map(|p| p.did.as_str()).collect();
    assert_eq!(known, [f.edge_did.as_str()]);
}

/// An error answers a member as any reply does: addressed to it and signed with
/// both keys, over each transport.
#[tokio::test]
async fn an_error_reply_to_a_member_is_signed_with_both_keys() {
    for via in VIAS {
        let f = hybrid_fleet().await;
        let edge = f.edge.identity.clone().unwrap();
        // It sends a set whoever asks.
        edge.own_posture()
            .note(affinidi_did_common::posture::CryptoPosture::Pq, None);
        // Refused by the task itself, for its cursor.
        let request = did_hosting_server::replication::list_request(&f.edge, Some("no cursor"))
            .await
            .unwrap();
        let refusal = f.ask_control(via, request.clone()).await.unwrap();
        assert!(
            did_hosting_common::server::trust_tasks::is_framework_error(&refusal.type_uri),
            "{via:?} {refusal:?}"
        );
        assert_ne!(refusal.payload["code"], "proofInvalid", "{via:?}");
        assert_eq!(refusal.thread_id.as_deref(), Some(request.id.as_str()));
        assert_eq!(
            cryptosuites(&serde_json::to_value(&refusal).unwrap()),
            ["eddsa-jcs-2022", "mldsa65-jcs-2024"],
            "{via:?}"
        );
        did_hosting_common::server::trust_tasks::verify_sender_bound(
            &refusal,
            Some(&f.control_did),
            None,
            &f.edge_did,
            &did_hosting_server::messaging::state_verifier(&f.edge).unwrap(),
        )
        .await
        .unwrap_or_else(|e| panic!("{via:?}: the edge can verify the error: {e}"));
    }
}

/// A control plane whose document lists no ML-DSA key signs an error with one
/// proof.
#[tokio::test]
async fn a_classical_control_plane_signs_an_error_with_one_proof() {
    let f = fleet().await;
    let request = did_hosting_server::replication::list_request(&f.edge, Some("no cursor"))
        .await
        .unwrap();
    let refusal = f.ask_control(Via::Tsp, request).await.unwrap();
    assert!(did_hosting_common::server::trust_tasks::is_framework_error(
        &refusal.type_uri
    ));
    assert!(!refusal.proof.as_ref().expect("signed").is_set());
}

/// An error that answers anybody else is not signed, and stays small: an
/// altered document, one without a proof, one from a DID without an ACL entry,
/// and one from a verified signer this service does not deal with.
#[tokio::test]
async fn an_error_reply_to_anybody_else_is_not_signed() {
    const STRANGER: &str = "did:web:stranger.example";
    const ECHOED: &str = "words-of-the-sender";
    let f = hybrid_fleet().await;
    let (stranger, document) = ServiceIdentity::hybrid_for_tests(STRANGER, 94)
        .await
        .unwrap();
    know(f.control.identity.as_ref().unwrap(), STRANGER, document).await;
    let edge = f.edge.identity.clone().unwrap();
    for node in [&stranger, &edge] {
        node.own_posture()
            .note(affinidi_did_common::posture::CryptoPosture::Pq, None);
    }
    let signed = async |from: &ServiceIdentity, did: &str, task: &str, id: &str, payload: Value| {
        let mut doc = did_hosting_common::server::trust_tasks::send::build_request(
            task,
            did,
            &f.control_did,
            payload,
        )
        .unwrap();
        doc.id = id.into();
        let signer =
            did_hosting_common::server::trust_tasks::identity_document_signer(from, did).unwrap();
        did_hosting_common::server::trust_tasks::sign_document(&doc, &signer)
            .await
            .unwrap()
    };
    let ask = async |did: &str, doc: Value| -> Value {
        let reply =
            crate::tsp::run_tsp_trust_task(&f.control, did, &serde_json::to_vec(&doc).unwrap())
                .await
                .unwrap()
                .expect("answered");
        serde_json::from_slice(&reply).unwrap()
    };
    let list = <did_hosting_common::tasks::did_management::did::list::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let info =
        <did_hosting_common::tasks::did_management::server::info::v0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI;

    let own = signed(&edge, &f.edge_did, list, ECHOED, json!({ "limit": 1 })).await;
    let mut altered = serde_json::to_value(&own).unwrap();
    altered["payload"]["limit"] = json!(2);
    let mut unsigned = altered.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let unlisted = signed(&stranger, STRANGER, list, ECHOED, json!({ "limit": 1 })).await;
    let unlisted = serde_json::to_value(&unlisted).unwrap();
    // An open read, which a signer without an ACL entry may ask for, and an
    // answer to a member when it is refused.
    let nope = json!({ "nope": true });
    let open = signed(&stranger, STRANGER, info, ECHOED, nope.clone()).await;
    let open = serde_json::to_value(&open).unwrap();
    let same = signed(&edge, &f.edge_did, info, ECHOED, nope).await;
    let to_member = ask(&f.edge_did, serde_json::to_value(&same).unwrap()).await;
    assert_eq!(cryptosuites(&to_member).len(), 2);

    for (what, did, doc) in [
        ("altered", f.edge_did.as_str(), altered),
        ("without a proof", &f.edge_did, unsigned),
        ("not in the ACL", STRANGER, unlisted),
        ("a verified stranger", STRANGER, open),
    ] {
        let asked = doc.to_string().len();
        let error = ask(did, doc).await;
        assert!(
            error["type"]
                .as_str()
                .unwrap()
                .contains("/trust-task-error/"),
            "{what}: {error}"
        );
        assert!(error.get("proof").is_none(), "{what}: {error}");
        if what == "a verified stranger" {
            assert_eq!(error["payload"], to_member["payload"]);
        }
        assert!(error.to_string().len() < asked + 1024, "{what}: {error}");
    }
}

/// The control plane asks once, in a signed reply, for the proof a document is
/// missing. A copy of that document gets a small unsigned one, and the whole
/// document is still accepted.
#[tokio::test]
async fn a_document_without_its_post_quantum_proof_is_answered_signed_once() {
    for via in VIAS {
        let f = hybrid_fleet().await;
        let edge = f.edge.identity.clone().unwrap();
        edge.own_posture()
            .note(affinidi_did_common::posture::CryptoPosture::Pq, None);
        let whole = did_hosting_server::replication::list_request(&f.edge, None)
            .await
            .unwrap();
        let mut stripped = serde_json::to_value(&whole).unwrap();
        assert_eq!(cryptosuites(&stripped).len(), 2);
        stripped["proof"] = stripped["proof"][0].clone();
        let stripped: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(stripped).unwrap();
        for proofs in [2, 0, 0] {
            let refusal = f.ask_control(via, stripped.clone()).await.unwrap();
            assert_eq!(refusal.payload["code"], "proofInvalid", "{via:?}");
            let made = refusal.proof.as_ref().map_or(0, |_| {
                cryptosuites(&serde_json::to_value(&refusal).unwrap()).len()
            });
            assert_eq!(made, proofs, "{via:?}");
        }
        let reply = f.ask_control(via, whole.clone()).await.unwrap();
        assert!(reply.type_uri.to_string().ends_with("#response"), "{via:?}");
        // The copy of a document that was served is no more than a copy.
        let replayed = f.ask_control(via, whole).await.unwrap();
        assert_eq!(replayed.payload["code"], "idConflict", "{via:?}");
        assert!(replayed.proof.is_none(), "{via:?}");
    }
}

/// What the control plane signs and remembers for a refused signer outside the
/// ACL is bounded: a few signed refusals for each source, none for a copy, and a
/// record of its own, whose loss only costs the signature.
#[tokio::test]
async fn refusals_to_unlisted_signers_are_signed_within_bounds() {
    let challenge = "https://trusttasks.org/spec/auth/challenge/0.1";
    let mut f = hybrid_fleet().await;
    f.control.unlisted_signers =
        Arc::new(crate::unlisted_signers::UnlistedSigners::default().with_refusals_per_hour(2));
    let identity = f.control.identity.clone().unwrap();
    identity
        .own_posture()
        .note(affinidi_did_common::posture::CryptoPosture::Pq, None);
    let document = async |seed: u8| {
        let (did, signer) = crate::signing::test_util::did_key_signer(&[seed; 32]);
        let doc = did_hosting_common::server::trust_tasks::send::build_signed_request(
            challenge,
            &did,
            &f.control_did,
            json!({}),
            &signer,
        )
        .await
        .unwrap();
        (did, serde_json::to_vec(&doc).unwrap())
    };
    let signed = async |(did, doc): &(String, Vec<u8>)| {
        let reply = crate::tsp::run_tsp_trust_task(&f.control, did, doc)
            .await
            .unwrap()
            .expect("answered");
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["payload"]["code"], "proofInvalid", "{reply}");
        reply.get("proof").is_some()
    };
    let records = || f.control.unlisted_signers.refusals.len();

    let first = document(101).await;
    assert!(signed(&first).await);
    // The copy takes the second of the two, and no record.
    assert!(!signed(&first).await);
    assert!(!signed(&document(101).await).await, "a third");
    assert_eq!(records(), 1);
    assert!(signed(&document(102).await).await, "another source");
    assert_eq!(records(), 2);

    // Full: the refusal still goes out, unsigned.
    let max = crate::unlisted_signers::REFUSALS_MAX_ENTRIES;
    for i in 0..max * 2 {
        let _ = f.control.unlisted_signers.refusals.check(
            &format!("did:key:{}", i / 50),
            &i.to_string(),
            Some(std::time::SystemTime::now()),
        );
    }
    assert_eq!(records(), max);
    assert!(!signed(&document(103).await).await, "full");
    // Nothing of it is where accepted documents are recorded.
    assert!(f.control.unlisted_signers.other.is_empty());
    assert!(f.control.unlisted_signers.sign_in.is_empty());
    assert!(f.control.replay_cache.is_empty());
}

/// A hybrid node sends a peer that is not hybrid one proof, which a release
/// that predates proof sets can read.
#[tokio::test]
async fn a_hybrid_node_sends_a_classical_peer_one_proof() {
    let f = hybrid_fleet().await;
    let (classical, _) = crate::signing::test_util::did_key_signer(&[93; 32]);
    // Known only after its first set.
    crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
        .await
        .unwrap();
    f.pump(Via::Tsp).await;
    let signer = crate::signing::control_document_signer(&f.control, &f.control_did).unwrap();
    for (peer, set) in [(&f.edge_did, true), (&classical, false)] {
        let doc = did_hosting_common::server::trust_tasks::send::build_signed_request(
            did_hosting_common::didcomm_types::MSG_HEALTH_PING,
            &f.control_did,
            peer,
            json!({}),
            &signer,
        )
        .await
        .unwrap();
        assert_eq!(doc.proof.unwrap().is_set(), set, "{peer}");
    }
}

/// A purge signed before the edge's current assignment — one the control
/// plane had already put on the wire when the operator re-assigned — is
/// refused `stalePurge`; the refusal is signed and final, so it settles the
/// entry instead of being retried.
#[tokio::test]
async fn a_stale_purge_is_refused_and_settled() {
    for via in VIAS {
        let f = fleet().await;
        crate::server_push::send_domain_purge(&f.control, &f.edge_did, "edge.example.com")
            .await
            .unwrap();
        let (key, entry) = crate::outbox::list_pending_for_target(&f.control.store, &f.edge_did)
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        // Signed a minute ago, and delayed in transit.
        let signer = crate::signing::control_signing_secret(&f.control, &f.control_did).unwrap();
        let mut doc = did_hosting_common::server::trust_tasks::send::build_request(
            &entry.msg_type,
            &f.control_did,
            &f.edge_did,
            entry.body.clone(),
        )
        .unwrap();
        doc.issued_at = Some(
            affinidi_time::Rfc3339Timestamp::from_system_time_secs(
                affinidi_time::now() - std::time::Duration::from_secs(60),
            )
            .unwrap(),
        );
        let doc = did_hosting_common::server::trust_tasks::sign_document(&doc, &signer)
            .await
            .unwrap();
        crate::outbox::record_sent(&f.control.store, key, &entry, &doc.id)
            .await
            .unwrap();

        // Meanwhile the edge was assigned the domain.
        did_hosting_common::server::assignment::record_assignment(
            &f.edge.store,
            "edge.example.com",
            &f.control_did,
            did_hosting_common::server::auth::session::now_epoch(),
        )
        .await
        .unwrap();

        let reply = f
            .to_edge(via, serde_json::to_value(&doc).unwrap())
            .await
            .expect("answered");
        assert_eq!(
            reply["payload"]["code"], "did-management/replica/domain/purge:stalePurge",
            "{via:?} {reply}"
        );
        f.to_control(via, reply).await;
        assert!(
            f.queued().await.is_empty(),
            "{via:?}: the signed, final refusal settles the entry"
        );
    }
}

// ---------------------------------------------------------------------------
// The staleness bound
// ---------------------------------------------------------------------------

impl Fleet {
    /// Register the edge as a hosting server, as `server/register` leaves it.
    async fn register_edge(&self) {
        let instance: crate::registry::ServiceInstance = serde_json::from_value(json!({
            "instanceId": self.edge_did.replace(':', "_"),
            "serviceType": "server",
            "url": "https://edge.example.com",
            "status": "active",
            "registeredAt": 1,
            "metadata": { "did": self.edge_did },
        }))
        .unwrap();
        crate::registry::register_instance(&self.control.registry_ks, &instance)
            .await
            .unwrap();
    }

    /// A request from the edge, answered by the control plane over `via`.
    async fn ask_control(
        &self,
        via: Via,
        doc: trust_tasks_rs::TrustTask<Value>,
    ) -> Result<trust_tasks_rs::TrustTask<Value>, String> {
        let doc = serde_json::to_value(&doc).unwrap();
        let reply: Value = match via {
            Via::Tsp => serde_json::from_slice(
                &crate::tsp::run_tsp_trust_task(
                    &self.control,
                    &self.edge_did,
                    &serde_json::to_vec(&doc).unwrap(),
                )
                .await
                .unwrap()
                .expect("answered"),
            )
            .unwrap(),
            Via::Didcomm => {
                crate::messaging::run_trust_tasks_envelope(
                    &self.control,
                    &self.edge_did,
                    &envelope(doc),
                )
                .await
                .unwrap()
                .expect("answered")
                .1
            }
            Via::Https => harness::https(&self.control, None, doc).await,
        };
        serde_json::from_value(reply).map_err(|e| e.to_string())
    }
}

/// A disable whose push was lost is repaired by the edge's next reconcile
/// against `did/list`, on each transport. A publish that was lost leaves the
/// reconcile unclean — the edge re-registers for it — and the control plane
/// records when the edge last reconciled.
#[tokio::test]
async fn reconcile_repairs_a_missed_disable_on_every_transport() {
    for via in VIAS {
        let f = fleet().await;
        f.register_edge().await;
        did_hosting_common::server::assignment::record_assignment(
            &f.edge.store,
            "edge.example.com",
            &f.control_did,
            1,
        )
        .await
        .unwrap();

        let mut record = publish(&f.control, "alice").await;
        queue_sync(&f, &record).await;
        f.pump(via).await;

        // Disabled at the control plane; the push never arrives.
        record.disabled = true;
        f.control
            .dids_ks
            .insert(did_key("alice"), &record)
            .await
            .unwrap();
        let held: DidRecord = f.edge.dids_ks.get(did_key("alice")).await.unwrap().unwrap();
        assert!(!held.disabled, "the edge missed it");

        let report =
            did_hosting_server::replication::reconcile_once(&f.edge, |doc| f.ask_control(via, doc))
                .await
                .unwrap_or_else(|e| panic!("{via:?}: {e}"));
        assert_eq!(report.repaired, vec!["alice".to_string()], "{via:?}");
        assert!(report.is_clean(), "{via:?}: {report:?}");
        let held: DidRecord = f.edge.dids_ks.get(did_key("alice")).await.unwrap().unwrap();
        assert!(held.disabled, "{via:?}: the reconcile repaired the disable");
        assert!(f.edge.replication.last_reconciled_at().is_some());
        let instance =
            crate::registry::get_instance(&f.control.registry_ks, &f.edge_did.replace(':', "_"))
                .await
                .unwrap()
                .unwrap();
        assert!(instance.last_reconcile_at.is_some(), "{via:?}");

        // A publish the edge never received cannot be repaired from a
        // listing: the reconcile is not clean, and the freshness mark stays.
        f.edge.replication.set_last_reconciled_at(1);
        publish(&f.control, "bob").await;
        let report =
            did_hosting_server::replication::reconcile_once(&f.edge, |doc| f.ask_control(via, doc))
                .await
                .unwrap();
        assert_eq!(report.behind, vec!["bob".to_string()], "{via:?}");
        assert!(!report.is_clean());
        assert_eq!(f.edge.replication.last_reconciled_at(), Some(1));
    }
}

/// A DID that is not a registered hosting server — here, one with the Service
/// role but no server registration — sees only its own slots, so the listing
/// is no wider than what the control plane already sends that edge.
#[tokio::test]
async fn only_a_registered_server_is_given_the_full_listing() {
    let f = fleet().await;
    publish(&f.control, "alice").await;
    let request = did_hosting_server::replication::list_request(&f.edge, None)
        .await
        .unwrap();
    let reply = f.ask_control(Via::Https, request).await.unwrap();
    assert_eq!(
        reply.payload["records"].as_array().map(Vec::len),
        Some(0),
        "{reply:?}"
    );

    f.register_edge().await;
    let request = did_hosting_server::replication::list_request(&f.edge, None)
        .await
        .unwrap();
    let reply = f.ask_control(Via::Https, request).await.unwrap();
    assert_eq!(
        reply.payload["records"].as_array().map(Vec::len),
        Some(1),
        "{reply:?}"
    );
    assert!(reply.payload.get("nextCursor").is_none(), "{reply:?}");
    // Each slot's owner and resolve count are withheld from a replica.
    let record = &reply.payload["records"][0];
    assert_eq!(record["owner"], "", "{reply:?}");
    assert!(record.get("totalResolves").is_none(), "{reply:?}");
    assert_eq!(record["mnemonic"], "alice");
}

/// Per-edge replication lag reaches `server/metrics/0.1`: the queued
/// directives and the age of the oldest.
#[tokio::test]
async fn control_metrics_expose_per_edge_replication_lag() {
    let f = fleet().await;
    f.register_edge().await;
    crate::server_push::send_domain_assign(&f.control, &f.edge_did, "edge.example.com")
        .await
        .unwrap();
    let admin = harness::member(&f.control, 7, Role::Admin).await;
    for via in VIAS {
        let mut doc = harness::request(
            "https://trusttasks.org/spec/did-management/server/metrics/0.1",
            &admin.did,
            json!({}),
        );
        doc["recipient"] = json!(f.control_did);
        let doc = harness::signed(doc, &admin.key).await;
        let reply = harness::send(&f.control, via, &admin, doc).await;
        harness::conforms(&reply);
        let gauges = reply["payload"]["snapshot"]["gauges"].as_array().unwrap();
        let find = |name: &str| {
            gauges
                .iter()
                .find(|g| g["name"] == name && g["labels"]["edge"] == f.edge_did.as_str())
                .unwrap_or_else(|| panic!("{via:?}: no {name} for the edge: {reply}"))
        };
        assert_eq!(
            find("did_hosting_replication_pending")["value"].as_f64(),
            Some(1.0)
        );
        assert!(find("did_hosting_replication_lag_seconds")["value"].is_number());
    }
}
