//! `POST /api/trust-tasks`: every privileged document must carry a proof bound
//! to the bearer token's subject.
//!
//! Two signing shapes are accepted, and nothing else:
//!
//! - **self-signed** — `issuer` is the JWT subject and the proof is one of the
//!   subject's own keys (wallet / machine callers);
//! - **passkey session delegate** — `issuer` is the JWT subject and the proof
//!   is signed by exactly the session key the login flow bound into the JWT.
//!
//! In both, `issuer` is required in-band. The first may carry a proof set, every
//! member by the subject's own keys; a session key signs alone.

use std::sync::Arc;

use affinidi_data_integrity::DidKeyResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::auth::session::create_authenticated_session;
use did_hosting_common::server::config::AuthConfig;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use did_hosting_control::test_support::TestServer;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const CONTROL: &str = "did:webvh:test:control.example.com";
const LIST: &str = "https://trusttasks.org/spec/acl/list/0.3";

fn did_key_signer(seed: u8) -> (String, String, Secret) {
    let secret = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let pk = secret.get_public_keymultibase().expect("multibase");
    let did = format!("did:key:{pk}");
    let mut s = secret;
    s.id = format!("{did}#{pk}");
    (did, pk, s)
}

async fn harness() -> TestServer {
    let mut h = TestServer::start().await;
    h.state.trust_tasks_verifier = Some(Arc::new(TransportBoundVerifier::with_resolver(Arc::new(
        DidKeyResolver,
    ))));
    h
}

/// A bearer token for `did`, optionally bound to a passkey session key.
async fn token(h: &TestServer, did: &str, session_pk: Option<String>) -> String {
    let auth = AuthConfig::default();
    create_authenticated_session(
        &h.state.sessions_ks,
        h.state.jwt_keys.as_ref().expect("jwt keys"),
        did,
        &Role::Admin,
        auth.access_token_expiry,
        auth.refresh_token_expiry,
        session_pk,
        None,
    )
    .await
    .expect("session")
    .access_token
}

fn list_doc(issuer: Option<&str>) -> Value {
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": LIST,
        "recipient": CONTROL,
        "issuedAt": affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap(),
        "payload": {},
    });
    if let Some(issuer) = issuer {
        doc["issuer"] = json!(issuer);
    }
    doc
}

/// Sign `doc` with `key` exactly as given, whatever its `issuer` says (or its
/// absence) — the documents a session delegate, or an attacker, would send.
/// Uses the Data Integrity primitive directly because the Trust Task signer
/// refuses an issuer that is not the key's own DID.
async fn sign_as(doc: Value, key: &Secret) -> Value {
    let typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    let canonical = serde_json::to_value(&typed).unwrap();
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &canonical,
        key,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .expect("sign");
    let mut out = canonical;
    out["proof"] = serde_json::to_value(&proof).unwrap();
    out
}

async fn post(h: &TestServer, token: &str, doc: &Value) -> (StatusCode, Value) {
    let resp = h
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/trust-tasks")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(doc).unwrap()))
                .unwrap(),
        )
        .await
        .expect("router responds");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn self_signed_document_is_accepted() {
    let h = harness().await;
    let (admin, _, key) = did_key_signer(1);
    h.add_acl(&admin, Role::Admin).await;
    let tok = token(&h, &admin, None).await;

    let doc = sign_as(list_doc(Some(&admin)), &key).await;
    let (status, body) = post(&h, &tok, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], format!("{LIST}#response"));
}

/// A proof set by the session's subject is accepted, and one that any other
/// key had a part in is refused, whichever member comes first.
#[tokio::test]
async fn a_proof_set_is_accepted_only_from_the_subject_alone() {
    let h = harness().await;
    let (admin, _, key) = did_key_signer(1);
    let (_, session_pk, session_key) = did_key_signer(2);
    h.add_acl(&admin, Role::Admin).await;
    let tok = token(&h, &admin, Some(session_pk)).await;

    let own = sign_as(list_doc(Some(&admin)), &key).await;
    let mut unsigned = own.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    // Not even the session's own key, which may sign for the subject alone.
    let other = sign_as(unsigned, &session_key).await;
    for members in [
        json!([own["proof"], other["proof"]]),
        json!([other["proof"], own["proof"]]),
        json!([other["proof"]]),
    ] {
        let mut set = own.clone();
        set["proof"] = members;
        let (status, body) = post(&h, &tok, &set).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert_eq!(body["payload"]["code"], "proofInvalid", "{body}");
    }
    let mut set = own.clone();
    set["proof"] = json!([own["proof"], own["proof"]]);
    let (status, body) = post(&h, &tok, &set).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A VTA with a hybrid cryptographic posture signs its requests with a proof
/// set, one member by its Ed25519 key and one by its ML-DSA-65 key.
///
/// A hybrid control plane accepts the set, answers with one of its own, and
/// refuses the request when its ML-DSA member was taken out on the way. One
/// that is not hybrid accepts the set too, and asks for nothing more than one
/// proof. A change to its own document changes that without a restart.
#[tokio::test]
async fn a_hybrid_vta_manages_a_control_plane_with_proof_sets() {
    use affinidi_did_common::posture::CryptoPosture;
    use did_hosting_common::server::identity::ServiceIdentity;
    use did_hosting_common::server::trust_tasks::{
        TransportBoundVerifier, identity_document_signer, sign_document, verify_sender_bound,
    };
    use did_hosting_control::test_support::TestServerOptions;

    const HOST: &str = "did:web:control.example";
    const VTA: &str = "did:web:vta.example";
    let (host, host_doc) = ServiceIdentity::hybrid_for_tests(HOST, 80).await.unwrap();
    let (vta, vta_doc) = ServiceIdentity::hybrid_for_tests(VTA, 81).await.unwrap();
    for party in [&host, &vta] {
        let mut cache = party.did_resolver.clone();
        cache.add_did_document(HOST, host_doc.clone()).await;
        cache.add_did_document(VTA, vta_doc.clone()).await;
    }

    let mut h = TestServer::start_with(TestServerOptions {
        server_did: Some(Some(HOST.into())),
        ..TestServerOptions::default()
    })
    .await;
    // As the service builds it, but for the forced re-resolution of a signer
    // whose proof is refused, which would leave this test for the network.
    h.state.trust_tasks_verifier = Some(Arc::new(
        TransportBoundVerifier::with_did_cache(host.did_resolver.clone())
            .with_own_posture(host.own_posture().clone())
            .without_forced_refresh(),
    ));
    h.state.identity = Some(host.clone());
    h.add_acl(VTA, Role::Admin).await;
    let tok = token(&h, VTA, None).await;

    vta.keep_proof_set_peers(&h.state.store).unwrap();
    // What the host's own first set taught the VTA.
    let taught = sign_document(
        &serde_json::from_value(json!({
            "id": "urn:uuid:taught",
            "type": "https://trusttasks.org/spec/webvh/sync/delete/0.1#response",
            "issuer": HOST, "recipient": VTA, "payload": {},
        }))
        .unwrap(),
        &identity_document_signer(&host, HOST).unwrap(),
    )
    .await
    .unwrap();
    assert!(
        vta.proof_set_peers()
            .unwrap()
            .learn(&vta.did_resolver, HOST, &taught)
            .await
    );
    let signer = identity_document_signer(&vta, VTA).unwrap();
    let request = || async {
        let mut doc = list_doc(Some(VTA));
        doc["recipient"] = json!(HOST);
        let doc = serde_json::from_value(doc).unwrap();
        let signed = sign_document(&doc, &signer).await.unwrap();
        let signed = serde_json::to_value(&signed).unwrap();
        assert_eq!(signed["proof"][0]["cryptosuite"], "eddsa-jcs-2022");
        assert_eq!(signed["proof"][1]["cryptosuite"], "mldsa65-jcs-2024");
        signed
    };
    let stripped = |mut doc: Value| {
        doc["proof"] = doc["proof"][0].clone();
        doc
    };

    let (status, body) = post(&h, &tok, &request().await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["proof"].as_array().map(Vec::len), Some(2), "{body}");
    let reply: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(body).unwrap();
    let vta_verifier =
        did_hosting_common::server::trust_tasks::build_service_verifier(Some(&vta)).unwrap();
    verify_sender_bound(&reply, Some(HOST), None, VTA, &vta_verifier)
        .await
        .expect("the VTA accepts the reply");

    // Refused, and told so with a proof set: what teaches a caller that signs
    // with one proof that this service reads and makes them.
    let (status, body) = post(&h, &tok, &stripped(request().await)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["code"], "proofInvalid", "{body}");
    let refusal: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(body).unwrap();
    assert!(
        refusal.proof.as_ref().is_some_and(|p| p.is_set()),
        "{refusal:?}"
    );
    verify_sender_bound(&refusal, Some(HOST), None, VTA, &vta_verifier)
        .await
        .expect("the VTA can verify the refusal");

    let mut altered = request().await;
    altered["payload"] = json!({ "pageSize": 1 });
    let (status, body) = post(&h, &tok, &altered).await;
    assert_ne!(status, StatusCode::OK, "{body}");

    host.own_posture().note(CryptoPosture::Classical, None);
    for doc in [request().await, stripped(request().await)] {
        let (status, body) = post(&h, &tok, &doc).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// `client`'s keys, as a client of a service holds them.
fn requester_keys(
    client: &did_hosting_common::server::identity::ServiceIdentity,
    did: &str,
) -> did_hosting_common::server::trust_tasks::RequesterKeys {
    use did_hosting_common::server::identity::PostQuantumSigningKey;
    use did_hosting_common::server::trust_tasks::{RequesterKeys, identity_signing_secret};
    let PostQuantumSigningKey::Held(post_quantum) = client.post_quantum_signing_key() else {
        panic!("no ML-DSA key");
    };
    RequesterKeys::from(identity_signing_secret(client, did).unwrap())
        .with_post_quantum(*post_quantum)
        .unwrap()
}

/// A client that holds both keys of its DID sends one proof until it knows that
/// the service needs two: from the service's signed refusal, once, or from a
/// document, its own or the service's, that declares `pq`. A client with one
/// key is refused, and not asked twice.
#[tokio::test]
async fn a_client_signs_with_both_keys_where_the_service_needs_them() {
    use affinidi_did_common::posture::CryptoPosture;
    use did_hosting_common::server::identity::ServiceIdentity;
    use did_hosting_common::server::trust_tasks::requester::{Service, send_request};
    use did_hosting_common::server::trust_tasks::{RequesterKeys, identity_signing_secret};
    use did_hosting_control::test_support::TestServerOptions;
    use std::sync::Mutex;

    const HOST: &str = "did:web:control.example";
    const CLIENT: &str = "did:web:client.example";
    let (host, host_doc) = ServiceIdentity::hybrid_for_tests(HOST, 80).await.unwrap();
    let (client, client_doc) = ServiceIdentity::hybrid_for_tests(CLIENT, 81).await.unwrap();
    let declares_pq = |doc: &affinidi_did_common::Document| {
        let mut doc = serde_json::to_value(doc).unwrap();
        doc["cryptoPosture"] = json!("pq");
        serde_json::from_value::<affinidi_did_common::Document>(doc).unwrap()
    };
    let knows = async |party: &ServiceIdentity, doc: &affinidi_did_common::Document, did: &str| {
        let mut cache = party.did_resolver.clone();
        cache.add_did_document(did, doc.clone()).await;
    };
    for party in [&host, &client] {
        knows(party, &host_doc, HOST).await;
        knows(party, &client_doc, CLIENT).await;
    }

    let mut h = TestServer::start_with(TestServerOptions {
        server_did: Some(Some(HOST.into())),
        ..TestServerOptions::default()
    })
    .await;
    h.state.trust_tasks_verifier = Some(Arc::new(
        TransportBoundVerifier::with_did_cache(host.did_resolver.clone())
            .with_own_posture(host.own_posture().clone())
            .without_forced_refresh(),
    ));
    h.state.identity = Some(host.clone());
    h.add_acl(CLIENT, Role::Admin).await;

    // The number of proofs on each request the service receives.
    let received = Arc::new(Mutex::new(Vec::new()));
    let app = {
        let (router, received) = (h.router(), received.clone());
        axum::Router::new().fallback(move |request: Request<Body>| async move {
            let (parts, body) = request.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            let doc: Value = serde_json::from_slice(&body).unwrap();
            let proofs = doc["proof"].as_array().map_or(1, Vec::len);
            received.lock().unwrap().push(proofs);
            router
                .oneshot(Request::from_parts(parts, Body::from(body)))
                .await
                .unwrap()
        })
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/trust-tasks", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let verifier = TransportBoundVerifier::with_did_cache(client.did_resolver.clone())
        .without_forced_refresh();
    let service = Service {
        did: HOST,
        url: &url,
        resolver: &client.did_resolver,
        verifier: &verifier,
    };
    let ask =
        async |keys: &RequesterKeys| send_request(LIST, CLIENT, keys, &service, json!({})).await;
    let took = || std::mem::take(&mut *received.lock().unwrap());

    let keys = requester_keys(&client, CLIENT);
    for expected in [vec![1, 2], vec![2]] {
        let reply = ask(&keys).await.expect("answered");
        assert!(reply.type_uri.is_response(), "{reply:?}");
        assert_eq!(took(), expected);
    }

    let one_key = RequesterKeys::from(identity_signing_secret(&client, CLIENT).unwrap());
    let refused = ask(&one_key).await.unwrap_err().to_string();
    assert!(refused.contains("proofInvalid"), "{refused}");
    assert_eq!(took(), [1]);

    // Any other refusal is final, and is not taken for one of the proof.
    let keys = requester_keys(&client, CLIENT);
    host.own_posture().note(CryptoPosture::Classical, None);
    let refused = send_request(LIST, CLIENT, &keys, &service, json!({ "nope": 1 }))
        .await
        .map(|reply| reply.type_uri.is_response());
    assert!(!matches!(refused, Ok(true)));
    assert_eq!(took(), [1]);
    // A service that asks for no more gets one proof.
    ask(&keys).await.expect("answered");
    assert_eq!(took(), [1]);

    knows(&client, &declares_pq(&host_doc), HOST).await;
    ask(&keys).await.expect("answered");
    assert_eq!(took(), [2], "the service declares pq");
    knows(&client, &host_doc, HOST).await;
    knows(&client, &declares_pq(&client_doc), CLIENT).await;
    ask(&keys).await.expect("answered");
    assert_eq!(took(), [2], "the client declares pq");
}

#[tokio::test]
async fn passkey_session_key_signing_for_its_subject_is_accepted() {
    let h = harness().await;
    let admin = "did:web:alice.example";
    h.add_acl(admin, Role::Admin).await;
    let (_session_did, session_pk, session_key) = did_key_signer(2);
    let tok = token(&h, admin, Some(session_pk)).await;

    let doc = sign_as(list_doc(Some(admin)), &session_key).await;
    let (status, body) = post(&h, &tok, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], format!("{LIST}#response"));
}

/// The passkey shape the Web UI used to send — no `issuer` — is refused: the
/// document must say who it is from.
#[tokio::test]
async fn passkey_document_without_issuer_is_refused() {
    let h = harness().await;
    let admin = "did:web:alice.example";
    h.add_acl(admin, Role::Admin).await;
    let (_session_did, session_pk, session_key) = did_key_signer(2);
    let tok = token(&h, admin, Some(session_pk)).await;

    let doc = sign_as(list_doc(None), &session_key).await;
    let (status, body) = post(&h, &tok, &doc).await;
    assert_ne!(status, StatusCode::OK, "{body}");
}

/// A session key can only ever act for its own session's subject.
#[tokio::test]
async fn passkey_session_key_cannot_act_for_another_issuer() {
    let h = harness().await;
    let alice = "did:web:alice.example";
    let admin = "did:web:admin.example";
    h.add_acl(alice, Role::Owner).await;
    h.add_acl(admin, Role::Admin).await;
    let (_session_did, session_pk, session_key) = did_key_signer(2);
    let tok = token(&h, alice, Some(session_pk)).await;

    let doc = sign_as(list_doc(Some(admin)), &session_key).await;
    let (status, body) = post(&h, &tok, &doc).await;
    assert_ne!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn unsigned_privileged_document_is_refused() {
    let h = harness().await;
    let admin = "did:web:admin.example";
    h.add_acl(admin, Role::Admin).await;
    let tok = token(&h, admin, None).await;

    let (status, body) = post(&h, &tok, &list_doc(Some(admin))).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["code"], "proofRequired", "{body}");
}

/// HTTPS replies are signed by the control plane for the caller, like every
/// other transport's.
#[tokio::test]
async fn https_reply_is_signed_by_the_control_plane() {
    use did_hosting_common::server::identity::ServiceIdentity;
    use did_hosting_common::server::trust_tasks::verify_sender_bound;
    use did_hosting_control::test_support::TestServerOptions;

    let (control, _, control_key) = did_key_signer(80);
    let mut h = TestServer::start_with(TestServerOptions {
        server_did: Some(Some(control.clone())),
        ..TestServerOptions::default()
    })
    .await;
    let verifier = Arc::new(TransportBoundVerifier::with_resolver(Arc::new(
        DidKeyResolver,
    )));
    h.state.trust_tasks_verifier = Some(verifier.clone());
    h.state.identity = Some(
        ServiceIdentity::from_signing_secret(&control, control_key)
            .await
            .unwrap(),
    );
    let (admin, _, key) = did_key_signer(1);
    h.add_acl(&admin, Role::Admin).await;
    let tok = token(&h, &admin, None).await;

    let mut doc = list_doc(Some(&admin));
    doc["recipient"] = json!(control);
    let (status, body) = post(&h, &tok, &sign_as(doc, &key).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let reply: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(body).unwrap();
    verify_sender_bound(&reply, Some(&control), None, &admin, &verifier)
        .await
        .expect("HTTPS reply is signed by the control plane for the caller");
}

/// POST a stats-sync document to the HTTPS binding with no bearer token, and
/// whether it was answered with the task's `#response`.
async fn post_stats(h: &TestServer, doc: &Value) -> bool {
    let resp = h
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(doc).unwrap()))
                .unwrap(),
        )
        .await
        .expect("router responds");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    body["type"]
        .as_str()
        .is_some_and(|t| t.ends_with("/server/stats-sync/0.1#response"))
}

/// HTTPS stats sync is a signed document from a Service-role server, on the
/// one Trust Task binding; there is no bearer token and nothing else is
/// accepted.
#[tokio::test]
async fn https_stats_sync_requires_a_signed_document_from_a_service() {
    let h = harness().await;
    let (edge, _, key) = did_key_signer(33);
    h.add_acl(&edge, Role::Service).await;
    let stats = |issuer: &str| {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/did-management/server/stats-sync/0.1",
            "issuer": issuer,
            "recipient": CONTROL,
            "issuedAt": affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap(),
            "payload": {
                "instanceId": issuer.replace(':', "_"),
                "perMnemonic": [],
                "ext": { "vnd.affinidi.webvh": { "seq": 1 } },
            },
        })
    };

    assert!(!post_stats(&h, &stats(&edge)).await, "unsigned");
    assert!(
        post_stats(&h, &sign_as(stats(&edge), &key).await).await,
        "signed by the Service"
    );

    let (owner, _, owner_key) = did_key_signer(34);
    h.add_acl(&owner, Role::Owner).await;
    assert!(
        !post_stats(&h, &sign_as(stats(&owner), &owner_key).await).await,
        "signed, but not a Service"
    );
}
