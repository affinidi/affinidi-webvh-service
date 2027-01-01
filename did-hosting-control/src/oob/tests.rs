//! The `auth/oob/*` state machine and its checks, driven with real Ed25519
//! `did:key` signatures (starter, approver, member and service) through the
//! repo's own `TransportBoundVerifier`, and a fake clock.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use affinidi_data_integrity::DidKeyResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use async_trait::async_trait;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use serde_json::{Value, json};
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};

use super::service::*;
use super::store::OobStore;
use super::types::*;
use crate::signing::test_util::did_key_signer;

const ORIGIN: &str = "https://control.example.com";

struct Key {
    did: String,
    secret: Secret,
}

fn key(seed: u8) -> Key {
    let (did, secret) = did_key_signer(&[seed; 32]);
    Key { did, secret }
}

struct TestEnv {
    now: AtomicU64,
    verifier: TransportBoundVerifier,
    allowed: Mutex<HashSet<String>>,
    service: Key,
    /// How often the member verifier was reached (DID resolution).
    verifier_calls: AtomicUsize,
}

#[async_trait]
impl OobEnv for TestEnv {
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
    fn member_verifier(&self) -> Option<&TransportBoundVerifier> {
        self.verifier_calls.fetch_add(1, Ordering::SeqCst);
        Some(&self.verifier)
    }
    async fn is_allowed(&self, did: &str) -> bool {
        self.allowed.lock().unwrap().contains(did)
    }
    async fn display_name(&self, _did: &str) -> Option<String> {
        Some("Alice".into())
    }
    async fn sign(&self, unsigned: Value, purpose: &str) -> Result<Value, String> {
        sign(unsigned, &self.service.secret, purpose)
            .await
            .ok_or("sign".into())
    }
}

async fn sign(unsigned: Value, secret: &Secret, purpose: &str) -> Option<Value> {
    sign_trust_task(
        &unsigned,
        secret,
        SignOptions::new()
            .with_proof_purpose(purpose)
            .with_cryptosuite(CryptoSuite::EddsaJcs2022),
    )
    .await
    .ok()
}

struct World {
    env: TestEnv,
    svc: OobService,
    starter: Key,
    approver: Key,
    member: Key,
}

fn real_now() -> u64 {
    did_hosting_common::server::auth::session::now_epoch()
}

fn world() -> World {
    let service = key(1);
    let member = key(4);
    let env = TestEnv {
        now: AtomicU64::new(real_now()),
        verifier: TransportBoundVerifier::with_resolver(Arc::new(DidKeyResolver)),
        allowed: Mutex::new(HashSet::from([member.did.clone()])),
        verifier_calls: AtomicUsize::new(0),
        service,
    };
    let mut config = OobConfig::new(
        env.service.did.clone(),
        "control.example.com".into(),
        ORIGIN.into(),
    );
    config.redeem_hold = Duration::from_millis(50);
    World {
        svc: OobService::new(config),
        env,
        starter: key(2),
        approver: key(3),
        member,
    }
}

impl World {
    fn service_did(&self) -> String {
        self.env.service.did.clone()
    }

    async fn doc(&self, signer: &Key, type_uri: &str, payload: Value, purpose: &str) -> Value {
        let unsigned = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": signer.did,
            "recipient": self.service_did(),
            "issuedAt": rfc3339(self.env.now()),
            "payload": payload,
        });
        sign(unsigned, &signer.secret, purpose).await.unwrap()
    }

    async fn send(&self, doc: Value) -> (u16, Value) {
        self.send_from(doc, "203.0.113.7").await
    }

    async fn send_from(&self, doc: Value, ip: &str) -> (u16, Value) {
        let conn = Connection {
            ip: Some(ip.into()),
            address_key: Some(ip.into()),
            location: None,
            browser: Some("Firefox".into()),
            os: Some("macOS".into()),
        };
        match self.svc.handle(&self.env, doc, &conn).await {
            OobReply::Document { status, body } => (status, body),
            OobReply::Approved { session, .. } => (
                200,
                json!({ "approved": session.subject, "sessionKey": session.session_key,
                        "notAfter": session.not_after, "displayName": session.display_name }),
            ),
        }
    }

    async fn request(&self) -> String {
        let d = self
            .doc(
                &self.starter,
                TYPE_REQUEST,
                json!({"purpose": "login", "mode": "scan"}),
                "assertionMethod",
            )
            .await;
        let (status, body) = self.send(d).await;
        assert_eq!(status, 200, "{body}");
        assert!(
            body["payload"]["claimClosesAt"].is_string(),
            "an RFC 3339 instant"
        );
        body["payload"]["requestId"].as_str().unwrap().to_string()
    }

    async fn claim_doc(&self, request_id: &str, parent: Option<&str>) -> Value {
        let mut unsigned = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": TYPE_CLAIM,
            "issuer": self.approver.did,
            "recipient": self.service_did(),
            "issuedAt": rfc3339(self.env.now()),
            "payload": {"requestId": request_id},
        });
        if let Some(p) = parent {
            unsigned["parentThreadId"] = json!(p);
        }
        sign(unsigned, &self.approver.secret, "authentication")
            .await
            .unwrap()
    }

    async fn claim(&self, request_id: &str) -> Value {
        let d = self.claim_doc(request_id, Some(request_id)).await;
        let (status, body) = self.send(d).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    /// The number, as the starter learns it from a pending redeem.
    async fn number(&self, request_id: &str) -> String {
        let d = self
            .doc(
                &self.starter,
                TYPE_REDEEM,
                json!({"requestId": request_id}),
                "assertionMethod",
            )
            .await;
        let (status, body) = self.send(d).await;
        assert_eq!(code(&body), "pending", "{status} {body}");
        body["payload"]["details"]["matchNumber"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn identify(&self, signer: &Key, request_id: &str, number: &str, purpose: &str) -> Value {
        self.doc(
            signer,
            TYPE_IDENTIFY,
            json!({"requestId": request_id, "approverKey": self.approver.did, "enteredNumber": number}),
            purpose,
        )
        .await
    }

    async fn prove_with(&self, identify: Value) -> (u16, Value) {
        let d = self
            .doc(
                &self.approver,
                TYPE_PROVE,
                json!({"identify": identify}),
                "authentication",
            )
            .await;
        self.send(d).await
    }

    async fn prove(&self, request_id: &str) -> Value {
        let n = self.number(request_id).await;
        let id = self
            .identify(&self.member, request_id, &n, "authentication")
            .await;
        let (status, body) = self.prove_with(id).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    async fn grant(&self, request_id: &str, step2: &Value, decision: &str, purpose: &str) -> Value {
        self.doc(
            &self.member,
            TYPE_GRANT,
            json!({
                "requestId": request_id,
                "decision": decision,
                "sessionKey": self.starter.did,
                "approverKey": self.approver.did,
                "origin": ORIGIN,
                "contextDigest": context_digest(step2),
                "sessionEndsAt": rfc3339(self.env.now() + 3600),
            }),
            purpose,
        )
        .await
    }

    async fn respond_with(&self, grant: Value) -> (u16, Value) {
        let d = self
            .doc(
                &self.approver,
                TYPE_RESPOND,
                json!({"grant": grant}),
                "authentication",
            )
            .await;
        self.send(d).await
    }

    async fn redeem(&self, request_id: &str) -> (u16, Value) {
        let d = self
            .doc(
                &self.starter,
                TYPE_REDEEM,
                json!({"requestId": request_id}),
                "assertionMethod",
            )
            .await;
        self.send(d).await
    }

    fn state(&self, request_id: &str) -> OobState {
        self.svc.store().get(request_id).unwrap().state
    }

    fn advance(&self, secs: u64) {
        self.env.now.fetch_add(secs, Ordering::SeqCst);
    }
}

/// The code's last segment: `auth/oob/redeem:pending` → `pending`. The full
/// wire codes are pinned in `error_codes_follow_the_schemas`.
fn code(body: &Value) -> &str {
    let c = body["payload"]["code"].as_str().unwrap_or("");
    c.rsplit(':').next().unwrap_or(c)
}

/// Verify a service response the way a wallet would: `did:key` issuer,
/// expected proof purpose.
async fn assert_signed(body: &Value, purpose: &str) {
    assert_eq!(body["proof"]["proofPurpose"], purpose, "{body}");
    let doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(body.clone()).unwrap();
    let v = TransportBoundVerifier::with_resolver(Arc::new(DidKeyResolver));
    trust_tasks_rs::ProofVerifier::verify(&v, &doc)
        .await
        .expect("service signature verifies");
}

// ---- the whole flow --------------------------------------------------------

/// The location the connection was given when the request was made (from the
/// local GeoIP database, `crate::geoip`) is what step 2 shows the approver.
#[tokio::test]
async fn step_2_shows_the_requests_location() {
    let w = world();
    let d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    let conn = Connection {
        ip: Some("203.0.113.7".into()),
        address_key: Some("203.0.113.7".into()),
        location: Some("Vienna, AT".into()),
        browser: Some("Firefox".into()),
        os: Some("macOS".into()),
    };
    let OobReply::Document { status, body } = w.svc.handle(&w.env, d, &conn).await else {
        panic!("a request is answered with a document");
    };
    assert_eq!(status, 200, "{body}");
    let rid = body["payload"]["requestId"].as_str().unwrap().to_string();

    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    assert_eq!(step2["payload"]["requester"]["location"], "Vienna, AT");
}

#[tokio::test]
async fn sign_in_end_to_end() {
    let w = world();
    let rid = w.request().await;
    assert_eq!(rid.len(), 22, "16 bytes, unpadded base64url");
    assert_eq!(w.state(&rid), OobState::Pending);

    let step1 = w.claim(&rid).await;
    assert_signed(&step1, "assertionMethod").await;
    let p1 = &step1["payload"];
    assert_eq!(p1["requestId"], rid);
    assert_eq!(p1["service"]["did"], w.service_did());
    assert_eq!(p1["origin"], ORIGIN);
    assert_eq!(p1["purpose"], "login");
    assert!(p1["decisionClosesAt"].is_string(), "an RFC 3339 instant");
    assert!(
        p1.get("sessionKey").is_none(),
        "step 1 says nothing about the starter"
    );
    assert_eq!(w.state(&rid), OobState::Claimed);

    let step2 = w.prove(&rid).await;
    assert_signed(&step2, "assertionMethod").await;
    let p2 = &step2["payload"];
    assert_eq!(p2["sessionKey"], w.starter.did);
    assert_eq!(p2["identifiedAs"], w.member.did);
    assert_eq!(p2["requester"]["sameNetwork"], true);
    assert_eq!(p2["requester"]["location"], "unknown");
    assert_eq!(w.state(&rid), OobState::Identified);
    assert_eq!(
        w.svc.store().get(&rid).unwrap().step2_digest.unwrap(),
        context_digest(&step2),
        "the stored digest is of the signed step 2 response"
    );

    let grant = w.grant(&rid, &step2, "approve", "assertionMethod").await;
    let (status, ok) = w.respond_with(grant).await;
    assert_eq!(status, 200, "{ok}");
    assert_eq!(ok["payload"], json!({"status": "approved"}));
    // The wallet refuses any reply not signed for `assertionMethod` (C5).
    assert_signed(&ok, "assertionMethod").await;
    assert!(
        ok["payload"].get("tokens").is_none(),
        "no session material to the approver"
    );
    assert_eq!(w.state(&rid), OobState::Approved);

    let (status, session) = w.redeem(&rid).await;
    assert_eq!(status, 200, "{session}");
    assert_eq!(session["approved"], w.member.did);
    assert_eq!(session["sessionKey"], w.starter.did);
    assert!(session["notAfter"].as_u64().unwrap() <= w.env.now() + 3600);
    assert_eq!(w.state(&rid), OobState::Consumed);

    // One redemption.
    let (_, again) = w.redeem(&rid).await;
    assert_eq!(code(&again), "requestExpired");
}

// ---- signingScope, and the carried grant's version -----------------------

/// A grant, with `extra` merged into its payload and signed as `grant_type`.
async fn grant_at(w: &World, rid: &str, step2: &Value, grant_type: &str, extra: Value) -> Value {
    let mut payload = json!({
        "requestId": rid,
        "decision": "approve",
        "sessionKey": w.starter.did,
        "approverKey": w.approver.did,
        "origin": ORIGIN,
        "contextDigest": context_digest(step2),
        "sessionEndsAt": rfc3339(w.env.now() + 3600),
    });
    for (k, v) in extra.as_object().unwrap() {
        payload[k] = v.clone();
    }
    w.doc(&w.member, grant_type, payload, "assertionMethod")
        .await
}

/// Step 2 offers no signing scope (this service delegates none).
#[tokio::test]
async fn step2_offers_no_signing_scope() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    assert_eq!(step2["type"], format!("{TYPE_PROVE}#response"));
    assert!(
        step2["payload"].get("signingScope").is_none(),
        "nothing is offered for delegation: {step2}"
    );
    assert!(step2["payload"]["decisionClosesAt"].is_string());
}

/// A grant may only copy step 2's scope; claiming one nobody offered is a
/// context mismatch, and declines the request.
#[tokio::test]
async fn a_grant_claiming_an_unoffered_signing_scope_is_refused() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = grant_at(
        &w,
        &rid,
        &step2,
        TYPE_GRANT,
        json!({"signingScope": ["did-management"]}),
    )
    .await;
    let (status, body) = w.respond_with(grant).await;
    assert_eq!(code(&body), "contextMismatch", "{status} {body}");
    assert_eq!(w.state(&rid), OobState::Declined);
}

/// `respond/0.3` carries a `grant/0.3` only: an older grant is refused.
#[tokio::test]
async fn an_older_grant_is_refused() {
    for grant_type in [
        "https://trusttasks.org/spec/auth/oob/grant/0.1",
        "https://trusttasks.org/spec/auth/oob/grant/0.2",
    ] {
        let w = world();
        let rid = w.request().await;
        w.claim(&rid).await;
        let step2 = w.prove(&rid).await;
        let grant = grant_at(&w, &rid, &step2, grant_type, json!({})).await;
        let (_, body) = w.respond_with(grant).await;
        assert_eq!(code(&body), "notAuthorized", "{grant_type}: {body}");
        assert_eq!(w.state(&rid), OobState::Declined);
    }
}

/// The state machine serves only the latest version of each task.
#[tokio::test]
async fn older_versions_are_not_served() {
    let w = world();
    let d = w
        .doc(
            &w.starter,
            "https://trusttasks.org/spec/auth/oob/request/0.1",
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    let (status, body) = w.send(d).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(code(&body), "malformedRequest");
}

#[tokio::test]
async fn redeem_long_poll_wakes_on_approval() {
    let mut w = world();
    w.svc.config.redeem_hold = Duration::from_secs(10);
    let w = Arc::new(w);
    let rid = w.request().await;
    w.claim(&rid).await;
    // Read from the store: a pending redeem would hold for the full 10 s.
    let n = w.svc.store().get(&rid).unwrap().match_number.unwrap();
    let id = w.identify(&w.member, &rid, &n, "authentication").await;
    let (_, step2) = w.prove_with(id).await;

    let poller = {
        let w = w.clone();
        let rid = rid.clone();
        tokio::spawn(async move { w.redeem(&rid).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    let grant = w.grant(&rid, &step2, "approve", "assertionMethod").await;
    w.respond_with(grant).await;
    let (status, body) = poller.await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "woken, not timed out"
    );
}

#[tokio::test]
async fn redeem_hands_over_the_number_as_soon_as_the_request_is_claimed() {
    let mut w = world();
    w.svc.config.redeem_hold = Duration::from_secs(10);
    let w = Arc::new(w);
    let rid = w.request().await;

    // A poll open before the claim wakes on it and returns the number.
    let poller = {
        let w = w.clone();
        let rid = rid.clone();
        tokio::spawn(async move { w.redeem(&rid).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    w.claim(&rid).await;
    let (_, body) = poller.await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "not held to the end"
    );
    assert_eq!(code(&body), "pending");
    let n = w.svc.store().get(&rid).unwrap().match_number.unwrap();
    assert_eq!(body["payload"]["details"]["matchNumber"], json!(n));

    // Delivered once: the next poll holds rather than spinning.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), w.redeem(&rid))
            .await
            .is_err(),
        "the second poll holds"
    );
}

#[tokio::test]
async fn a_poll_started_after_the_claim_gets_the_number_at_once() {
    let mut w = world();
    w.svc.config.redeem_hold = Duration::from_secs(10);
    let rid = w.request().await;
    w.claim(&rid).await;
    let started = std::time::Instant::now();
    let n = w.number(&rid).await;
    assert!(started.elapsed() < Duration::from_secs(2), "not held");
    assert_eq!(n, w.svc.store().get(&rid).unwrap().match_number.unwrap());
}

// ---- request ----------------------------------------------------------------

#[tokio::test]
async fn request_refuses_other_purposes_modes_and_keys() {
    let w = world();
    let d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "step-up", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.send(d).await.1), "purposeUnsupported");
    let d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "push"}),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.send(d).await.1), "modeUnsupported");

    // Not a did:key.
    let mut d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    d["issuer"] = json!("did:webvh:abc:example.com");
    assert_eq!(code(&w.send(d).await.1), "keyUnsupported");

    // Addressed elsewhere.
    let unsigned = json!({
        "id": "urn:uuid:1", "type": TYPE_REQUEST, "issuer": w.starter.did,
        "recipient": "did:example:other", "issuedAt": rfc3339(w.env.now()),
        "payload": {"purpose": "login", "mode": "scan"},
    });
    let d = sign(unsigned, &w.starter.secret, "assertionMethod")
        .await
        .unwrap();
    assert_eq!(code(&w.send(d).await.1), "notAuthorized");
}

#[tokio::test]
async fn a_tampered_or_replayed_document_is_refused() {
    let w = world();
    let mut d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    let replay = d.clone();
    assert_eq!(w.send(d.clone()).await.0, 200);
    assert_eq!(
        code(&w.send(replay).await.1),
        "notAuthorized",
        "replayed id"
    );

    d["id"] = json!("urn:uuid:tampered");
    assert_eq!(
        code(&w.send(d).await.1),
        "notAuthorized",
        "signature no longer covers it"
    );

    // Stale.
    let d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    w.advance(MAX_DOCUMENT_AGE_SECS + 1);
    assert_eq!(code(&w.send(d).await.1), "notAuthorized");
}

// ---- claim ------------------------------------------------------------------

#[tokio::test]
async fn claim_needs_parent_thread_id_equal_to_request_id() {
    let w = world();
    let rid = w.request().await;
    let d = w.claim_doc(&rid, None).await;
    assert_eq!(code(&w.send(d).await.1), "malformedRequest");
    let d = w.claim_doc(&rid, Some("AAAAAAAAAAAAAAAAAAAAAA")).await;
    assert_eq!(code(&w.send(d).await.1), "malformedRequest");
    assert_eq!(
        w.state(&rid),
        OobState::Pending,
        "a failed claim changes nothing"
    );
    w.claim(&rid).await;
}

#[tokio::test]
async fn only_the_first_claim_succeeds() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let other = key(9);
    let unsigned = json!({
        "id": "urn:uuid:second", "type": TYPE_CLAIM, "issuer": other.did,
        "recipient": w.service_did(), "issuedAt": rfc3339(w.env.now()),
        "parentThreadId": rid, "payload": {"requestId": rid},
    });
    let d = sign(unsigned, &other.secret, "authentication")
        .await
        .unwrap();
    let (status, body) = w.send(d).await;
    assert_eq!(status, 409);
    assert_eq!(code(&body), "alreadyClaimed");
    assert!(body["payload"].get("details").is_none(), "no details");
    assert_eq!(
        w.svc.store().get(&rid).unwrap().approver_key.unwrap(),
        w.approver.did,
        "the lock is unchanged"
    );
}

#[tokio::test]
async fn a_claim_for_no_live_request_does_not_spend_its_document_id() {
    let w = world();
    let rid = w.request().await;
    let missing = "BBBBBBBBBBBBBBBBBBBBBB";
    let doc_for = |request_id: &str| {
        json!({
            "id": "urn:uuid:same-id", "type": TYPE_CLAIM, "issuer": w.approver.did,
            "recipient": w.service_did(), "issuedAt": rfc3339(w.env.now()),
            "parentThreadId": request_id, "payload": {"requestId": request_id},
        })
    };
    let d = sign(doc_for(missing), &w.approver.secret, "authentication")
        .await
        .unwrap();
    let (status, _) = w.send(d).await;
    assert_ne!(status, 200, "no such request");
    // The same (issuer, id) is still unused, so nothing was remembered.
    let d = sign(doc_for(&rid), &w.approver.secret, "authentication")
        .await
        .unwrap();
    let (status, body) = w.send(d).await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn an_overlong_document_id_is_refused() {
    use super::service::MAX_DOCUMENT_ID_LEN;
    let w = world();
    let rid = w.request().await;
    let unsigned = json!({
        "id": "x".repeat(MAX_DOCUMENT_ID_LEN + 1), "type": TYPE_CLAIM,
        "issuer": w.approver.did, "recipient": w.service_did(),
        "issuedAt": rfc3339(w.env.now()),
        "parentThreadId": rid, "payload": {"requestId": rid},
    });
    let d = sign(unsigned, &w.approver.secret, "authentication")
        .await
        .unwrap();
    assert_eq!(code(&w.send(d).await.1), "malformedRequest");
    assert_eq!(w.state(&rid), OobState::Pending, "nothing changed");
}

#[tokio::test]
async fn claim_window_closes() {
    let w = world();
    let rid = w.request().await;
    w.advance(121);
    let d = w.claim_doc(&rid, Some(&rid)).await;
    assert_eq!(code(&w.send(d).await.1), "requestExpired");
    assert_eq!(w.state(&rid), OobState::Expired);
}

#[tokio::test]
async fn an_unknown_request_is_not_found() {
    let w = world();
    let rid = "AAAAAAAAAAAAAAAAAAAAAA";
    let d = w.claim_doc(rid, Some(rid)).await;
    let (status, body) = w.send(d).await;
    assert_eq!((status, code(&body)), (404, "requestNotFound"));
}

// ---- prove ------------------------------------------------------------------

#[tokio::test]
async fn prove_from_someone_other_than_the_claimant_changes_nothing() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let id = w.identify(&w.member, &rid, &n, "authentication").await;
    let intruder = key(8);
    let d = w
        .doc(
            &intruder,
            TYPE_PROVE,
            json!({"identify": id}),
            "authentication",
        )
        .await;
    assert_eq!(code(&w.send(d).await.1), "notClaimant");
    assert_eq!(w.state(&rid), OobState::Claimed);
}

#[tokio::test]
async fn a_non_member_is_refused_before_any_did_resolution() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let stranger = key(7);
    let id = w.identify(&stranger, &rid, &n, "authentication").await;
    let (status, body) = w.prove_with(id).await;
    assert_eq!((status, code(&body)), (403, "notAuthorized"));
    assert_eq!(
        w.env.verifier_calls.load(Ordering::SeqCst),
        0,
        "no DID resolution"
    );
    assert_eq!(w.state(&rid), OobState::Declined, "one attempt");
}

#[tokio::test]
async fn identify_must_be_signed_for_authentication() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let id = w.identify(&w.member, &rid, &n, "assertionMethod").await;
    let (_, body) = w.prove_with(id).await;
    assert_eq!(code(&body), "notAuthorized");
    assert_eq!(w.state(&rid), OobState::Declined);
}

#[tokio::test]
async fn identify_must_name_the_lock() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let id = w
        .doc(
            &w.member,
            TYPE_IDENTIFY,
            json!({"requestId": rid, "approverKey": key(8).did, "enteredNumber": n}),
            "authentication",
        )
        .await;
    assert_eq!(code(&w.prove_with(id).await.1), "notAuthorized");
    assert_eq!(w.state(&rid), OobState::Declined);
}

#[tokio::test]
async fn a_wrong_number_declines_the_request() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let wrong = format!("{:02}", (n.parse::<u8>().unwrap() + 1) % 100);
    let id = w.identify(&w.member, &rid, &wrong, "authentication").await;
    assert_eq!(code(&w.prove_with(id).await.1), "numberMismatch");
    assert_eq!(w.state(&rid), OobState::Declined);
    // No second try.
    let id = w.identify(&w.member, &rid, &n, "authentication").await;
    assert_eq!(code(&w.prove_with(id).await.1), "requestExpired");
    let (_, body) = w.redeem(&rid).await;
    assert_eq!(code(&body), "declined");
    assert_eq!(body["payload"]["details"]["state"], "declined");
}

#[tokio::test]
async fn identify_payload_has_no_extra_members() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let id = w
        .doc(
            &w.member,
            TYPE_IDENTIFY,
            json!({"requestId": rid, "approverKey": w.approver.did, "enteredNumber": n, "ext": {}}),
            "authentication",
        )
        .await;
    assert_eq!(code(&w.prove_with(id).await.1), "notAuthorized");
}

#[tokio::test]
async fn the_decision_window_closes() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    w.advance(121);
    let id = w.identify(&w.member, &rid, &n, "authentication").await;
    assert_eq!(code(&w.prove_with(id).await.1), "requestExpired");
    assert_eq!(w.state(&rid), OobState::Expired);
    assert!(
        w.svc.store().get(&rid).unwrap().start_network.is_none(),
        "IP dropped"
    );
}

// ---- respond ----------------------------------------------------------------

#[tokio::test]
async fn grant_must_be_signed_for_assertion_method() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = w.grant(&rid, &step2, "approve", "authentication").await;
    assert_eq!(code(&w.respond_with(grant).await.1), "notAuthorized");
    assert_eq!(w.state(&rid), OobState::Declined);
}

#[tokio::test]
async fn grant_must_match_the_step_2_context() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let mut other = step2.clone();
    other["payload"]["requester"]["browser"] = json!("Chrome");
    let grant = w.grant(&rid, &other, "approve", "assertionMethod").await;
    assert_eq!(code(&w.respond_with(grant).await.1), "contextMismatch");
    assert_eq!(w.state(&rid), OobState::Declined);
}

#[tokio::test]
async fn grant_must_name_the_starter_key() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = w
        .doc(
            &w.member,
            TYPE_GRANT,
            json!({
                "requestId": rid, "decision": "approve", "sessionKey": key(8).did,
                "approverKey": w.approver.did, "origin": ORIGIN,
                "contextDigest": context_digest(&step2), "sessionEndsAt": rfc3339(w.env.now() + 60),
            }),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.respond_with(grant).await.1), "contextMismatch");
}

#[tokio::test]
async fn grant_from_another_did_is_refused() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let other = key(6);
    w.env.allowed.lock().unwrap().insert(other.did.clone());
    let grant = w
        .doc(
            &other,
            TYPE_GRANT,
            json!({
                "requestId": rid, "decision": "approve", "sessionKey": w.starter.did,
                "approverKey": w.approver.did, "origin": ORIGIN,
                "contextDigest": context_digest(&step2), "sessionEndsAt": rfc3339(w.env.now() + 60),
            }),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.respond_with(grant).await.1), "notAuthorized");
}

#[tokio::test]
async fn a_member_removed_before_respond_is_refused() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    w.env.allowed.lock().unwrap().clear();
    let grant = w.grant(&rid, &step2, "approve", "assertionMethod").await;
    assert_eq!(code(&w.respond_with(grant).await.1), "notAuthorized");
}

#[tokio::test]
async fn a_declining_grant_ends_the_request() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = w.grant(&rid, &step2, "decline", "assertionMethod").await;
    let (status, body) = w.respond_with(grant).await;
    assert_eq!(status, 200);
    assert_eq!(body["payload"], json!({"status": "declined"}));
    assert_eq!(w.state(&rid), OobState::Declined);
    let (_, body) = w.redeem(&rid).await;
    assert_eq!(code(&body), "declined");
}

/// `sessionEndsAt` is an RFC 3339 instant: 0.2's integer epoch seconds are
/// refused.
#[tokio::test]
async fn grant_refuses_an_epoch_session_end() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = grant_at(
        &w,
        &rid,
        &step2,
        TYPE_GRANT,
        json!({"sessionEndsAt": w.env.now() + 600}),
    )
    .await;
    assert_eq!(code(&w.respond_with(grant).await.1), "notAuthorized");
    assert_eq!(w.state(&rid), OobState::Declined);
}

/// The old member name is not read: a grant carrying `notAfter` (and no
/// `sessionEndsAt`) is refused.
#[tokio::test]
async fn grant_refuses_the_old_not_after() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let mut grant = grant_at(&w, &rid, &step2, TYPE_GRANT, json!({})).await;
    let p = grant["payload"].as_object_mut().unwrap();
    p.remove("sessionEndsAt");
    p.insert("notAfter".into(), json!(w.env.now() + 600));
    let grant = w
        .doc(
            &w.member,
            TYPE_GRANT,
            grant["payload"].clone(),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.respond_with(grant).await.1), "notAuthorized");
}

// ---- redeem and cancel --------------------------------------------------------

#[tokio::test]
async fn only_the_starter_can_redeem() {
    let w = world();
    let rid = w.request().await;
    let d = w
        .doc(
            &key(8),
            TYPE_REDEEM,
            json!({"requestId": rid}),
            "assertionMethod",
        )
        .await;
    assert_eq!(code(&w.send(d).await.1), "notStarter");
}

#[tokio::test]
async fn pending_redeem_reports_state_and_number_only_once_claimed() {
    let w = world();
    let rid = w.request().await;
    let (_, body) = w.redeem(&rid).await;
    assert_eq!(code(&body), "pending");
    assert_eq!(body["payload"]["details"], json!({"state": "pending"}));
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    assert_eq!(n.len(), 2);
}

#[tokio::test]
async fn one_open_poll_per_request() {
    let mut w = world();
    w.svc.config.redeem_hold = Duration::from_secs(2);
    let w = Arc::new(w);
    let rid = w.request().await;
    let first = {
        let (w, rid) = (w.clone(), rid.clone());
        tokio::spawn(async move { w.redeem(&rid).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, body) = w.redeem(&rid).await;
    assert_eq!((status, code(&body)), (429, "rateLimited"));
    first.abort();
    let _ = first.await;
    // The guard is released when the poll goes away.
    let mut w = Arc::try_unwrap(w).ok().unwrap();
    w.svc.config.redeem_hold = Duration::from_millis(10);
    assert_eq!(code(&w.redeem(&rid).await.1), "pending");
}

#[tokio::test]
async fn a_member_removed_before_redeem_gets_no_session_and_the_grant_is_spent() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = w.grant(&rid, &step2, "approve", "assertionMethod").await;
    assert_eq!(w.respond_with(grant).await.0, 200);
    assert_eq!(w.state(&rid), OobState::Approved);
    w.env.allowed.lock().unwrap().clear();
    let (status, body) = w.redeem(&rid).await;
    assert_eq!((status, code(&body)), (403, "notAuthorized"), "{body}");
    assert_eq!(w.state(&rid), OobState::Consumed, "spent in one step");
    // Re-admitting the member does not revive it.
    w.env.allowed.lock().unwrap().insert(w.member.did.clone());
    assert_eq!(code(&w.redeem(&rid).await.1), "requestExpired");
}

#[tokio::test]
async fn concurrent_redeems_of_one_approval_yield_one_session() {
    let w = Arc::new(world());
    let rid = w.request().await;
    w.claim(&rid).await;
    let step2 = w.prove(&rid).await;
    let grant = w.grant(&rid, &step2, "approve", "assertionMethod").await;
    assert_eq!(w.respond_with(grant).await.0, 200);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (w, rid) = (w.clone(), rid.clone());
        tasks.push(tokio::spawn(async move { w.redeem(&rid).await }));
    }
    let mut approved = 0;
    for t in tasks {
        let (_, body) = t.await.unwrap();
        if body.get("approved").is_some() {
            approved += 1;
        }
    }
    assert_eq!(approved, 1);
    assert_eq!(w.state(&rid), OobState::Consumed);
}

#[tokio::test]
async fn cancel_by_the_starter_is_seen_by_redeem() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let d = w
        .doc(
            &w.starter,
            TYPE_CANCEL,
            json!({"requestId": rid}),
            "assertionMethod",
        )
        .await;
    let (status, body) = w.send(d).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(w.state(&rid), OobState::Cancelled);
    let (_, body) = w.redeem(&rid).await;
    assert_eq!(code(&body), "declined");
    assert_eq!(body["payload"]["details"]["state"], "cancelled", "C9");
}

#[tokio::test]
async fn cancel_by_the_lock_holder_and_not_by_others() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let d = w
        .doc(
            &key(8),
            TYPE_CANCEL,
            json!({"requestId": rid}),
            "authentication",
        )
        .await;
    assert_eq!(code(&w.send(d).await.1), "notAuthorized");
    let d = w
        .doc(
            &w.approver,
            TYPE_CANCEL,
            json!({"requestId": rid}),
            "authentication",
        )
        .await;
    let (status, body) = w.send(d).await;
    assert_eq!(status, 200);
    assert_signed(&body, "assertionMethod").await;
    assert_eq!(w.state(&rid), OobState::Cancelled);
}

// ---- units --------------------------------------------------------------------

#[test]
fn compare_and_set_refuses_a_stale_version() {
    let store = OobStore::new();
    let now = 1_000;
    let rec = super::store::OobRecord {
        request_id: "r".into(),
        state: OobState::Pending,
        version: 0,
        purpose: "login".into(),
        origin: ORIGIN.into(),
        start_key: "k".into(),
        start_network: Some("ip".into()),
        location: "unknown".into(),
        browser: "unknown".into(),
        os: "unknown".into(),
        created_at: now,
        approver_key: None,
        match_number: None,
        match_number_delivered: false,
        identified_did: None,
        step2_digest: None,
        claim_deadline: now + 120,
        decision_deadline: None,
        grant: None,
        grant_not_after: None,
        finished_at: None,
    };
    store.create(rec.clone(), now).unwrap();
    assert!(store.compare_and_set(0, rec.next(OobState::Claimed, now)));
    assert!(
        !store.compare_and_set(0, rec.next(OobState::Claimed, now)),
        "lost race"
    );
    let cancelled = store.get("r").unwrap().next(OobState::Cancelled, now);
    assert!(
        cancelled.start_network.is_none(),
        "a final state drops the IP"
    );
    assert!(store.compare_and_set(1, cancelled));
    assert_eq!(store.record_count(), 1);
    // Swept once well past its end.
    let other = super::store::OobRecord {
        request_id: "s".into(),
        ..rec
    };
    store
        .create(other, now + super::store::FINISHED_RETENTION_SECS + 1)
        .unwrap();
    assert!(store.get("r").is_none());
}

fn pending_record(request_id: &str, now: u64) -> super::store::OobRecord {
    super::store::OobRecord {
        request_id: request_id.into(),
        state: OobState::Pending,
        version: 0,
        purpose: "login".into(),
        origin: ORIGIN.into(),
        start_key: "k".into(),
        start_network: Some("ip".into()),
        location: "unknown".into(),
        browser: "unknown".into(),
        os: "unknown".into(),
        created_at: now,
        approver_key: None,
        match_number: None,
        match_number_delivered: false,
        identified_did: None,
        step2_digest: None,
        claim_deadline: now + 120,
        decision_deadline: None,
        grant: None,
        grant_not_after: None,
        finished_at: None,
    }
}

#[test]
fn the_store_refuses_when_full_and_frees_room_by_sweeping() {
    use super::store::{CreateError, FINISHED_RETENTION_SECS, MAX_OPEN_REQUESTS};
    let store = OobStore::new();
    let now = 1_000;
    for i in 0..MAX_OPEN_REQUESTS {
        store
            .create(pending_record(&format!("r{i}"), now), now)
            .unwrap();
    }
    assert_eq!(
        store.create(pending_record("one-more", now), now),
        Err(CreateError::Full)
    );
    // Once their claim window and the retention have passed, they are swept
    // on the next write and the new request fits.
    let later = now + 120 + FINISHED_RETENTION_SECS + 1;
    store
        .create(pending_record("one-more", later), later)
        .unwrap();
    assert_eq!(store.record_count(), 1);
}

#[tokio::test]
async fn a_full_store_refuses_request_as_rate_limited() {
    use super::store::MAX_OPEN_REQUESTS;
    let w = world();
    let now = w.env.now();
    for i in 0..MAX_OPEN_REQUESTS {
        w.svc
            .store()
            .create(pending_record(&format!("r{i}"), now), now)
            .unwrap();
    }
    let d = w
        .doc(
            &w.starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
    let (status, body) = w.send(d).await;
    assert_eq!((status, code(&body)), (429, "rateLimited"), "{body}");
}

#[test]
fn the_replay_cache_is_bounded_and_fails_closed() {
    use super::store::{MAX_SEEN_DOCUMENTS, SeenError};
    let store = OobStore::new();
    let now = 1_000;
    for i in 0..MAX_SEEN_DOCUMENTS {
        store
            .remember_document("did:key:z", &i.to_string(), now + 600, now)
            .unwrap();
    }
    assert_eq!(
        store.remember_document("did:key:z", "new", now + 600, now),
        Err(SeenError::Full),
        "an id that cannot be remembered is refused, never accepted unremembered"
    );
    assert_eq!(
        store.remember_document("did:key:z", "0", now + 600, now),
        Err(SeenError::Replay)
    );
    // Room again once the remembered ids age out.
    store
        .remember_document("did:key:z", "new", now + 1_200, now + 601)
        .unwrap();
}

#[test]
fn polls_are_capped_per_request_per_address_and_overall() {
    use super::store::{MAX_OPEN_POLLS, PollRefused};
    let store = OobStore::new();
    let first = store.open_poll("r0", "a", 2).unwrap();
    assert_eq!(
        store.open_poll("r0", "b", 2).err(),
        Some(PollRefused::AlreadyOpen)
    );
    let _second = store.open_poll("r1", "a", 2).unwrap();
    assert_eq!(
        store.open_poll("r2", "a", 2).err(),
        Some(PollRefused::AddressCap)
    );
    drop(first);
    let _again = store.open_poll("r0", "a", 2).unwrap();

    // Spread over many addresses, the total is still capped.
    let mut held = Vec::new();
    for i in 2..MAX_OPEN_POLLS {
        held.push(
            store
                .open_poll(&format!("r{i}"), &format!("ip{i}"), 2)
                .unwrap(),
        );
    }
    assert_eq!(
        store.open_poll("last", "fresh", 2).err(),
        Some(PollRefused::Full)
    );
    held.pop();
    assert!(store.open_poll("last", "fresh", 2).is_ok());
}

#[test]
fn a_waiter_outliving_its_record_is_swept() {
    use super::store::FINISHED_RETENTION_SECS;
    let store = OobStore::new();
    let now = 1_000;
    store.create(pending_record("r", now), now).unwrap();
    let guard = store.open_poll("r", "a", 8).unwrap();
    let _ = store.waiter("r");
    let later = now + 120 + FINISHED_RETENTION_SECS + 1;
    store.sweep_now(later);
    assert!(store.get("r").is_none());
    assert_eq!(store.waiter_count(), 1, "kept while its poll is open");
    drop(guard);
    store.sweep_now(later);
    assert_eq!(store.waiter_count(), 0);
}

#[test]
fn overlong_windows_are_shortened_not_a_panic() {
    let mut config = OobConfig::new("did:key:z".into(), "x".into(), ORIGIN.into());
    config.claim_window_secs = 600;
    config.decision_window_secs = 181;
    let svc = OobService::new(config);
    assert_eq!(svc.config.claim_window_secs, MAX_WINDOW_SECS);
    assert_eq!(svc.config.decision_window_secs, MAX_WINDOW_SECS);
}

#[test]
fn context_digest_encodings_compare_by_bytes() {
    let v = json!({"b": 1, "a": [true, null]});
    let z = context_digest(&v);
    assert!(z.starts_with("zQm"), "{z}");
    let (_, bytes) = multibase::decode(&z).unwrap();
    let u = multibase::encode(multibase::Base::Base64Url, &bytes);
    let hex: String = bytes[2..].iter().map(|b| format!("{b:02x}")).collect();
    assert!(context_digests_equal(&z, &u));
    assert!(!context_digests_equal(&z, &hex), "C9: z or u only");
    assert!(!context_digests_equal(
        &z,
        &context_digest(&json!({"b": 2}))
    ));
    assert!(!context_digests_equal(&z, "nonsense"));
    let long = format!("z{}", "2".repeat(1024 * 1024));
    assert!(!context_digests_equal(&z, &long));
    // Key order does not matter: JCS.
    assert_eq!(z, context_digest(&json!({"a": [true, null], "b": 1})));
}

#[test]
fn user_agents_parse_coarsely() {
    use super::http::parse_user_agent;
    let mac_ff =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:131.0) Gecko/20100101 Firefox/131.0";
    assert_eq!(parse_user_agent(mac_ff), ("Firefox", "macOS"));
    let win_edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36 Edg/129.0";
    assert_eq!(parse_user_agent(win_edge), ("Edge", "Windows"));
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
    assert_eq!(parse_user_agent(iphone), ("Safari", "iOS"));
    assert_eq!(parse_user_agent(""), ("unknown", "unknown"));
}

#[test]
fn portal_endpoint_is_the_login_page_on_the_public_origin() {
    use super::http::sign_in_portal_endpoint;
    assert_eq!(
        sign_in_portal_endpoint("https://dids.example.org/some/path").unwrap(),
        "https://dids.example.org/login"
    );
    // No plain-http portal, loopback included: the `auth/oob` origin is
    // `https://` only.
    assert_eq!(sign_in_portal_endpoint("http://localhost:8530"), None);
    assert_eq!(sign_in_portal_endpoint("http://dids.example.org"), None);
}

#[test]
fn request_ids_are_22_url_safe_characters() {
    for _ in 0..50 {
        let id = new_request_id();
        assert_eq!(id.len(), 22);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
}

// ---- the HTTPS binding ----------------------------------------------------------

mod https {
    use super::*;
    use crate::control_tasks::harness;
    use axum::http::{HeaderMap, HeaderValue, header};
    use did_hosting_common::server::acl::Role;
    use did_hosting_common::server::auth::session::{
        get_session, get_session_by_refresh, now_epoch,
    };
    use http_body_util::BodyExt;

    const PORTAL: &str = "https://control.test";

    async fn post(
        state: &crate::server::AppState,
        doc: &Value,
        origin: Option<&str>,
    ) -> (u16, HeaderMap, Value) {
        let mut headers = HeaderMap::new();
        if let Some(o) = origin {
            headers.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0"),
        );
        let body = serde_json::to_vec(doc).unwrap();
        // Boxed, as the harness boxes its dispatch: a test awaiting several in
        // a row otherwise overflows a debug-build test thread's stack.
        let resp = Box::pin(crate::oob::http::maybe_handle(
            state,
            "198.51.100.4".parse().unwrap(),
            &headers,
            &body,
        ))
        .await
        .expect("an auth/oob document is handled here");
        let status = resp.status().as_u16();
        let h = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, h, serde_json::from_slice(&bytes).unwrap())
    }

    async fn doc(signer: &Key, type_uri: &str, payload: Value, purpose: &str) -> Value {
        doc_with(signer, type_uri, payload, purpose, None).await
    }

    async fn doc_with(
        signer: &Key,
        type_uri: &str,
        payload: Value,
        purpose: &str,
        parent: Option<&str>,
    ) -> Value {
        let mut unsigned = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": signer.did,
            "recipient": harness::CONTROL,
            "issuedAt": rfc3339(now_epoch()),
            "payload": payload,
        });
        if let Some(p) = parent {
            unsigned["parentThreadId"] = json!(p);
        }
        sign(unsigned, &signer.secret, purpose).await.unwrap()
    }

    #[tokio::test]
    async fn other_documents_pass_through() {
        let (state, _dir) = harness::state().await;
        let body =
            serde_json::to_vec(&json!({"type": "https://trusttasks.org/spec/server/info/0.1"}))
                .unwrap();
        assert!(
            crate::oob::http::maybe_handle(
                &state,
                "198.51.100.4".parse().unwrap(),
                &HeaderMap::new(),
                &body
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn request_only_from_the_portal_and_never_cached() {
        let (state, _dir) = harness::state().await;
        let starter = key(2);
        let req = doc(
            &starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
        let (status, h, body) = post(&state, &req, None).await;
        assert_eq!((status, code(&body)), (403, "notAuthorized"));
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");

        let req = doc(
            &starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
        let (status, _, body) = post(&state, &req, Some("https://evil.example")).await;
        assert_eq!((status, code(&body)), (403, "notAuthorized"));

        let req = doc(
            &starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
        let (status, h, body) = post(&state, &req, Some(PORTAL)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(body["proof"].is_object(), "replies are signed");
    }

    #[tokio::test]
    async fn request_needs_exactly_one_canonical_portal_origin() {
        let (state, _dir) = harness::state().await;
        let starter = key(2);
        let mut refused = vec![
            Some("null"),
            Some("https://control.test/"),
            Some("https://control.test/login"),
            Some("https://CONTROL.test"),
            Some("https://control.test:8080"),
            Some("http://control.test"),
            Some("https://user@control.test"),
            Some("https://control.test.evil.example"),
            Some("not a url"),
        ];
        refused.push(None);
        for origin in refused {
            let req = doc(
                &starter,
                TYPE_REQUEST,
                json!({"purpose": "login", "mode": "scan"}),
                "assertionMethod",
            )
            .await;
            let (status, _, body) = post(&state, &req, origin).await;
            assert_eq!(
                (status, code(&body)),
                (403, "notAuthorized"),
                "Origin {origin:?}"
            );
        }

        // Two Origin headers, even if one is the portal's.
        for pair in [[PORTAL, "https://evil.example"], [PORTAL, PORTAL]] {
            let req = doc(
                &starter,
                TYPE_REQUEST,
                json!({"purpose": "login", "mode": "scan"}),
                "assertionMethod",
            )
            .await;
            let mut headers = HeaderMap::new();
            for o in pair {
                headers.append(header::ORIGIN, HeaderValue::from_static(o));
            }
            let body = serde_json::to_vec(&req).unwrap();
            let resp = crate::oob::http::maybe_handle(
                &state,
                "198.51.100.5".parse().unwrap(),
                &headers,
                &body,
            )
            .await
            .unwrap();
            assert_eq!(resp.status().as_u16(), 403, "{pair:?}");
        }
    }

    #[test]
    fn the_portal_origin_is_never_opaque() {
        use crate::oob::http::{origin_is_portal, portal_origin};
        assert_eq!(
            portal_origin("https://dids.example.org:8443/x").unwrap().0,
            "https://dids.example.org:8443"
        );
        assert_eq!(
            portal_origin("https://dids.example.org:443/").unwrap().0,
            "https://dids.example.org",
            "the default port is not written"
        );
        // These would serialise as `null`, the Origin of a sandboxed frame.
        assert!(portal_origin("file:///srv/console").is_none());
        assert!(portal_origin("data:text/html,x").is_none());
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!origin_is_portal(&h, "null"));
    }

    #[tokio::test]
    async fn request_has_a_global_ceiling_across_addresses() {
        use crate::oob::http::{GLOBAL_REQUEST_MAX_PER_MINUTE, REQUEST_MAX_PER_MINUTE};
        let (state, _dir) = harness::state().await;
        let starter = key(2);
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from_static(PORTAL));
        // A refused origin does not spend the global budget.
        let req = doc(
            &starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
        let (status, _, _) = post(&state, &req, Some("https://evil.example")).await;
        assert_eq!(status, 403);

        let send = async |n: u64| {
            // Spread over addresses, each under its own limit.
            let ip: std::net::IpAddr = format!(
                "10.{}.{}.1",
                n / REQUEST_MAX_PER_MINUTE / 256,
                (n / REQUEST_MAX_PER_MINUTE) % 256
            )
            .parse()
            .unwrap();
            let req = doc(
                &starter,
                TYPE_REQUEST,
                json!({"purpose": "login", "mode": "scan"}),
                "assertionMethod",
            )
            .await;
            let body = serde_json::to_vec(&req).unwrap();
            let resp = crate::oob::http::maybe_handle(&state, ip, &headers, &body)
                .await
                .unwrap();
            resp.status().as_u16()
        };
        // The whole allowance is admitted at once; past it the ceiling holds,
        // letting through only what refilled while the test ran (one request
        // every 60 s / the ceiling).
        let started = std::time::Instant::now();
        for n in 0..GLOBAL_REQUEST_MAX_PER_MINUTE {
            assert_eq!(send(n).await, 200, "request {n}");
        }
        // Bounded, so a test that admits everything fails rather than hangs:
        // a ceiling that holds refuses well within the allowance again.
        let mut admitted_past_the_ceiling: u32 = 0;
        let mut n = GLOBAL_REQUEST_MAX_PER_MINUTE;
        while admitted_past_the_ceiling < GLOBAL_REQUEST_MAX_PER_MINUTE as u32
            && send(n).await == 200
        {
            admitted_past_the_ceiling += 1;
            n += 1;
        }
        let refill = std::time::Duration::from_secs(60) / GLOBAL_REQUEST_MAX_PER_MINUTE as u32;
        let refilled = started.elapsed().as_nanos() / refill.as_nanos() + 1;
        assert!(
            u128::from(admitted_past_the_ceiling) <= refilled,
            "{admitted_past_the_ceiling} admitted past the ceiling, {refilled} refilled"
        );
    }

    #[tokio::test]
    async fn redeem_creates_a_console_session_bound_to_the_starter_key() {
        let (state, _dir) = harness::state().await;
        let m = harness::member(&state, 40, Role::Admin).await;
        let member = Key {
            did: m.did.clone(),
            secret: m.key,
        };
        let starter = key(2);
        let approver = key(3);

        let req = doc(
            &starter,
            TYPE_REQUEST,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
        )
        .await;
        let (_, _, r) = post(&state, &req, Some(PORTAL)).await;
        let rid = r["payload"]["requestId"].as_str().unwrap().to_string();

        let claim = doc_with(
            &approver,
            TYPE_CLAIM,
            json!({"requestId": rid}),
            "authentication",
            Some(&rid),
        )
        .await;
        let (status, _, step1) = post(&state, &claim, None).await;
        assert_eq!(status, 200, "{step1}");
        assert_eq!(step1["proof"]["proofPurpose"], "assertionMethod", "C5");
        assert_eq!(step1["payload"]["origin"], PORTAL);

        let n = state
            .oob
            .service_for_tests(&state)
            .store()
            .get(&rid)
            .unwrap()
            .match_number
            .unwrap();
        let identify = doc(
            &member,
            TYPE_IDENTIFY,
            json!({"requestId": rid, "approverKey": approver.did, "enteredNumber": n}),
            "authentication",
        )
        .await;
        let prove = doc(
            &approver,
            TYPE_PROVE,
            json!({"identify": identify}),
            "authentication",
        )
        .await;
        let (status, _, step2) = post(&state, &prove, None).await;
        assert_eq!(status, 200, "{step2}");
        assert_eq!(step2["payload"]["requester"]["browser"], "Firefox");
        assert_eq!(step2["payload"]["requester"]["os"], "Linux");
        assert!(
            !step2.to_string().contains("198.51.100.4"),
            "the IP is never in a response"
        );

        let grant = doc(
            &member,
            TYPE_GRANT,
            json!({
                "requestId": rid, "decision": "approve", "sessionKey": starter.did,
                "approverKey": approver.did, "origin": PORTAL,
                "contextDigest": context_digest(&step2), "sessionEndsAt": rfc3339(now_epoch() + 1800),
            }),
            "assertionMethod",
        )
        .await;
        let respond = doc(
            &approver,
            TYPE_RESPOND,
            json!({"grant": grant}),
            "authentication",
        )
        .await;
        let (status, _, ok) = post(&state, &respond, None).await;
        assert_eq!(status, 200, "{ok}");

        let redeem = doc(
            &starter,
            TYPE_REDEEM,
            json!({"requestId": rid}),
            "assertionMethod",
        )
        .await;
        let (status, h, body) = post(&state, &redeem, None).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        let p = &body["payload"];
        assert_eq!(p["subject"], member.did);
        assert_eq!(p["amr"], json!(["did", "oob", "uv"]));
        let ends = chrono::DateTime::parse_from_rfc3339(p["sessionEndsAt"].as_str().unwrap())
            .expect("an RFC 3339 instant")
            .timestamp() as u64;
        assert!(ends <= now_epoch() + 1800, "bounded by the grant");

        // The service's own session, with K_b as its session key.
        assert_eq!(p["displayName"], member.did, "no ACL label: the DID");
        assert!(p.get("tokens").is_none());
        let refresh = p["ext"][crate::oob::http::SESSION_EXT_NAMESPACE]["tokens"]["refreshToken"]
            .as_str()
            .expect("bearer tokens under ext (C9, bearer-token service)");
        let sid = get_session_by_refresh(&state.sessions_ks, refresh)
            .await
            .unwrap()
            .unwrap();
        let session = get_session(&state.sessions_ks, &sid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.did, member.did);
        assert_eq!(
            session.session_pubkey_b58btc.as_deref(),
            starter.did.strip_prefix("did:key:")
        );
        assert_eq!(session.amr, vec!["did", "oob", "uv"]);
        assert!(
            session.refresh_expires_at.unwrap() <= now_epoch() + 1800,
            "never past sessionEndsAt"
        );
    }
}

#[test]
fn error_codes_follow_the_schemas() {
    use OobErrorCode::*;
    let table = [
        (PurposeUnsupported, "auth/oob/request:purposeUnsupported"),
        (ModeUnsupported, "auth/oob/request:modeUnsupported"),
        (KeyUnsupported, "auth/oob:keyUnsupported"),
        (RateLimited, "auth/oob:rateLimited"),
        (RequestNotFound, "auth/oob:requestNotFound"),
        (RequestExpired, "auth/oob:requestExpired"),
        (AlreadyClaimed, "auth/oob/claim:alreadyClaimed"),
        (NotClaimant, "auth/oob:notClaimant"),
        (NumberMismatch, "auth/oob/prove:numberMismatch"),
        (NotAuthorized, "auth/oob:notAuthorized"),
        (AlreadyDecided, "auth/oob:alreadyDecided"),
        (ContextMismatch, "auth/oob/respond:contextMismatch"),
        (Pending, "auth/oob/redeem:pending"),
        (Declined, "auth/oob/redeem:declined"),
        (NotStarter, "auth/oob:notStarter"),
        (MalformedRequest, "malformedRequest"),
    ];
    for (c, wire) in table {
        assert_eq!(c.as_str(), wire);
    }
}

#[tokio::test]
async fn prove_with_a_different_parent_thread_is_malformed() {
    let w = world();
    let rid = w.request().await;
    w.claim(&rid).await;
    let n = w.number(&rid).await;
    let id = w.identify(&w.member, &rid, &n, "authentication").await;
    let unsigned = json!({
        "id": "urn:uuid:p", "type": TYPE_PROVE, "issuer": w.approver.did,
        "recipient": w.service_did(), "issuedAt": rfc3339(w.env.now()),
        "parentThreadId": "BBBBBBBBBBBBBBBBBBBBBB", "payload": {"identify": id},
    });
    let d = sign(unsigned, &w.approver.secret, "authentication")
        .await
        .unwrap();
    let (_, body) = w.send(d).await;
    assert_eq!(body["payload"]["code"], "malformedRequest");
    assert_eq!(
        w.state(&rid),
        OobState::Claimed,
        "refused before the attempt counts"
    );
}

// ---- the wire, against fixtures ----------------------------------------------

/// The generated `auth/oob/*` types read and write exactly what the local
/// types they replaced did. `testdata/wire.json`'s `outbound` members were
/// captured from those local types; `inbound` are schema-valid payloads.
///
/// Every inbound payload reads into its generated type and writes back
/// byte-for-byte; every outbound payload is rebuilt through its generated
/// response type byte-for-byte.
#[test]
fn wire_fixtures_round_trip() {
    use super::types::{read, write};
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    let fixtures: Value = serde_json::from_str(include_str!("testdata/wire.json")).unwrap();

    fn inbound<T: DeserializeOwned + Serialize>(v: &Value) {
        let typed = read::<T>(v).unwrap_or_else(|e| panic!("{v}: {e}"));
        let back = serde_json::to_value(typed).unwrap();
        assert_eq!(
            serde_json::to_string(&back).unwrap(),
            serde_json::to_string(v).unwrap()
        );
    }
    let i = &fixtures["inbound"];
    inbound::<RequestPayload>(&i["request"]);
    inbound::<RequestPayload>(&i["requestWithExt"]);
    inbound::<ClaimPayload>(&i["claim"]);
    inbound::<RedeemPayload>(&i["redeem"]);
    inbound::<CancelPayload>(&i["cancel"]);
    inbound::<IdentifyPayload>(&i["identify"]);
    inbound::<GrantPayload>(&i["grant"]);
    inbound::<GrantPayload>(&i["grantDecline"]);
    inbound::<ProvePayload>(&i["prove"]);
    inbound::<RespondPayload>(&i["respond"]);

    fn outbound<T: DeserializeOwned + Serialize>(v: &Value) {
        let built = write::<T>(v.clone()).unwrap_or_else(|e| panic!("{v}: {e}"));
        assert_eq!(
            serde_json::to_string(&built).unwrap(),
            serde_json::to_string(v).unwrap()
        );
    }
    let o = &fixtures["outbound"];
    outbound::<RequestResponse>(&o["request"]);
    outbound::<Step1Response>(&o["claim"]);
    outbound::<Step2Response>(&o["prove"]);
    outbound::<Step2Response>(&o["proveUnknownNetwork"]);
    outbound::<RespondResponse>(&o["respondApproved"]);
    outbound::<RespondResponse>(&o["respondDeclined"]);
    outbound::<RedeemResponse>(&o["redeem"]);
    outbound::<RedeemResponse>(&o["redeemNoExt"]);
    outbound::<CancelResponse>(&o["cancel"]);
    // The portal origin is `https://` only, on the way in and out.
    let mut http_grant = i["grant"].clone();
    http_grant["origin"] = json!("http://control.test");
    assert!(read::<GrantPayload>(&http_grant).is_err());
    let mut http_step1 = o["claim"].clone();
    http_step1["origin"] = json!("http://control.test");
    assert!(write::<Step1Response>(http_step1).is_err());

    // What the schema refuses stays refused: no member it does not name, no
    // `purpose` or `mode` it does not list, no malformed request id.
    let mut extra = i["identify"].clone();
    extra["ext"] = json!({});
    assert!(read::<IdentifyPayload>(&extra).is_err());
    assert!(read::<RequestPayload>(&json!({"purpose": "stepUp", "mode": "scan"})).is_err());
    assert!(read::<ClaimPayload>(&json!({"requestId": "short"})).is_err());
}

/// A `prove` refused by its member checks answers no sooner than the floor,
/// whether its `identify` issuer is a stranger (refused on an ACL lookup) or
/// a member whose proof fails after resolution: the time says nothing about
/// ACL membership. Success is not held.
#[tokio::test]
async fn a_refused_prove_is_held_to_the_floor() {
    use std::time::Instant;
    let floor = Duration::from_millis(400);
    let run = async |signer: Option<u8>| {
        let mut w = world();
        w.svc.config.prove_refusal_floor = floor;
        let rid = w.request().await;
        w.claim(&rid).await;
        let n = w.number(&rid).await;
        let id = match signer {
            // A stranger, refused before anything is resolved.
            Some(seed) => w.identify(&key(seed), &rid, &n, "authentication").await,
            // The member, but signed for the wrong purpose: resolved, refused.
            None => w.identify(&w.member, &rid, &n, "assertionMethod").await,
        };
        let t = Instant::now();
        let (status, _) = w.prove_with(id).await;
        (status, t.elapsed())
    };
    for signer in [Some(9), None] {
        let (status, took) = run(signer).await;
        assert_eq!(status, 403);
        assert!(took >= floor, "{signer:?}: answered in {took:?}");
    }
    let mut w = world();
    w.svc.config.prove_refusal_floor = floor;
    let rid = w.request().await;
    w.claim(&rid).await;
    let t = Instant::now();
    w.prove(&rid).await;
    assert!(t.elapsed() < floor, "success is not held");
}
