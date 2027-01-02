//! `auth/authenticate/0.3` (the proxied form) and `auth/refresh/0.2` (the
//! session-key-bound, absolute-lifetime-capped form), end to end over
//! `POST /api/trust-tasks`.
//!
//! Covers what `trust_tasks_auth::authenticate_v3_arm` and `refresh_v2_arm`
//! add over `0.2`/`0.1`:
//!
//! - a proxied login succeeds only with delegation evidence the control plane
//!   verifies independently — both recognized `delegationEvidence.kind`s
//!   (`mandateCredential`, `siopIdToken`);
//! - forged or mismatched evidence, on both kinds, is refused;
//! - evidence that is otherwise valid but names a different principal than
//!   the request claims is refused (the confused-deputy case
//!   `auth/authenticate/0.3`'s Security & Privacy names directly);
//! - a challenge cannot be redeemed twice;
//! - a refresh on a session-key-bound session must carry that key's own
//!   proof, not any other key the subject controls;
//! - a refresh cannot advance a session past its `absoluteExpiresAt`.

use std::sync::Arc;

use affinidi_data_integrity::DidKeyResolver;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use did_hosting_control::test_support::TestServer;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const CONTROL: &str = "did:webvh:test:control.example.com";
const TT: &str = "https://trusttasks.org/spec/";

struct Key {
    did: String,
    secret: Secret,
    /// The same key material as `secret`, for the raw Ed25519 JWS signing a
    /// SIOPv2 `id_token` needs — a bare compact JWS, not a Data Integrity
    /// document, so `DataIntegrityProof::sign` does not apply to it.
    signing_key: ed25519_dalek::SigningKey,
}

fn key(seed: u8) -> Key {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let secret = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let pk = secret.get_public_keymultibase().expect("multibase");
    let did = format!("did:key:{pk}");
    let mut secret = secret;
    secret.id = format!("{did}#{pk}");
    Key {
        did,
        secret,
        signing_key,
    }
}

/// A harness whose trust-task verifier and DID resolver both work over
/// `did:key` with no network — everything a `siopIdToken`'s independent
/// `iss` resolution, and a `mandateCredential`'s `assertionMethod`
/// verification, need.
async fn harness() -> TestServer {
    let mut h = TestServer::start().await;
    h.state.trust_tasks_verifier = Some(Arc::new(TransportBoundVerifier::with_resolver(Arc::new(
        DidKeyResolver,
    ))));
    h.state.did_resolver = Some(
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("did:key resolver"),
    );
    h
}

fn doc(type_uri: &str, issuer: &str, payload: Value) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!("{TT}{type_uri}"),
        "issuer": issuer,
        "recipient": CONTROL,
        "issuedAt": affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap(),
        "payload": payload,
    })
}

/// Sign `doc` with `key` exactly as given, whatever its `issuer` says: the
/// documents a session key, a delegate, or an attacker, would send.
async fn sign(doc: Value, key: &Key, purpose: &str) -> Value {
    let typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    let canonical = serde_json::to_value(&typed).unwrap();
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &canonical,
        &key.secret,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose(purpose),
    )
    .await
    .expect("sign");
    let mut out = canonical;
    out["proof"] = serde_json::to_value(&proof).unwrap();
    out
}

async fn post(h: &TestServer, doc: &Value) -> (StatusCode, Value) {
    post_to(h.router(), doc).await
}

async fn post_to(router: axum::Router, doc: &Value) -> (StatusCode, Value) {
    post_with(router, None, doc).await
}

/// Post `doc`, with the access token `bearer` if any.
async fn post_with(router: axum::Router, bearer: Option<&str>, doc: &Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/trust-tasks")
        .header("content-type", "application/json");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let resp = router
        .oneshot(
            request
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

fn code(body: &Value) -> &str {
    body["payload"]["code"].as_str().unwrap_or("")
}

/// `auth/challenge/0.1` signed by `subject` itself — the challenge is bound
/// to `subject`, which for a proxied login must be the *principal*, not the
/// delegate (`trust_tasks_auth::challenge_arm` binds strictly to whoever the
/// framework verified as the request's signer).
async fn challenge(h: &TestServer, subject: &Key) -> (String, String) {
    let d = sign(
        doc("auth/challenge/0.1", &subject.did, json!({})),
        subject,
        "authentication",
    )
    .await;
    let (status, body) = post(h, &d).await;
    assert_eq!(status, StatusCode::OK, "challenge: {body}");
    (
        body["payload"]["challenge"].as_str().unwrap().to_string(),
        body["payload"]["sessionId"].as_str().unwrap().to_string(),
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A SIOPv2 self-issued `id_token`, a bare compact JWS (not a Data Integrity
/// document — signed directly with `id`'s Ed25519 key): `iss == sub == id`.
fn siop_id_token(id: &Key, aud: &str, nonce: &str, now: u64) -> String {
    use ed25519_dalek::Signer;
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": id.secret.id });
    let payload = json!({
        "iss": id.did, "sub": id.did, "aud": aud, "nonce": nonce,
        "iat": now, "exp": now + 300,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = id.signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// A `mandateCredential` document: `principal` entitles `delegate`, signed by
/// `signer` (the principal itself, for a genuine mandate — or an impostor,
/// for the forged-evidence cases).
/// Valid for the longest a mandate may be (30 days), so the session it backs
/// has the default lifetime.
async fn mandate_credential(principal: &str, delegate: &str, signer: &Key) -> Value {
    mandate_credential_valid_for(principal, delegate, signer, Some(30 * 24 * 60 * 60)).await
}

/// A `mandateCredential` whose `expiresAt` is `valid_for` seconds after its
/// `issuedAt` (negative: already past), or which has none.
async fn mandate_credential_valid_for(
    principal: &str,
    delegate: &str,
    signer: &Key,
    valid_for: Option<i64>,
) -> Value {
    let mut mandate = doc(
        "local/did-hosting-auth-mandate/0.1",
        principal,
        json!({ "delegate": delegate }),
    );
    if let Some(secs) = valid_for {
        let issued_at =
            affinidi_time::parse_rfc3339(mandate["issuedAt"].as_str().unwrap()).unwrap();
        let span = std::time::Duration::from_secs(secs.unsigned_abs());
        let (issued_at, expires_at) = if secs < 0 {
            // Issued in the past and already over.
            (issued_at - span - span, issued_at - span)
        } else {
            (issued_at, issued_at + span)
        };
        mandate["issuedAt"] = json!(affinidi_time::format_rfc3339_secs(issued_at).unwrap());
        mandate["expiresAt"] = json!(affinidi_time::format_rfc3339_secs(expires_at).unwrap());
    }
    sign(mandate, signer, "assertionMethod").await
}

fn delegation_evidence(kind: &str, credential: Value) -> Value {
    json!({ "kind": kind, "credential": credential })
}

/// Build a proxied `auth/authenticate/0.3` document: `delegate` signs it as
/// `issuer`, naming `principal`, carrying `evidence`.
async fn proxied_authenticate(
    delegate: &Key,
    principal_did: &str,
    challenge: &str,
    session_id: &str,
    evidence: Value,
    session_key: Option<&str>,
) -> Value {
    let mut payload = json!({
        "challenge": challenge,
        "sessionId": session_id,
        "principal": principal_did,
        "delegationEvidence": evidence,
    });
    if let Some(k) = session_key {
        payload["sessionKey"] = json!(k);
    }
    let d = doc("auth/authenticate/0.3", &delegate.did, payload);
    sign(d, delegate, "authentication").await
}

// ---------------------------------------------------------------------------
// Happy paths
// ---------------------------------------------------------------------------

/// A proxied login backed by a `mandateCredential` — a standing grant the
/// principal signed in advance, with no live participation at login time —
/// succeeds: `session.subject` is the principal, `session.actor` the
/// delegate.
#[tokio::test]
async fn mandate_credential_proxied_login_succeeds() {
    let h = harness().await;
    let (principal, delegate) = (key(1), key(2));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let mandate = mandate_credential(&principal.did, &delegate.did, &principal).await;
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], format!("{TT}auth/authenticate/0.3#response"));
    assert_eq!(body["payload"]["session"]["subject"], principal.did);
    assert_eq!(body["payload"]["session"]["actor"], delegate.did);
    assert!(
        body["payload"]["session"]["absoluteExpiresAt"].is_string(),
        "{body}"
    );
}

/// A session a mandate backs ends no later than the mandate does.
#[tokio::test]
async fn a_mandate_session_ends_with_its_mandate() {
    let h = harness().await;
    let (principal, delegate) = (key(30), key(31));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let mandate =
        mandate_credential_valid_for(&principal.did, &delegate.did, &principal, Some(3600)).await;
    let mandate_expires_at =
        affinidi_time::parse_rfc3339(mandate["expiresAt"].as_str().expect("expiresAt")).unwrap();
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let absolute = affinidi_time::parse_rfc3339(
        body["payload"]["session"]["absoluteExpiresAt"]
            .as_str()
            .expect("absoluteExpiresAt"),
    )
    .unwrap();
    assert!(
        absolute <= mandate_expires_at,
        "the session outlives its mandate: {absolute:?} > {mandate_expires_at:?}"
    );
    let refresh_expires_in = body["payload"]["tokens"]["refreshExpiresIn"]
        .as_u64()
        .expect("refreshExpiresIn");
    assert!(
        refresh_expires_in <= 3600,
        "the refresh token outlives the mandate: {refresh_expires_in}s"
    );
}

/// The first access token of a session a short mandate backs expires with
/// the mandate, and the session row carries the mandate's end.
#[tokio::test]
async fn a_mandate_session_access_token_ends_with_its_mandate() {
    let h = harness().await;
    let (principal, delegate) = (key(36), key(37));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let mandate =
        mandate_credential_valid_for(&principal.did, &delegate.did, &principal, Some(60)).await;
    let mandate_expires_at =
        affinidi_time::parse_rfc3339(mandate["expiresAt"].as_str().expect("expiresAt")).unwrap();
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let expires_in = body["payload"]["tokens"]["expiresIn"]
        .as_u64()
        .expect("expiresIn");
    assert!(
        expires_in <= 60,
        "the access token outlives the mandate: {expires_in}s"
    );
    let session_expires = affinidi_time::parse_rfc3339(
        body["payload"]["session"]["expiresAt"]
            .as_str()
            .expect("expiresAt"),
    )
    .unwrap();
    assert!(session_expires <= mandate_expires_at, "{body}");
    let row = did_hosting_common::server::auth::session::get_session(
        &h.state.sessions_ks,
        body["payload"]["session"]["id"].as_str().unwrap(),
    )
    .await
    .unwrap()
    .expect("session row");
    assert_eq!(
        row.not_after,
        Some(affinidi_time::unix_seconds(mandate_expires_at) as u64)
    );
}

/// A mandate must name its own end, within the longest validity this service
/// accepts, and not be over.
#[tokio::test]
async fn a_mandate_without_a_bounded_expiry_is_refused() {
    let h = harness().await;
    let (principal, delegate) = (key(32), key(33));
    h.add_acl(&principal.did, Role::Owner).await;

    for (case, valid_for) in [
        ("no expiresAt", None),
        ("longer than the limit", Some(31 * 24 * 60 * 60)),
        ("expired", Some(-60)),
    ] {
        let (challenge, session_id) = challenge(&h, &principal).await;
        let mandate =
            mandate_credential_valid_for(&principal.did, &delegate.did, &principal, valid_for)
                .await;
        let d = proxied_authenticate(
            &delegate,
            &principal.did,
            &challenge,
            &session_id,
            delegation_evidence("mandateCredential", mandate),
            None,
        )
        .await;

        let (status, body) = post(&h, &d).await;
        assert_ne!(status, StatusCode::OK, "{case}: {body}");
        assert_eq!(
            code(&body),
            "auth/authenticate:delegationNotRecognized",
            "{case}: {body}"
        );
    }
}

/// A mandate signed for `authentication` is not a decision and is refused.
#[tokio::test]
async fn a_mandate_signed_for_authentication_is_refused() {
    let h = harness().await;
    let (principal, delegate) = (key(34), key(35));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let mut mandate = doc(
        "local/did-hosting-auth-mandate/0.1",
        &principal.did,
        json!({ "delegate": delegate.did }),
    );
    mandate["expiresAt"] = json!(
        affinidi_time::format_rfc3339_secs(
            affinidi_time::now() + std::time::Duration::from_secs(3600)
        )
        .unwrap()
    );
    let mandate = sign(mandate, &principal, "authentication").await;
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

/// A proxied login backed by a `siopIdToken` — the principal's own key,
/// custodially held at the delegate, signing a self-issued token over this
/// same challenge — succeeds identically.
#[tokio::test]
async fn siop_id_token_proxied_login_succeeds() {
    let h = harness().await;
    let (principal, delegate) = (key(3), key(4));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let id_token = siop_id_token(&principal, CONTROL, &challenge, now_secs());
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("siopIdToken", json!({ "idToken": id_token })),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["session"]["subject"], principal.did);
    assert_eq!(body["payload"]["session"]["actor"], delegate.did);
}

// ---------------------------------------------------------------------------
// Forged / mismatched delegationEvidence
// ---------------------------------------------------------------------------

/// A `mandateCredential` naming a *different* delegate than the one that
/// actually signed the authenticate document is refused: the entitlement is
/// for someone else.
#[tokio::test]
async fn mandate_credential_naming_the_wrong_delegate_is_refused() {
    let h = harness().await;
    let (principal, delegate, someone_else) = (key(5), key(6), key(7));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    // The mandate entitles `someone_else`, not `delegate`.
    let mandate = mandate_credential(&principal.did, &someone_else.did, &principal).await;
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

/// A `mandateCredential` whose `proof` does not resolve to the principal's
/// own key — forged, or signed by the delegate itself — is refused, even
/// though every field it claims is correct: a claim of entitlement is not
/// itself evidence of one (`auth/authenticate/0.3` Authorization).
#[tokio::test]
async fn a_forged_mandate_credential_is_refused() {
    let h = harness().await;
    let (principal, delegate) = (key(8), key(9));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    // Correct shape, but signed by the delegate itself, not the principal —
    // the delegate cannot mint its own entitlement.
    let mandate = mandate_credential(&principal.did, &delegate.did, &delegate).await;
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

/// A `siopIdToken` whose `nonce` does not match this authenticate's own
/// challenge — a token genuinely signed by the principal, but for a
/// different login — is refused as not replayable across challenges.
#[tokio::test]
async fn a_siop_id_token_for_a_different_challenge_is_refused() {
    let h = harness().await;
    let (principal, delegate) = (key(10), key(11));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    // Signed over a nonce that is not this challenge.
    let id_token = siop_id_token(&principal, CONTROL, "some-other-challenge", now_secs());
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("siopIdToken", json!({ "idToken": id_token })),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

/// A `siopIdToken` forged — claiming `iss`/`sub` is the principal, but
/// actually signed by a different key — fails the token's own signature
/// verification and is refused.
#[tokio::test]
async fn a_forged_siop_id_token_is_refused() {
    let h = harness().await;
    let (principal, delegate, impostor) = (key(12), key(13), key(14));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    // `iss`/`sub` claim the principal, but the signature is the impostor's.
    use ed25519_dalek::Signer;
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": impostor.secret.id });
    let payload = json!({
        "iss": principal.did, "sub": principal.did, "aud": CONTROL, "nonce": challenge,
        "iat": now_secs(), "exp": now_secs() + 300,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = impostor.signing_key.sign(signing_input.as_bytes());
    let id_token = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );

    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("siopIdToken", json!({ "idToken": id_token })),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

// ---------------------------------------------------------------------------
// Wrong principal — evidence is genuine, but for someone else
// ---------------------------------------------------------------------------

/// Evidence that genuinely entitles the delegate for `carol` does not
/// entitle it for `alice` — the confused-deputy case
/// `auth/authenticate/0.3`'s Security & Privacy names directly: the
/// delegate's key is well-formed and its evidence independently verifies, it
/// simply does not establish the entitlement *this* request claims.
#[tokio::test]
async fn evidence_for_one_principal_does_not_authenticate_a_different_one() {
    let h = harness().await;
    let (alice, carol, delegate) = (key(15), key(16), key(17));
    h.add_acl(&alice.did, Role::Owner).await;
    h.add_acl(&carol.did, Role::Owner).await;

    // The challenge must still be bound to the principal the request claims
    // (`alice`) for the request to reach the delegation check at all.
    let (challenge, session_id) = challenge(&h, &alice).await;
    // Genuine evidence — but for carol, not alice.
    let id_token = siop_id_token(&carol, CONTROL, &challenge, now_secs());
    let d = proxied_authenticate(
        &delegate,
        &alice.did,
        &challenge,
        &session_id,
        delegation_evidence("siopIdToken", json!({ "idToken": id_token })),
        None,
    )
    .await;

    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/authenticate:delegationNotRecognized",
        "{body}"
    );
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

/// The same `(sessionId, challenge)` cannot be redeemed twice, even by an
/// identical, validly-signed proxied authenticate document.
#[tokio::test]
async fn a_redeemed_challenge_cannot_be_replayed() {
    let h = harness().await;
    let (principal, delegate) = (key(18), key(19));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let mandate = mandate_credential(&principal.did, &delegate.did, &principal).await;
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        None,
    )
    .await;

    let (status, _) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK);

    // Bit-for-bit the same document, replayed.
    let (status, body) = post(&h, &d).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a replayed challenge must not mint a second session: {body}"
    );
}

// ---------------------------------------------------------------------------
// auth/refresh/0.2
// ---------------------------------------------------------------------------

/// Log `principal` in via a proxied `mandateCredential` login, binding
/// `session_key`. Returns the refresh token, the response body and the
/// session id.
async fn proxied_login_binding_session_key(
    h: &TestServer,
    principal: &Key,
    delegate: &Key,
    session_key: &Key,
) -> (String, Value, String) {
    h.add_acl(&principal.did, Role::Owner).await;
    let (challenge, session_id) = challenge(h, principal).await;
    let mandate = mandate_credential(&principal.did, &delegate.did, principal).await;
    let d = proxied_authenticate(
        delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("mandateCredential", mandate),
        Some(&session_key.did),
    )
    .await;
    let (status, body) = post(h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refresh_token = body["payload"]["tokens"]["refreshToken"]
        .as_str()
        .unwrap()
        .to_string();
    let session_id = body["payload"]["session"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    (refresh_token, body, session_id)
}

fn refresh_doc(refresh_token: &str, issuer: &str) -> Value {
    doc(
        "auth/refresh/0.2",
        issuer,
        json!({ "refreshToken": refresh_token }),
    )
}

/// A session that bound a key must refresh with *that* key's proof — the
/// principal's own long-term key (which signed the login's delegation
/// evidence) does not substitute, and neither does an unrelated key.
#[tokio::test]
async fn refresh_with_the_wrong_key_is_refused() {
    let h = harness().await;
    let (principal, delegate, session_key, wrong_key) = (key(20), key(21), key(22), key(23));

    let (refresh_token, _, _) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;

    // Signed by a key that is not the bound session key.
    let d = sign(
        refresh_doc(&refresh_token, &wrong_key.did),
        &wrong_key,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/refresh:sessionKeyProofRequired",
        "{body}"
    );

    // Nor does the principal's own key, which the spec calls out by name.
    let d = sign(
        refresh_doc(&refresh_token, &principal.did),
        &principal,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/refresh:sessionKeyProofRequired",
        "{body}"
    );

    // Nor does leaving the proof out, or sending the bound key's own proof in
    // a proof set, alone or beside another.
    let own = sign(
        refresh_doc(&refresh_token, &session_key.did),
        &session_key,
        "authentication",
    )
    .await;
    let mut unsigned = own.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let other = sign(unsigned.clone(), &wrong_key, "authentication").await;
    let mut refused = vec![unsigned];
    for members in [
        json!([own["proof"]]),
        json!([own["proof"], other["proof"]]),
        json!([other["proof"], own["proof"]]),
    ] {
        let mut set = own.clone();
        set["proof"] = members;
        refused.push(set);
    }
    for d in refused {
        let (status, body) = post(&h, &d).await;
        assert_ne!(status, StatusCode::OK, "{body}");
    }

    // The bound key itself still works, and the token was not burned by the
    // refusals above.
    let d = sign(
        refresh_doc(&refresh_token, &session_key.did),
        &session_key,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A refresh token that was just spent mints nothing for a caller without the
/// session key, on a session that bound one.
///
/// `handle_refresh` can answer a spent token with the tokens that replaced it,
/// for a client that lost the reply, and it checks only the signer it is given.
/// The bound-key check in `refresh_v2_arm` finds the session through the live
/// token, so it does not run for a spent one. Two things keep that answer from
/// ever being given here: `DidHostingSessionStore` keeps no refresh tombstones,
/// and the session row holds the live token's digest, which that code cannot
/// match. If both change, this test fails until the bound key is checked on
/// that path too.
#[tokio::test]
async fn a_spent_refresh_token_mints_nothing_without_the_session_key() {
    let h = harness().await;
    let (principal, delegate, session_key, wrong_key) = (key(33), key(34), key(35), key(36));

    let unsigned = |token: &str, issuer: Option<&str>| {
        let mut d = refresh_doc(token, issuer.unwrap_or(&principal.did));
        if issuer.is_none() {
            d.as_object_mut().unwrap().remove("issuer");
        }
        d
    };
    // A login for each attempt, so that no attempt can end the session the
    // next one is about.
    for attempt in [
        "unsigned, no issuer",
        "unsigned, as the principal",
        "unsigned, as the session key",
        "signed by the principal",
        "signed by another key",
    ] {
        let (spent, _, _) =
            proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
        let d = sign(
            refresh_doc(&spent, &session_key.did),
            &session_key,
            "authentication",
        )
        .await;
        let (status, body) = post(&h, &d).await;
        assert_eq!(status, StatusCode::OK, "{attempt}: {body}");

        let d = match attempt {
            "unsigned, no issuer" => unsigned(&spent, None),
            "unsigned, as the principal" => unsigned(&spent, Some(&principal.did)),
            "unsigned, as the session key" => unsigned(&spent, Some(&session_key.did)),
            "signed by the principal" => {
                sign(
                    refresh_doc(&spent, &principal.did),
                    &principal,
                    "authentication",
                )
                .await
            }
            _ => {
                sign(
                    refresh_doc(&spent, &wrong_key.did),
                    &wrong_key,
                    "authentication",
                )
                .await
            }
        };
        let (status, body) = post(&h, &d).await;
        assert_ne!(status, StatusCode::OK, "{attempt}: {body}");
        assert!(body["payload"]["tokens"].is_null(), "{attempt}: {body}");
    }
}

/// A session that has already reached its `absoluteExpiresAt` refuses
/// refresh outright, however valid the token and key — the producer must
/// re-authenticate.
#[tokio::test]
async fn refresh_past_the_absolute_lifetime_is_refused() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(24), key(25), key(26));

    let (refresh_token, _body, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;

    // Move the ceiling into the past — the clock has reached it — without
    // waiting out the real 30-day default. The row's shape is
    // `AuthProxyMeta`'s (no `actor`: this test does not read it back).
    let past = affinidi_time::unix_seconds(affinidi_time::now()) as u64 - 1;
    h.state
        .sessions_ks
        .insert(
            format!("auth-proxy-meta:{session_id}"),
            &json!({ "absolute_expires_at": past }),
        )
        .await
        .expect("store meta");

    let d = sign(
        refresh_doc(&refresh_token, &session_key.did),
        &session_key,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(
        code(&body),
        "auth/refresh:sessionLifetimeExceeded",
        "{body}"
    );
}

/// A session whose refresh deadline sits *at* its ceiling — the shape of a
/// trigger-link sign-in whose grant is shorter than the refresh-token expiry,
/// of a mandate-backed session, and of any session a refresh has clamped —
/// still refreshes until the ceiling itself. Refusing it ended a trigger-link
/// session at its first renewal (the step-up that needed one failed with
/// "absolute session lifetime reached" seconds after sign-in). Nothing the
/// refresh mints outlives the ceiling.
#[tokio::test]
async fn refresh_with_its_deadline_at_the_ceiling_succeeds_capped() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(27), key(28), key(29));

    let (refresh_token, body, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
    let absolute_expires_at = affinidi_time::parse_rfc3339(
        body["payload"]["session"]["absoluteExpiresAt"]
            .as_str()
            .expect("absoluteExpiresAt"),
    )
    .expect("valid rfc3339")
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs();

    // A ceiling closer than an access-token lifetime, with the refresh
    // deadline exactly on it.
    let ceiling = affinidi_time::unix_seconds(affinidi_time::now()) as u64 + 60;
    assert!(ceiling < absolute_expires_at);
    h.state
        .sessions_ks
        .insert(
            format!("auth-proxy-meta:{session_id}"),
            &json!({ "absolute_expires_at": ceiling }),
        )
        .await
        .expect("store meta");
    let mut session =
        did_hosting_common::server::auth::session::get_session(&h.state.sessions_ks, &session_id)
            .await
            .expect("read session")
            .expect("session exists");
    session.refresh_expires_at = Some(ceiling);
    did_hosting_common::server::auth::session::store_session(&h.state.sessions_ks, &session)
        .await
        .expect("store session");

    let d = sign(
        refresh_doc(&refresh_token, &session_key.did),
        &session_key,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let tokens = &body["payload"]["tokens"];
    let access = tokens["accessToken"].as_str().expect("accessToken");
    let claims = h
        .state
        .jwt_keys
        .as_deref()
        .expect("jwt keys")
        .decode(access)
        .expect("the capped access token still verifies");
    assert!(
        claims.exp <= ceiling,
        "access token outlives the ceiling: {} > {ceiling}",
        claims.exp
    );
    assert!(tokens["expiresIn"].as_u64().expect("expiresIn") <= 60);
    assert!(
        tokens["refreshExpiresIn"]
            .as_u64()
            .expect("refreshExpiresIn")
            <= 60
    );
    let rotated =
        did_hosting_common::server::auth::session::get_session(&h.state.sessions_ks, &session_id)
            .await
            .expect("read session")
            .expect("session exists");
    assert!(rotated.refresh_expires_at.is_some_and(|e| e <= ceiling));
}

/// A session idle past `auth.admin_idle_timeout` refuses refresh with a
/// non-retryable `permissionDenied` — the signal a browser reads as "this
/// session is over, stop renewing" — and keeps refusing it: re-issuing the
/// same renewal never succeeds.
#[tokio::test]
async fn refresh_of_an_idle_session_is_refused_terminally() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(30), key(31), key(32));

    let (refresh_token, _, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;

    let idle_ttl = h.state.config.auth.admin_idle_timeout;
    let mut session =
        did_hosting_common::server::auth::session::get_session(&h.state.sessions_ks, &session_id)
            .await
            .expect("read session")
            .expect("session exists");
    session.last_seen = now_secs() - idle_ttl - 60;
    did_hosting_common::server::auth::session::store_session(&h.state.sessions_ks, &session)
        .await
        .expect("store session");

    for _ in 0..2 {
        let d = sign(
            refresh_doc(&refresh_token, &session_key.did),
            &session_key,
            "authentication",
        )
        .await;
        let (status, body) = post(&h, &d).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), "permissionDenied", "{body}");
        assert_eq!(body["payload"]["retryable"], json!(false), "{body}");
    }
}

// ---------------------------------------------------------------------------
// Logout (`auth/revoke-session/0.2`) on a proxied session
// ---------------------------------------------------------------------------

/// Logging out a proxied login must not leave anything behind: the session
/// row, its refresh-token index, and the auth-proxy meta row that carried
/// `actor` and the absolute-lifetime cap all go together. A meta row an
/// old bug left behind after revoke would silently outlive its session
/// forever — nothing else ever reads or reaps it.
#[tokio::test]
async fn revoking_a_proxied_session_takes_its_meta_row_and_refresh_token_with_it() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(27), key(28), key(29));

    let (refresh_token, body, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
    let access_token = body["payload"]["tokens"]["accessToken"]
        .as_str()
        .unwrap()
        .to_string();

    let meta_key = format!("auth-proxy-meta:{session_id}");
    assert!(
        h.state
            .sessions_ks
            .get_raw(meta_key.clone())
            .await
            .unwrap()
            .is_some(),
        "a proxied login must leave a meta row behind"
    );

    // Logout: the bound session key, over the live bearer session it was
    // issued with — exactly what the console's logout sends.
    let d = sign(
        doc(
            "auth/revoke-session/0.2",
            &principal.did,
            json!({ "sessionId": session_id, "reason": "logout" }),
        ),
        &session_key,
        "authentication",
    )
    .await;
    let resp = h
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/trust-tasks")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {access_token}"))
                .body(Body::from(serde_json::to_vec(&d).unwrap()))
                .unwrap(),
        )
        .await
        .expect("router responds");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["revokedCount"], 1, "{body}");

    assert!(
        did_hosting_common::server::auth::session::get_session(&h.state.sessions_ks, &session_id)
            .await
            .unwrap()
            .is_none(),
        "the session row must be gone"
    );
    assert!(
        did_hosting_common::server::auth::session::get_session_by_refresh(
            &h.state.sessions_ks,
            &refresh_token
        )
        .await
        .unwrap()
        .is_none(),
        "the refresh-token index must be gone"
    );
    assert!(
        h.state
            .sessions_ks
            .get_raw(meta_key)
            .await
            .unwrap()
            .is_none(),
        "the auth-proxy meta row (actor + absolute lifetime) must not outlive the session"
    );

    // The refresh token itself is dead: a revoked session cannot be renewed.
    let d = sign(
        refresh_doc(&refresh_token, &session_key.did),
        &session_key,
        "authentication",
    )
    .await;
    let (status, body) = post(&h, &d).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a revoked session's refresh token must not work: {body}"
    );
}

// ---------------------------------------------------------------------------
// Legacy wallet login pin (contract C7)
// ---------------------------------------------------------------------------

/// Pins the VTA-proxied SIOP wallet login exactly as the console and the
/// wallet use it today, now that it sits behind "Using an older wallet?" and
/// `auth/oob/*` shares `POST /api/trust-tasks` with it. The harness has a
/// service DID and a public URL, so wallet sign-in with a trigger link is
/// live here too and must not intercept or reshape this login.
///
/// Fixed: the response type, the `session` and `tokens` members, the token
/// type and lifetimes (the configured access and refresh expiries, the
/// absolute lifetime), the `did` amr and `aal1` acr, the bound session key,
/// the access token's claims, and a reply signed for `authentication`.
#[tokio::test]
async fn legacy_siop_proxied_login_is_unchanged() {
    let h = harness().await;
    assert!(
        h.state.config.server_did.is_some() && h.state.config.public_url.is_some(),
        "wallet sign-in with a trigger link is configured in this harness"
    );
    let (principal, delegate, session_key) = (key(60), key(61), key(62));
    h.add_acl(&principal.did, Role::Owner).await;

    let (challenge, session_id) = challenge(&h, &principal).await;
    let id_token = siop_id_token(&principal, CONTROL, &challenge, now_secs());
    let d = proxied_authenticate(
        &delegate,
        &principal.did,
        &challenge,
        &session_id,
        delegation_evidence("siopIdToken", json!({ "idToken": id_token })),
        Some(&session_key.did),
    )
    .await;
    let before = now_secs();
    let (status, body) = post(&h, &d).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], format!("{TT}auth/authenticate/0.3#response"));
    assert_eq!(body["issuer"], CONTROL);
    assert_eq!(body["recipient"], delegate.did);
    assert_eq!(body["proof"]["proofPurpose"], "authentication");

    let payload = body["payload"].as_object().unwrap();
    let mut members: Vec<&str> = payload.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(members, ["session", "tokens"], "{body}");

    let auth = &h.state.config.auth;
    let tokens = &body["payload"]["tokens"];
    let mut token_members: Vec<&str> = tokens
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    token_members.sort_unstable();
    assert_eq!(
        token_members,
        [
            "accessToken",
            "expiresIn",
            "refreshExpiresIn",
            "refreshToken",
            "tokenType"
        ]
    );
    assert_eq!(tokens["tokenType"], "Bearer");
    assert_eq!(tokens["expiresIn"], auth.access_token_expiry);
    assert_eq!(tokens["refreshExpiresIn"], auth.refresh_token_expiry);

    let session = &body["payload"]["session"];
    assert_eq!(session["subject"], principal.did);
    assert_eq!(session["actor"], delegate.did);
    assert_eq!(session["sessionKey"], session_key.did);
    assert_eq!(session["amr"], json!(["did"]));
    assert_eq!(session["acr"], "aal1");
    let absolute = affinidi_time::parse_rfc3339(
        session["absoluteExpiresAt"]
            .as_str()
            .expect("absoluteExpiresAt"),
    )
    .unwrap()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs();
    let lifetime = absolute.saturating_sub(before);
    assert!(
        lifetime.abs_diff(auth.absolute_session_lifetime) <= 5,
        "absolute lifetime {lifetime}, configured {}",
        auth.absolute_session_lifetime
    );

    let access = tokens["accessToken"].as_str().unwrap();
    let parts: Vec<&str> = access.split('.').collect();
    assert_eq!(parts.len(), 3, "a compact JWS");
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "EdDSA");
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let mut claim_names: Vec<&str> = claims
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    claim_names.sort_unstable();
    assert_eq!(
        claim_names,
        [
            "acr",
            "amr",
            "aud",
            "exp",
            "iat",
            "jti",
            "role",
            "session_id",
            "sub"
        ]
    );
    assert_eq!(claims["aud"], "WebVH");
    assert_eq!(claims["sub"], principal.did);
    assert_eq!(claims["role"], "owner");
    assert_eq!(claims["amr"], json!(["did"]));
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        auth.access_token_expiry
    );
}

/// Sign the session out as another request would, once it issues a token
/// other than `before`. Whether it did.
async fn sign_out_once_issued(
    state: did_hosting_control::server::AppState,
    session_id: String,
    before: Option<String>,
) -> bool {
    use did_hosting_common::server::auth::session::{
        Cause, SessionState, delete_session, get_session,
    };
    let issued = get_session(&state.sessions_ks, &session_id)
        .await
        .unwrap()
        .is_some_and(|s| s.state == SessionState::Authenticated && s.token_id != before);
    if issued {
        delete_session(&state.sessions_ks, &session_id, Cause::service("test"))
            .await
            .unwrap();
    }
    issued
}

async fn session_of(
    h: &TestServer,
    session_id: &str,
) -> Option<did_hosting_common::server::auth::session::Session> {
    did_hosting_common::server::auth::session::get_session(&h.state.sessions_ks, session_id)
        .await
        .unwrap()
}

/// A mandate-backed login sets the session's end after making the session. One
/// signed out in between stays signed out.
#[tokio::test]
async fn bounding_a_login_to_its_mandate_does_not_bring_back_a_session_signed_out_meanwhile() {
    let h = harness().await;
    let (principal, delegate) = (key(40), key(41));
    h.add_acl(&principal.did, Role::Owner).await;
    let mut signed_out_once = false;
    for pause in 0.. {
        let (challenge, challenge_id) = challenge(&h, &principal).await;
        let mandate =
            mandate_credential_valid_for(&principal.did, &delegate.did, &principal, Some(3600))
                .await;
        let d = proxied_authenticate(
            &delegate,
            &principal.did,
            &challenge,
            &challenge_id,
            delegation_evidence("mandateCredential", mandate),
            None,
        )
        .await;
        // The session's id is its subject.
        let before = session_of(&h, &principal.did)
            .await
            .and_then(|s| s.token_id);
        let ((status, body), signed_out) = did_hosting_control::test_support::interleaved(
            post(&h, &d),
            pause,
            sign_out_once_issued(h.state.clone(), principal.did.clone(), before),
        )
        .await;
        match signed_out {
            Some(true) => {
                signed_out_once = true;
                assert!(
                    session_of(&h, &principal.did).await.is_none(),
                    "signed out at pause {pause}, and the session is back"
                );
            }
            Some(false) => assert_eq!(status, StatusCode::OK, "{body}"),
            None => break,
        }
    }
    assert!(signed_out_once, "no sign-out landed after the login");
}

/// A refresh caps the rotated session at its absolute end. One signed out
/// after the rotation stays signed out.
#[tokio::test]
async fn capping_a_refresh_does_not_bring_back_a_session_signed_out_meanwhile() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(42), key(43), key(44));
    let mut signed_out_once = false;
    for pause in 0.. {
        let (refresh_token, _, session_id) =
            proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
        // A ceiling nearer than the refresh token's own lifetime.
        let ceiling = now_secs() + 600;
        h.state
            .sessions_ks
            .insert(
                format!("auth-proxy-meta:{session_id}"),
                &json!({ "absolute_expires_at": ceiling }),
            )
            .await
            .unwrap();
        let before = session_of(&h, &session_id).await.and_then(|s| s.token_id);
        let d = sign(
            refresh_doc(&refresh_token, &session_key.did),
            &session_key,
            "authentication",
        )
        .await;
        let ((status, body), signed_out) = did_hosting_control::test_support::interleaved(
            post(&h, &d),
            pause,
            sign_out_once_issued(h.state.clone(), session_id.clone(), before),
        )
        .await;
        match signed_out {
            Some(true) => {
                signed_out_once = true;
                assert!(
                    session_of(&h, &session_id).await.is_none(),
                    "signed out at pause {pause}, and the session is back"
                );
            }
            Some(false) => assert_eq!(status, StatusCode::OK, "{body}"),
            None => {
                let capped = session_of(&h, &session_id).await.unwrap();
                assert_eq!(capped.refresh_expires_at, Some(ceiling));
                break;
            }
        }
    }
    assert!(signed_out_once, "no sign-out landed after the rotation");
}

/// A refresh, and a sign-out that lands at any moment of it: once signed out,
/// the session stays signed out, and what the refresh answered is worth
/// nothing.
#[tokio::test]
async fn a_refresh_does_not_bring_back_a_session_signed_out_meanwhile() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(45), key(46), key(47));
    let mut signed_out_once = false;
    for pause in 0.. {
        let (refresh_token, _, session_id) =
            proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
        let d = signed_refresh(&refresh_token, &session_key).await;
        let ((_, body), signed_out) = did_hosting_control::test_support::interleaved(
            post(&h, &d),
            pause,
            sign_out_once_issued(h.state.clone(), session_id.clone(), None),
        )
        .await;
        let Some(true) = signed_out else { break };
        signed_out_once = true;
        assert!(
            session_of(&h, &session_id).await.is_none(),
            "signed out at pause {pause}, and the session is back"
        );
        if let Some(token) = body["payload"]["tokens"]["refreshToken"].as_str() {
            let (status, body) = post(&h, &signed_refresh(token, &session_key).await).await;
            assert_ne!(status, StatusCode::OK, "pause {pause}: {body}");
        }
    }
    assert!(signed_out_once, "no sign-out landed during the refresh");
}

async fn signed_refresh(refresh_token: &str, session_key: &Key) -> Value {
    sign(
        refresh_doc(refresh_token, &session_key.did),
        session_key,
        "authentication",
    )
    .await
}

/// Two tabs refresh with one token, the second at any moment of the first:
/// one is answered, and the session it was answered goes on. So does a client
/// that repeats a refresh whose answer it had.
#[tokio::test]
async fn a_repeated_refresh_leaves_the_session_signed_in() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(48), key(49), key(50));
    for pause in 0.. {
        let (refresh_token, _, session_id) =
            proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
        let first = signed_refresh(&refresh_token, &session_key).await;
        let second = signed_refresh(&refresh_token, &session_key).await;
        let router = h.router();
        let (one, other) =
            did_hosting_control::test_support::interleaved(post(&h, &first), pause, async move {
                post_to(router, &second).await
            })
            .await;
        let done = other.is_none();
        let other = match other {
            Some(other) => other,
            // The first was over before the second came: a repeat.
            None => post(&h, &signed_refresh(&refresh_token, &session_key).await).await,
        };
        let answered: Vec<_> = [&one, &other]
            .into_iter()
            .filter(|(status, _)| *status == StatusCode::OK)
            .collect();
        assert_eq!(answered.len(), 1, "pause {pause}: {one:?} {other:?}");
        assert!(session_of(&h, &session_id).await.is_some());
        let token = answered[0].1["payload"]["tokens"]["refreshToken"]
            .as_str()
            .unwrap();
        let (status, body) = post(&h, &signed_refresh(token, &session_key).await).await;
        assert_eq!(status, StatusCode::OK, "pause {pause}: {body}");
        if done {
            break;
        }
    }
}

/// Requests and a step-up go on while the client refreshes. The refresh
/// succeeds whatever they write, and so does the next one.
#[tokio::test]
async fn a_refresh_succeeds_beside_activity_and_a_step_up() {
    use did_hosting_common::server::auth::session::{touch_last_seen, update_session_with};
    let h = harness().await;
    let (principal, delegate, session_key) = (key(51), key(52), key(53));
    for pause in 0.. {
        let (refresh_token, _, session_id) =
            proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
        let read = session_of(&h, &session_id).await.unwrap();
        let ks = h.state.sessions_ks.clone();
        let refresh = signed_refresh(&refresh_token, &session_key).await;
        let ((status, body), other) =
            did_hosting_control::test_support::interleaved(post(&h, &refresh), pause, async move {
                touch_last_seen(&ks, &read, now_secs() + 120).await.unwrap();
                let _ = update_session_with(&ks, &read.session_id, |s| {
                    s.acr = "aal2".into();
                    s.amr.push("passkey".into());
                    true
                })
                .await
                .unwrap();
            })
            .await;
        assert_eq!(status, StatusCode::OK, "pause {pause}: {body}");
        if other.is_none() {
            break;
        }
        assert_eq!(
            session_of(&h, &session_id).await.unwrap().acr,
            "aal2",
            "the step-up at pause {pause} was lost"
        );
        let token = body["payload"]["tokens"]["refreshToken"].as_str().unwrap();
        let (status, body) = post(&h, &signed_refresh(token, &session_key).await).await;
        assert_eq!(status, StatusCode::OK, "pause {pause}: {body}");
    }
}

/// Start a step-up of the session of `who` that `login` answered; its challenge.
async fn start_step_up(h: &TestServer, who: &Key, login: &Value) -> String {
    let session_id = &login["payload"]["session"]["id"];
    let token = login["payload"]["tokens"]["accessToken"].as_str();
    let doc = doc(
        "auth/step-up/start/0.2",
        &who.did,
        json!({ "sessionId": session_id }),
    );
    let doc = sign(doc, who, "authentication").await;
    let (status, body) = post_with(h.router(), token, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["payload"]["approveRequest"]["payload"]["challenge"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn approve_step_up(
    h: &TestServer,
    who: &Key,
    session_id: &str,
    challenge: &str,
) -> (StatusCode, Value) {
    let doc = doc(
        "auth/step-up/approve-response/0.7",
        &who.did,
        json!({
            "challenge": challenge,
            "decision": "approved",
            "subject": who.did,
            "sessionId": session_id,
        }),
    );
    post(h, &sign(doc, who, "assertionMethod").await).await
}

/// A step-up waits for its approval while the client refreshes: the sign-in is
/// the same, so the approval still raises it. A refresh of a later sign-in
/// does not make that step-up its own.
#[tokio::test]
async fn a_pending_step_up_follows_the_refreshes_of_its_sign_in_only() {
    let h = harness().await;
    let (principal, delegate, session_key) = (key(54), key(55), key(56));

    let (mut token, login, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
    let challenge = start_step_up(&h, &principal, &login).await;
    for _ in 0..2 {
        let (status, body) = post(&h, &signed_refresh(&token, &session_key).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        token = body["payload"]["tokens"]["refreshToken"]
            .as_str()
            .unwrap()
            .to_string();
    }
    let (status, body) = approve_step_up(&h, &principal, &session_id, &challenge).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(session_of(&h, &session_id).await.unwrap().acr, "aal2");

    let (_, login, session_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
    let challenge = start_step_up(&h, &principal, &login).await;
    let (later, _, later_id) =
        proxied_login_binding_session_key(&h, &principal, &delegate, &session_key).await;
    assert_eq!(later_id, session_id);
    let (status, body) = post(&h, &signed_refresh(&later, &session_key).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = approve_step_up(&h, &principal, &session_id, &challenge).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(session_of(&h, &session_id).await.unwrap().acr, "aal1");
}
