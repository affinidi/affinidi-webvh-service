//! Wallet sign-in through `vti_oob_server`, driven over the real HTTPS path
//! (`POST /api/trust-tasks`, the gate, the bound-key rows) with real Ed25519
//! `did:key` signatures for the starter, the approver and the member.
//!
//! The state machine's own checks are `vti_oob_server`'s and tested there.
//! These hold what this service adds: the rows, admission, the outer
//! envelope, the ACL as the eligibility rule, the console session `redeem`
//! issues, and which exchange it serves at which key assurance level.

use std::time::Duration;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::http::{HeaderMap, HeaderValue, header};
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::auth::session::{get_session, get_session_by_refresh, now_epoch};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};
use vti_oob_server::types::*;
use vti_oob_server::{context_digest, rfc3339};

use super::host::ConsoleAudience;
use crate::control_tasks::harness;
use crate::server::AppState;

const PORTAL: &str = "https://control.test";

struct Key {
    did: String,
    secret: Secret,
}

fn key(seed: u8) -> Key {
    let (did, secret) = crate::signing::test_util::did_key_signer(&[seed; 32]);
    Key { did, secret }
}

async fn sign(unsigned: Value, secret: &Secret, purpose: &str) -> Value {
    sign_trust_task(
        &unsigned,
        secret,
        SignOptions::new()
            .with_proof_purpose(purpose)
            .with_cryptosuite(CryptoSuite::EddsaJcs2022),
    )
    .await
    .expect("sign")
}

async fn doc_to(
    signer: &Key,
    recipient: &str,
    type_uri: &str,
    payload: Value,
    purpose: &str,
    parent: Option<&str>,
) -> Value {
    let mut unsigned = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": signer.did,
        "recipient": recipient,
        "issuedAt": rfc3339(now_epoch()),
        "payload": payload,
    });
    if let Some(p) = parent {
        unsigned["parentThreadId"] = json!(p);
    }
    sign(unsigned, &signer.secret, purpose).await
}

async fn doc(
    signer: &Key,
    type_uri: &str,
    payload: Value,
    purpose: &str,
    parent: Option<&str>,
) -> Value {
    doc_to(signer, harness::CONTROL, type_uri, payload, purpose, parent).await
}

async fn post_from(
    state: &AppState,
    ip: &str,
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
    // Boxed, as the harness boxes its dispatch: a test awaiting several in a
    // row otherwise overflows a debug-build test thread's stack.
    let resp = Box::pin(super::http::maybe_handle(
        state,
        ip.parse().unwrap(),
        &headers,
        &body,
    ))
    .await
    .expect("an auth/oob document is handled here");
    let status = resp.status().as_u16();
    let h = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, h, body)
}

async fn post(state: &AppState, doc: &Value, origin: Option<&str>) -> (u16, HeaderMap, Value) {
    post_from(state, "198.51.100.4", doc, origin).await
}

/// The code's last segment: `auth/oob:notAuthorized` → `notAuthorized`.
fn code(body: &Value) -> &str {
    let c = body["payload"]["code"].as_str().unwrap_or("");
    c.rsplit(':').next().unwrap_or(c)
}

/// Which exchange a sign-in is driven with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Exchange {
    /// `claim/0.2`, `prove/0.3` (`identify/0.1`), `respond/0.3` (`grant/0.3`).
    Attested,
    /// `claim/0.4`, `prove/0.6` (`identify/0.2`), `respond/0.4` (`grant/0.4`).
    Operational,
}

impl Exchange {
    fn claim(self) -> &'static str {
        match self {
            Self::Attested => CLAIM_TYPE,
            Self::Operational => CLAIM_V0_4_TYPE,
        }
    }
    fn prove(self) -> &'static str {
        match self {
            Self::Attested => PROVE_TYPE,
            Self::Operational => PROVE_V0_6_TYPE,
        }
    }
    fn identify(self) -> &'static str {
        match self {
            Self::Attested => IDENTIFY_TYPE,
            Self::Operational => IDENTIFY_V0_2_TYPE,
        }
    }
    fn respond(self) -> &'static str {
        match self {
            Self::Attested => RESPOND_TYPE,
            Self::Operational => RESPOND_V0_4_TYPE,
        }
    }
    /// The purpose every step's reply to the wallet is signed for.
    fn step_purpose(self) -> &'static str {
        match self {
            Self::Attested => "assertionMethod",
            Self::Operational => "authentication",
        }
    }
}

struct World {
    state: AppState,
    _dir: tempfile::TempDir,
    starter: Key,
    approver: Key,
    member: Key,
}

/// A control plane at key assurance level 1 (`attested`) or 2, with one ACL
/// member.
async fn world(attested: bool) -> World {
    vti_oob_server::set_redeem_hold_for_tests(Duration::from_millis(50));
    let (state, dir) = harness::state().await;
    state.oob.pin_level_for_tests(attested);
    let m = harness::member(&state, 40, Role::Admin).await;
    World {
        state,
        _dir: dir,
        starter: key(2),
        approver: key(3),
        member: Key {
            did: m.did,
            secret: m.key,
        },
    }
}

impl World {
    async fn request(&self) -> String {
        let req = doc(
            &self.starter,
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "authentication",
            None,
        )
        .await;
        let (status, _, body) = post(&self.state, &req, Some(PORTAL)).await;
        assert_eq!(status, 200, "{body}");
        body["payload"]["requestId"].as_str().unwrap().to_string()
    }

    async fn claim(&self, ex: Exchange, rid: &str) -> (u16, Value) {
        let claim = doc(
            &self.approver,
            ex.claim(),
            json!({"requestId": rid}),
            "authentication",
            Some(rid),
        )
        .await;
        let (status, _, body) = post(&self.state, &claim, None).await;
        (status, body)
    }

    async fn match_number(&self, rid: &str) -> String {
        let records = self.state.oob.records(&self.state).unwrap();
        vti_oob_server::load::<ConsoleAudience>(&records.requests, rid)
            .await
            .unwrap()
            .unwrap()
            .match_number
            .expect("claimed")
    }

    async fn prove_as(&self, ex: Exchange, rid: &str, member: &Key) -> (u16, Value) {
        let n = self.match_number(rid).await;
        let identify = doc(
            member,
            ex.identify(),
            json!({"requestId": rid, "approverKey": self.approver.did, "enteredNumber": n}),
            "authentication",
            None,
        )
        .await;
        let prove = doc(
            &self.approver,
            ex.prove(),
            json!({"identify": identify}),
            "authentication",
            Some(rid),
        )
        .await;
        let (status, _, body) = post(&self.state, &prove, None).await;
        (status, body)
    }

    async fn respond(&self, ex: Exchange, rid: &str, step2: &Value) -> (u16, Value) {
        let mut grant = json!({
            "requestId": rid,
            "decision": "approve",
            "sessionKey": self.starter.did,
            "approverKey": self.approver.did,
            "origin": PORTAL,
            "contextDigest": context_digest(step2).unwrap(),
            "sessionEndsAt": rfc3339(now_epoch() + 1800),
        });
        let grant_type = match ex {
            Exchange::Attested => GRANT_TYPE,
            Exchange::Operational => {
                grant["purpose"] = json!("login");
                GRANT_V0_4_TYPE
            }
        };
        let grant = doc(&self.member, grant_type, grant, "assertionMethod", None).await;
        let respond = doc(
            &self.approver,
            ex.respond(),
            json!({"grant": grant}),
            "authentication",
            Some(rid),
        )
        .await;
        let (status, _, body) = post(&self.state, &respond, None).await;
        (status, body)
    }

    async fn redeem(&self, rid: &str) -> (u16, HeaderMap, Value) {
        let redeem = doc(
            &self.starter,
            REDEEM_TYPE,
            json!({"requestId": rid}),
            "authentication",
            Some(rid),
        )
        .await;
        post(&self.state, &redeem, None).await
    }

    /// A whole sign-in with `ex`, returning the `redeem` response.
    async fn sign_in(&self, ex: Exchange) -> (u16, HeaderMap, Value) {
        let rid = self.request().await;
        let (status, step1) = self.claim(ex, &rid).await;
        assert_eq!(status, 200, "{ex:?} claim: {step1}");
        assert_eq!(step1["proof"]["proofPurpose"], ex.step_purpose(), "{step1}");
        assert_eq!(step1["payload"]["origin"], PORTAL);
        let (status, step2) = self.prove_as(ex, &rid, &self.member).await;
        assert_eq!(status, 200, "{ex:?} prove: {step2}");
        assert_eq!(step2["proof"]["proofPurpose"], ex.step_purpose(), "{step2}");
        assert_eq!(step2["payload"]["identifiedAs"], self.member.did);
        assert_eq!(step2["payload"]["requester"]["browser"], "Firefox");
        assert!(
            !step2.to_string().contains("198.51.100.4"),
            "the IP is never in a response"
        );
        let (status, ok) = self.respond(ex, &rid, &step2).await;
        assert_eq!(status, 200, "{ex:?} respond: {ok}");
        self.redeem(&rid).await
    }

    /// `redeem`'s session: bound to `K_b`, for the member, never past the
    /// grant.
    async fn assert_console_session(&self, h: &HeaderMap, body: &Value) {
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
        let p = &body["payload"];
        assert_eq!(p["subject"], self.member.did);
        assert_eq!(p["displayName"], self.member.did, "no ACL label: the DID");
        assert_eq!(p["amr"], json!(["did", "oob", "uv"]));
        let refresh = p["ext"][super::http::SESSION_EXT_NAMESPACE]["tokens"]["refreshToken"]
            .as_str()
            .expect("bearer tokens under ext");
        let sid = get_session_by_refresh(&self.state.sessions_ks, refresh)
            .await
            .unwrap()
            .unwrap();
        let session = get_session(&self.state.sessions_ks, &sid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.did, self.member.did);
        assert_eq!(
            session.session_pubkey_b58btc.as_deref(),
            self.starter.did.strip_prefix("did:key:")
        );
        assert_eq!(session.amr, vec!["did", "oob", "uv"]);
        assert!(
            session.refresh_expires_at.unwrap() <= now_epoch() + 1800,
            "never past sessionEndsAt"
        );
    }
}

// ---- the whole flow --------------------------------------------------------

/// At key assurance level 1 a wallet that predates the operational exchange
/// still signs in: steps signed for `assertionMethod`, a console session
/// bound to the starter key.
#[tokio::test]
async fn the_attested_exchange_signs_in_at_level_1() {
    let w = world(true).await;
    let (status, h, body) = w.sign_in(Exchange::Attested).await;
    assert_eq!(status, 200, "{body}");
    w.assert_console_session(&h, &body).await;
}

/// The operational exchange (`claim/0.4`, `prove/0.6`, `respond/0.4`) at
/// level 1: every step signed for `authentication`.
#[tokio::test]
async fn the_operational_exchange_signs_in_at_level_1() {
    let w = world(true).await;
    let (status, h, body) = w.sign_in(Exchange::Operational).await;
    assert_eq!(status, 200, "{body}");
    w.assert_console_session(&h, &body).await;
}

/// A service at key assurance level 2 keeps signing members in, with the
/// operational exchange, every step signed for `authentication` (VTI-KEY-081).
#[tokio::test]
async fn a_level_2_service_signs_in_with_the_operational_exchange() {
    let w = world(false).await;
    let (status, h, body) = w.sign_in(Exchange::Operational).await;
    assert_eq!(status, 200, "{body}");
    w.assert_console_session(&h, &body).await;
}

/// At level 2 the attested exchange is not served (VTI-KEY-087): its `claim`
/// is refused `unsupportedVersion`, changing nothing, so the wallet falls back
/// to `claim/0.4` on the same request.
#[tokio::test]
async fn a_level_2_service_answers_the_attested_claim_unsupported_version() {
    let w = world(false).await;
    let rid = w.request().await;
    let (status, body) = w.claim(Exchange::Attested, &rid).await;
    assert_eq!(code(&body), "unsupportedVersion", "{status} {body}");
    let (status, step1) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "the request is still open: {step1}");
    assert_eq!(step1["proof"]["proofPurpose"], "authentication");
}

/// A service whose own DID document separates its keys by role is at level 2,
/// by `keyRoles` or by `keyAssurance`; a document without either, level 1.
#[test]
fn the_level_is_read_from_the_service_document() {
    use did_hosting_common::server::identity::separates_keys_by_role;
    assert!(!separates_keys_by_role(&json!({"id": "did:example:a"})));
    assert!(!separates_keys_by_role(
        &json!({"keyAssurance": {"level": 1}})
    ));
    assert!(separates_keys_by_role(
        &json!({"keyAssurance": {"level": 2}})
    ));
    assert!(separates_keys_by_role(
        &json!({"keyRoles": {"operational": ["#op"]}})
    ));
    // Unreadable: refuse the attested exchange rather than guess.
    assert!(separates_keys_by_role(
        &json!({"keyAssurance": {"level": 9}})
    ));
}

// ---- what this service checks ----------------------------------------------

/// Someone the ACL does not list proves nothing: refused at `prove`, before
/// their DID is resolved, and no session is ever issued.
#[tokio::test]
async fn an_identity_the_acl_does_not_list_is_refused() {
    let w = world(true).await;
    let rid = w.request().await;
    let (status, _) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200);
    let stranger = key(9);
    let (_, body) = w.prove_as(Exchange::Operational, &rid, &stranger).await;
    assert_eq!(code(&body), "notAuthorized", "{body}");
}

/// A member removed between approval and `redeem` gets no session.
#[tokio::test]
async fn a_member_removed_before_redeem_gets_no_session() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (_, step2) = w.prove_as(Exchange::Operational, &rid, &w.member).await;
    let (status, ok) = w.respond(Exchange::Operational, &rid, &step2).await;
    assert_eq!(status, 200, "{ok}");
    did_hosting_common::server::acl::delete_acl_entry(&w.state.acl_ks, &w.member.did)
        .await
        .unwrap();
    let (_, _, body) = w.redeem(&rid).await;
    assert_eq!(code(&body), "notAuthorized", "{body}");
    assert!(body["payload"].get("ext").is_none(), "{body}");
}

/// The outer document is checked as a spine checks any document: a replayed
/// `id` is refused, and so is a document for another recipient or a stale one.
#[tokio::test]
async fn the_outer_document_is_addressed_here_fresh_and_new() {
    let w = world(true).await;
    let rid = w.request().await;
    let claim = doc(
        &w.approver,
        CLAIM_V0_4_TYPE,
        json!({"requestId": rid}),
        "authentication",
        Some(&rid),
    )
    .await;
    let (status, _, _) = post(&w.state, &claim, None).await;
    assert_eq!(status, 200);
    let (_, _, body) = post(&w.state, &claim, None).await;
    assert_eq!(code(&body), "notAuthorized", "a replay: {body}");

    let rid = w.request().await;
    let elsewhere = doc_to(
        &w.approver,
        "did:webvh:test:elsewhere.example.com",
        CLAIM_V0_4_TYPE,
        json!({"requestId": rid}),
        "authentication",
        Some(&rid),
    )
    .await;
    let (_, _, body) = post(&w.state, &elsewhere, None).await;
    assert_eq!(code(&body), "notAuthorized", "another recipient: {body}");

    let mut stale = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": CLAIM_V0_4_TYPE,
        "issuer": w.approver.did,
        "recipient": harness::CONTROL,
        "issuedAt": rfc3339(now_epoch() - 3600),
        "parentThreadId": rid,
        "payload": {"requestId": rid},
    });
    stale = sign(stale, &w.approver.secret, "authentication").await;
    let (_, _, body) = post(&w.state, &stale, None).await;
    assert_eq!(code(&body), "notAuthorized", "stale: {body}");
    // None of them claimed the request.
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "{body}");
}

/// The console is this service's one audience: a request naming another is
/// refused.
#[tokio::test]
async fn a_request_naming_an_audience_is_refused() {
    let w = world(true).await;
    let req = doc(
        &w.starter,
        REQUEST_TYPE,
        json!({"purpose": "login", "mode": "scan", "ext": {"org.openvtc.session": "admin"}}),
        "authentication",
        None,
    )
    .await;
    let (status, _, body) = post(&w.state, &req, Some(PORTAL)).await;
    assert_ne!(status, 200, "{body}");
}

// ---- admission ---------------------------------------------------------------

#[tokio::test]
async fn request_only_from_the_portal_and_never_cached() {
    let (state, _dir) = harness::state().await;
    let starter = key(2);
    let request = async || {
        doc(
            &starter,
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
            None,
        )
        .await
    };
    let (status, h, body) = post(&state, &request().await, None).await;
    assert_eq!((status, code(&body)), (403, "notAuthorized"));
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");

    let (status, _, body) = post(&state, &request().await, Some("https://evil.example")).await;
    assert_eq!((status, code(&body)), (403, "notAuthorized"));

    let (status, h, body) = post(&state, &request().await, Some(PORTAL)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_eq!(body["proof"]["proofPurpose"], "authentication", "{body}");
}

#[tokio::test]
async fn request_needs_exactly_one_canonical_portal_origin() {
    let (state, _dir) = harness::state().await;
    let starter = key(2);
    let refused = [
        Some("null"),
        Some("https://control.test/"),
        Some("https://control.test/login"),
        Some("https://CONTROL.test"),
        Some("https://control.test:8080"),
        Some("http://control.test"),
        Some("https://user@control.test"),
        Some("https://control.test.evil.example"),
        Some("not a url"),
        None,
    ];
    for origin in refused {
        let req = doc(
            &starter,
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
            None,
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
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
            None,
        )
        .await;
        let mut headers = HeaderMap::new();
        for o in pair {
            headers.append(header::ORIGIN, HeaderValue::from_static(o));
        }
        let body = serde_json::to_vec(&req).unwrap();
        let resp =
            super::http::maybe_handle(&state, "198.51.100.5".parse().unwrap(), &headers, &body)
                .await
                .unwrap();
        assert_eq!(resp.status().as_u16(), 403, "{pair:?}");
    }
}

#[test]
fn the_portal_origin_is_never_opaque() {
    use super::http::{origin_is_portal, portal_origin};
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

#[test]
fn portal_endpoint_is_the_login_page_on_the_public_origin() {
    use super::http::sign_in_portal_endpoint;
    assert_eq!(
        sign_in_portal_endpoint("https://dids.example.org/console").as_deref(),
        Some("https://dids.example.org/login")
    );
    assert_eq!(sign_in_portal_endpoint("http://dids.example.org"), None);
}

#[tokio::test]
async fn request_has_a_global_ceiling_across_addresses() {
    use super::http::GLOBAL_REQUEST_MAX_PER_MINUTE;
    let (state, _dir) = harness::state().await;
    let starter = key(2);
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(PORTAL));
    // A refused origin does not spend the global budget.
    let req = doc(
        &starter,
        REQUEST_TYPE,
        json!({"purpose": "login", "mode": "scan"}),
        "assertionMethod",
        None,
    )
    .await;
    let (status, _, _) = post(&state, &req, Some("https://evil.example")).await;
    assert_eq!(status, 403);

    let send = async |n: u64| {
        // One address each, so no per-address limit is what refuses.
        let ip: std::net::IpAddr = format!("10.{}.{}.{}", (n >> 16) & 255, (n >> 8) & 255, n & 255)
            .parse()
            .unwrap();
        let req = doc(
            &starter,
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "assertionMethod",
            None,
        )
        .await;
        let body = serde_json::to_vec(&req).unwrap();
        let resp = super::http::maybe_handle(&state, ip, &headers, &body)
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, code(&body).to_string())
    };
    // The whole allowance is admitted at once; past it the ceiling holds,
    // letting through only what refilled while the test ran (one request
    // every 60 s / the ceiling).
    let started = std::time::Instant::now();
    for n in 0..GLOBAL_REQUEST_MAX_PER_MINUTE {
        let (status, code) = send(n).await;
        assert_eq!(status, 200, "request {n}: {code}");
    }
    let mut admitted_past_the_ceiling: u32 = 0;
    let mut n = GLOBAL_REQUEST_MAX_PER_MINUTE;
    while admitted_past_the_ceiling < GLOBAL_REQUEST_MAX_PER_MINUTE as u32 {
        let (status, code) = send(n).await;
        if status == 429 && code == "rateLimited" {
            break;
        }
        admitted_past_the_ceiling += 1;
        n += 1;
    }
    let refill = Duration::from_secs(60) / GLOBAL_REQUEST_MAX_PER_MINUTE as u32;
    let refilled = started.elapsed().as_nanos() / refill.as_nanos() + 1;
    assert!(
        u128::from(admitted_past_the_ceiling) <= refilled,
        "{admitted_past_the_ceiling} admitted past the ceiling, {refilled} refilled"
    );
}
