//! Wallet sign-in through `vti_oob_server`, driven over the real HTTPS path
//! (`POST /api/trust-tasks`, the gate, the bound-key rows) with real Ed25519
//! `did:key` signatures for the starter, the approver and the member.
//!
//! The state machine's own checks are `vti_oob_server`'s and tested there.
//! These hold what this service adds: the rows, admission, the outer
//! envelope, the ACL as the eligibility rule, the console session `redeem`
//! issues, and which exchange it serves at which key assurance level.

use std::sync::Arc;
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
    post_with(state, ip, doc, headers).await
}

async fn post_with(
    state: &AppState,
    ip: &str,
    doc: &Value,
    mut headers: HeaderMap,
) -> (u16, HeaderMap, Value) {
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

/// The refresh token a `redeem` answer set as a cookie, beside the access one.
fn refresh_cookie(h: &HeaderMap) -> String {
    let set: Vec<&str> = h
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(set.len(), 2, "{set:?}");
    set[1]
        .strip_prefix("__Host-did-hosting-refresh=")
        .and_then(|c| c.split(';').next())
        .expect("the refresh cookie")
        .to_string()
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
    /// `claim/0.4`, `prove/0.6` (`identify/0.2`), `respond/0.5` (`grant/0.5`,
    /// signed for `authentication`): what a member's VTA at key assurance
    /// level 2 sends (VTI-KEY-089).
    Grant05,
}

impl Exchange {
    fn claim(self) -> &'static str {
        match self {
            Self::Attested => CLAIM_TYPE,
            Self::Operational | Self::Grant05 => CLAIM_V0_4_TYPE,
        }
    }
    fn prove(self) -> &'static str {
        match self {
            Self::Attested => PROVE_TYPE,
            Self::Operational | Self::Grant05 => PROVE_V0_6_TYPE,
        }
    }
    fn identify(self) -> &'static str {
        match self {
            Self::Attested => IDENTIFY_TYPE,
            Self::Operational | Self::Grant05 => IDENTIFY_V0_2_TYPE,
        }
    }
    fn respond(self) -> &'static str {
        match self {
            Self::Attested => RESPOND_TYPE,
            Self::Operational => RESPOND_V0_4_TYPE,
            Self::Grant05 => RESPOND_V0_5_TYPE,
        }
    }
    fn grant(self) -> &'static str {
        match self {
            Self::Attested => GRANT_TYPE,
            Self::Operational => GRANT_V0_4_TYPE,
            Self::Grant05 => GRANT_V0_5_TYPE,
        }
    }
    /// The purpose the member signs the grant for (VTI-KEY-089).
    fn grant_purpose(self) -> &'static str {
        match self {
            Self::Attested | Self::Operational => "assertionMethod",
            Self::Grant05 => "authentication",
        }
    }
    /// The purpose every step's reply to the wallet is signed for.
    fn step_purpose(self) -> &'static str {
        match self {
            Self::Attested => "assertionMethod",
            Self::Operational | Self::Grant05 => "authentication",
        }
    }
}

/// How the member's grant is signed in a test: by default with the member's
/// own key for the purpose its version names.
#[derive(Clone, Copy)]
struct GrantAs<'a> {
    /// `None`: the member's own key.
    secret: Option<&'a Secret>,
    purpose: &'static str,
    /// An `expiresAt` (epoch seconds) already past.
    expired_at: Option<u64>,
}

impl GrantAs<'_> {
    fn member(ex: Exchange) -> Self {
        Self {
            secret: None,
            purpose: ex.grant_purpose(),
            expired_at: None,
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
        let records = self.state.oob.records().unwrap();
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
        self.respond_with(ex, rid, step2, GrantAs::member(ex)).await
    }

    /// `respond` carrying a grant of `ex`'s version, signed as `grant_as`
    /// says.
    async fn respond_with(
        &self,
        ex: Exchange,
        rid: &str,
        step2: &Value,
        grant_as: GrantAs<'_>,
    ) -> (u16, Value) {
        let mut grant = json!({
            "requestId": rid,
            "decision": "approve",
            "sessionKey": self.starter.did,
            "approverKey": self.approver.did,
            "origin": PORTAL,
            "contextDigest": context_digest(step2).unwrap(),
            "sessionEndsAt": rfc3339(now_epoch() + 1800),
        });
        if ex != Exchange::Attested {
            grant["purpose"] = json!("login");
        }
        let mut unsigned = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ex.grant(),
            "issuer": self.member.did,
            "recipient": harness::CONTROL,
            "issuedAt": rfc3339(now_epoch()),
            "payload": grant,
        });
        if let Some(expired) = grant_as.expired_at {
            unsigned["issuedAt"] = json!(rfc3339(expired - 30));
            unsigned["expiresAt"] = json!(rfc3339(expired));
        }
        let signer = grant_as.secret.unwrap_or(&self.member.secret);
        let grant = sign(unsigned, signer, grant_as.purpose).await;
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
        self.redeem_as(REDEEM_TYPE, rid).await
    }

    async fn redeem_as(&self, version: &str, rid: &str) -> (u16, HeaderMap, Value) {
        let redeem = doc(
            &self.starter,
            version,
            json!({"requestId": rid}),
            "authentication",
            Some(rid),
        )
        .await;
        post(&self.state, &redeem, Some(PORTAL)).await
    }

    /// A whole sign-in with `ex`, returning the `redeem` response.
    async fn sign_in(&self, ex: Exchange) -> (u16, HeaderMap, Value) {
        let rid = self.approved(ex).await;
        self.redeem(&rid).await
    }

    /// A sign-in with `ex` up to the member's approval; its request.
    async fn approved(&self, ex: Exchange) -> String {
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
        rid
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
        let ext = &p["ext"][super::http::SESSION_EXT_NAMESPACE];
        assert_eq!(ext["session"]["subject"], self.member.did, "{body}");
        let refresh = refresh_cookie(h);
        assert!(!body.to_string().contains(&refresh), "{body}");
        assert!(!body.to_string().contains("oken"), "{body}");
        let sid = get_session_by_refresh(&self.state.sessions_ks, &refresh)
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

// ---- the security review's holds -------------------------------------------

/// A document about no request is refused by the state machine and its `id`
/// is not recorded: the same `id` is still good for a request that exists.
#[tokio::test]
async fn a_document_about_no_request_does_not_spend_its_id() {
    let w = world(true).await;
    let rid = w.request().await;
    let records = w.state.oob.records().unwrap();
    let before = records.accepted_rows_now().await;
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let claim_for = async |request_id: &str| {
        let unsigned = json!({
            "id": id, "type": CLAIM_V0_4_TYPE, "issuer": w.approver.did,
            "recipient": harness::CONTROL, "issuedAt": rfc3339(now_epoch()),
            "parentThreadId": request_id, "payload": {"requestId": request_id},
        });
        sign(unsigned, &w.approver.secret, "authentication").await
    };
    let (status, _, _) = post(&w.state, &claim_for("BBBBBBBBBBBBBBBBBBBBBB").await, None).await;
    assert_ne!(status, 200, "no such request");
    assert_eq!(
        records.accepted_rows_now().await,
        before,
        "nothing recorded"
    );
    let (status, _, body) = post(&w.state, &claim_for(&rid).await, None).await;
    assert_eq!(status, 200, "the id is unspent: {body}");
    assert_eq!(records.accepted_rows_now().await, before + 1);
}

/// An `id` that cannot key the record is `malformedRequest`, not a rate
/// limit, and changes nothing.
#[tokio::test]
async fn an_overlong_document_id_is_malformed() {
    let w = world(true).await;
    let rid = w.request().await;
    let unsigned = json!({
        "id": "x".repeat(257), "type": CLAIM_V0_4_TYPE, "issuer": w.approver.did,
        "recipient": harness::CONTROL, "issuedAt": rfc3339(now_epoch()),
        "parentThreadId": rid, "payload": {"requestId": rid},
    });
    let d = sign(unsigned, &w.approver.secret, "authentication").await;
    let (status, _, body) = post(&w.state, &d, None).await;
    assert_eq!((status, code(&body)), (400, "malformedRequest"), "{body}");
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "still pending: {body}");
}

/// A document may not make this service remember its `id` for longer than
/// five minutes: one issued six minutes ago is stale even with a later
/// `expiresAt`.
#[tokio::test]
async fn expires_at_never_lengthens_the_window() {
    let w = world(true).await;
    let rid = w.request().await;
    let unsigned = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()), "type": CLAIM_V0_4_TYPE,
        "issuer": w.approver.did, "recipient": harness::CONTROL,
        "issuedAt": rfc3339(now_epoch() - 360),
        "expiresAt": rfc3339(now_epoch() + 30 * 86_400),
        "parentThreadId": rid, "payload": {"requestId": rid},
    });
    let d = sign(unsigned, &w.approver.secret, "authentication").await;
    let (_, _, body) = post(&w.state, &d, None).await;
    assert_eq!(code(&body), "notAuthorized", "stale: {body}");
}

/// The accepted-id record has a ceiling and fails closed at it: refused as
/// `unavailable`, never admitted unrecorded.
#[tokio::test]
async fn a_full_accepted_id_record_refuses_rather_than_grows() {
    let w = world(true).await;
    let rid = w.request().await;
    let records = w.state.oob.records().unwrap();
    records.pretend_accepted_rows(super::http::MAX_ACCEPTED_IDS);
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(code(&body), "unavailable", "{status} {body}");
    // The sweep recounts from the record, and room comes back.
    records.sweep().await;
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "{body}");
}

/// Open `redeem` polls have a ceiling across every address.
#[tokio::test]
async fn redeem_polls_have_a_global_ceiling() {
    let w = world(true).await;
    let rid = w.request().await;
    let polls = w.state.oob.polls_for_tests();
    let held = Arc::clone(&polls)
        .acquire_many_owned(super::http::MAX_OPEN_POLLS as u32)
        .await
        .unwrap();
    for version in [REDEEM_TYPE, REDEEM_V0_7_TYPE] {
        let (status, _, body) = w.redeem_as(version, &rid).await;
        assert_eq!((status, code(&body)), (429, "rateLimited"), "{body}");
    }
    drop(held);
    let (status, _, body) = w.redeem(&rid).await;
    assert_ne!(status, 429, "{body}");
}

/// The crate's per-address cap on open requests counts an IPv6 client's
/// network (`client_ips.key_of`), not each of its addresses.
#[tokio::test]
async fn open_requests_are_capped_per_ipv6_network() {
    let w = world(true).await;
    let send = async |ip: &str| {
        let req = doc(
            &w.starter,
            REQUEST_TYPE,
            json!({"purpose": "login", "mode": "scan"}),
            "authentication",
            None,
        )
        .await;
        let (status, _, body) = post_from(&w.state, ip, &req, Some(PORTAL)).await;
        (status, code(&body).to_string())
    };
    for n in 1..=vti_oob_server::MAX_PENDING_PER_ADDRESS {
        let (status, code) = send(&format!("2001:db8::{n:x}")).await;
        assert_eq!(status, 200, "{n}: {code}");
    }
    let (_, code) = send("2001:db8::ffff").await;
    assert_eq!(code, "rateLimited", "the same /64");
    let (status, code) = send("2001:db8:0:1::1").await;
    assert_eq!(status, 200, "another /64: {code}");
}

/// Eight `redeem`s of one approval at once yield one console session.
#[tokio::test]
async fn concurrent_redeems_of_one_approval_yield_one_session() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (_, step2) = w.prove_as(Exchange::Operational, &rid, &w.member).await;
    let (status, ok) = w.respond(Exchange::Operational, &rid, &step2).await;
    assert_eq!(status, 200, "{ok}");
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
        w.redeem(&rid),
    );
    let replies = [a, b, c, d, e, f, g, h];
    let issued = replies
        .iter()
        .filter(|(_, _, body)| body["payload"].get("ext").is_some())
        .count();
    assert_eq!(issued, 1, "{replies:?}");
}

async fn cancel(w: &World, signer: &Key, rid: &str, purpose: &str) -> (u16, Value) {
    let d = doc(
        signer,
        CANCEL_TYPE,
        json!({"requestId": rid}),
        purpose,
        Some(rid),
    )
    .await;
    let (status, _, body) = post(&w.state, &d, None).await;
    (status, body)
}

async fn state_of(w: &World, rid: &str) -> vti_oob_server::OobState {
    let records = w.state.oob.records().unwrap();
    vti_oob_server::load::<ConsoleAudience>(&records.requests, rid)
        .await
        .unwrap()
        .unwrap()
        .effective_state(now_epoch())
}

/// The starter cancels its own request, and `redeem` sees it.
#[tokio::test]
async fn cancel_by_the_starter_is_seen_by_redeem() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (status, body) = cancel(&w, &w.starter, &rid, "authentication").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proof"]["proofPurpose"], "authentication", "signed");
    assert_eq!(
        state_of(&w, &rid).await,
        vti_oob_server::OobState::Cancelled
    );
    let (status, _, body) = w.redeem(&rid).await;
    assert!(body["payload"].get("ext").is_none(), "{status} {body}");
}

/// A `redeem/0.7` answer that is no completed sign-in: signed, and without
/// session tokens.
fn assert_signed_without_tokens(body: &Value) {
    assert_eq!(body["issuer"], harness::CONTROL, "{body}");
    assert_eq!(body["proof"]["proofPurpose"], "authentication", "{body}");
    assert!(body["payload"].get("ext").is_none(), "{body}");
    assert!(!body.to_string().contains("refreshToken"), "{body}");
}

/// `redeem/0.7` completes a sign-in as 0.2 does, once.
#[tokio::test]
async fn redeem_0_7_issues_a_console_session_once() {
    let w = world(true).await;
    let rid = w.approved(Exchange::Operational).await;
    let (status, h, body) = w.redeem_as(REDEEM_V0_7_TYPE, &rid).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["proof"]["proofPurpose"], "authentication", "{body}");
    w.assert_console_session(&h, &body).await;
    let (status, _, body) = w.redeem_as(REDEEM_V0_7_TYPE, &rid).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "requestExpired", "{body}");
}

/// A `redeem` puts the tokens into cookies, and the signed answer says who
/// signed in. With `X-Console-Session: issue` or without the header; only from
/// the console's origin, and beside no other credential.
#[tokio::test]
async fn a_redeem_puts_the_session_into_cookies() {
    let w = world(true).await;
    for (version, console) in [
        (REDEEM_TYPE, Some("issue")),
        (REDEEM_TYPE, None),
        (REDEEM_V0_7_TYPE, Some("issue")),
        (REDEEM_V0_7_TYPE, None),
    ] {
        let rid = w.approved(Exchange::Operational).await;
        let redeem = async |console: Option<&'static str>,
                            origin: Option<&str>,
                            bearer: Option<&'static str>| {
            let doc = doc(
                &w.starter,
                version,
                json!({"requestId": rid}),
                "authentication",
                Some(&rid),
            )
            .await;
            let mut headers = HeaderMap::new();
            if let Some(mode) = console {
                headers.insert("x-console-session", HeaderValue::from_static(mode));
            }
            if let Some(o) = origin {
                headers.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
            }
            if let Some(b) = bearer {
                headers.insert(header::AUTHORIZATION, HeaderValue::from_static(b));
            }
            post_with(&w.state, "198.51.100.4", &doc, headers).await
        };
        for origin in [None, Some("null"), Some("https://evil.example")] {
            let (status, h, _) = redeem(console, origin, None).await;
            assert_eq!(status, 403, "{origin:?}");
            assert!(h.get(header::SET_COOKIE).is_none());
        }
        for (console, bearer) in [(Some("current"), None), (console, Some("Bearer x"))] {
            let (status, h, body) = redeem(console, Some(PORTAL), bearer).await;
            assert_eq!(status, 400, "{body}");
            assert!(h.get(header::SET_COOKIE).is_none());
        }

        // None of those spent the approval.
        let (status, h, body) = redeem(console, Some(PORTAL), None).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["proof"]["proofPurpose"], "authentication", "{body}");
        w.assert_console_session(&h, &body).await;
    }
}

/// A `redeem` that completes nothing sets no cookie.
#[tokio::test]
async fn a_console_redeem_that_is_not_done_sets_no_cookie() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let redeem = doc(
        &w.starter,
        REDEEM_V0_7_TYPE,
        json!({"requestId": rid}),
        "authentication",
        Some(&rid),
    )
    .await;
    let mut headers = HeaderMap::new();
    headers.insert("x-console-session", HeaderValue::from_static("issue"));
    headers.insert(header::ORIGIN, HeaderValue::from_static(PORTAL));
    let (status, h, body) = post_with(&w.state, "198.51.100.4", &redeem, headers).await;
    assert_eq!(status, 202, "{body}");
    assert!(h.get(header::SET_COOKIE).is_none());
    assert_signed_without_tokens(&body);
}

/// "Not yet" under `redeem/0.7` is a signed next step, answered 202.
#[tokio::test]
async fn redeem_0_7_answers_not_yet_with_a_signed_next_step() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (status, _, body) = w.redeem_as(REDEEM_V0_7_TYPE, &rid).await;
    assert_eq!(status, 202, "{body}");
    assert!(
        body["type"]
            .as_str()
            .unwrap()
            .contains("/trust-task-next-step/"),
        "{body}"
    );
    let expects = &body["payload"]["expects"][0];
    assert_eq!(expects["typeUri"], REDEEM_V0_7_TYPE);
    assert_eq!(expects["hint"]["state"], "claimed");
    assert!(expects["hint"]["matchNumber"].is_string(), "{body}");
    assert_signed_without_tokens(&body);
}

/// A cancelled request, and an approved one whose member no longer qualifies,
/// are answered with their state alone: no tokens, and no session is left.
#[tokio::test]
async fn redeem_0_7_answers_a_refused_sign_in_without_tokens() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (status, body) = cancel(&w, &w.starter, &rid, "authentication").await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = w.redeem_as(REDEEM_V0_7_TYPE, &rid).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["payload"], json!({"state": "cancelled"}), "{body}");
    assert_signed_without_tokens(&body);

    let rid = w.approved(Exchange::Operational).await;
    did_hosting_common::server::acl::delete_acl_entry(&w.state.acl_ks, &w.member.did)
        .await
        .unwrap();
    let (status, _, body) = w.redeem_as(REDEEM_V0_7_TYPE, &rid).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["payload"], json!({"state": "declined"}), "{body}");
    assert_signed_without_tokens(&body);
    let left = w.state.sessions_ks.prefix_iter_raw("session:").await;
    assert!(left.unwrap().is_empty(), "no session is left");
}

/// The wallet holding the lock cancels; anyone else changes nothing.
#[tokio::test]
async fn cancel_by_the_lock_holder_and_not_by_others() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (_, body) = cancel(&w, &key(8), &rid, "authentication").await;
    assert_eq!(code(&body), "notAuthorized", "{body}");
    assert_eq!(state_of(&w, &rid).await, vti_oob_server::OobState::Claimed);
    let (status, body) = cancel(&w, &w.approver, &rid, "authentication").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        state_of(&w, &rid).await,
        vti_oob_server::OobState::Cancelled
    );
}

/// This service offers no `signingScope`: step 2 names none, and a grant
/// claiming one is a context mismatch that declines the request.
#[tokio::test]
async fn a_grant_claiming_a_signing_scope_is_refused() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (_, step2) = w.prove_as(Exchange::Operational, &rid, &w.member).await;
    assert!(step2["payload"].get("signingScope").is_none(), "{step2}");
    let grant = json!({
        "requestId": rid,
        "decision": "approve",
        "sessionKey": w.starter.did,
        "approverKey": w.approver.did,
        "origin": PORTAL,
        "contextDigest": context_digest(&step2).unwrap(),
        "sessionEndsAt": rfc3339(now_epoch() + 1800),
        "purpose": "login",
        "signingScope": ["did-management"],
    });
    let grant = doc(&w.member, GRANT_V0_4_TYPE, grant, "assertionMethod", None).await;
    let respond = doc(
        &w.approver,
        RESPOND_V0_4_TYPE,
        json!({"grant": grant}),
        "authentication",
        Some(&rid),
    )
    .await;
    let (status, _, body) = post(&w.state, &respond, None).await;
    assert_ne!(status, 200, "{body}");
    assert_ne!(state_of(&w, &rid).await, vti_oob_server::OobState::Approved);
    let (_, _, body) = w.redeem(&rid).await;
    assert!(body["payload"].get("ext").is_none(), "{body}");
}

/// A wallet session never lasts past eight hours, whatever `sessionEndsAt`
/// the grant asks for.
#[tokio::test]
async fn a_wallet_session_lasts_at_most_eight_hours() {
    let w = world(true).await;
    let rid = w.request().await;
    w.claim(Exchange::Operational, &rid).await;
    let (_, step2) = w.prove_as(Exchange::Operational, &rid, &w.member).await;
    let grant = json!({
        "requestId": rid,
        "decision": "approve",
        "sessionKey": w.starter.did,
        "approverKey": w.approver.did,
        "origin": PORTAL,
        "contextDigest": context_digest(&step2).unwrap(),
        "sessionEndsAt": rfc3339(now_epoch() + 29 * 86_400),
        "purpose": "login",
    });
    let grant = doc(&w.member, GRANT_V0_4_TYPE, grant, "assertionMethod", None).await;
    let respond = doc(
        &w.approver,
        RESPOND_V0_4_TYPE,
        json!({"grant": grant}),
        "authentication",
        Some(&rid),
    )
    .await;
    let (status, _, body) = post(&w.state, &respond, None).await;
    assert_eq!(status, 200, "{body}");
    let (_, h, _) = w.redeem(&rid).await;
    let sid = get_session_by_refresh(&w.state.sessions_ks, &refresh_cookie(&h))
        .await
        .unwrap()
        .unwrap();
    let session = get_session(&w.state.sessions_ks, &sid)
        .await
        .unwrap()
        .unwrap();
    assert!(
        session.refresh_expires_at.unwrap() <= now_epoch() + super::host::WALLET_SESSION_MAX_SECS,
        "{:?}",
        session.refresh_expires_at
    );
}

/// The stale-level window: a level read for the signing key before a move to
/// level 2 is never believed for the new operational key. The attested
/// exchange is refused once the identity's key changed, though the reading
/// said level 1 and is inside its time to live.
#[tokio::test]
async fn a_level_read_for_another_key_is_never_believed() {
    let w = world(true).await;
    w.state.oob.unpin_level_for_tests();
    let current = w.state.identity.as_deref().unwrap().current().signing_kid;
    // Read for the current key: believed, and the attested claim is served.
    w.state.oob.seed_level_for_tests(&current, true);
    let rid = w.request().await;
    let (status, body) = w.claim(Exchange::Attested, &rid).await;
    assert_eq!(status, 200, "{body}");
    // Read for the key before a rotation: not believed for this one. The
    // document is read again (here it cannot be), and the attested step is
    // refused rather than signed with a key the level was not read for.
    w.state
        .oob
        .seed_level_for_tests(&format!("{}#retired-key", harness::CONTROL), true);
    let rid = w.request().await;
    let (status, body) = w.claim(Exchange::Attested, &rid).await;
    assert_ne!(status, 200, "{body}");
    assert!(body.get("proof").is_none() || body["proof"]["proofPurpose"] != "assertionMethod");
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "the operational exchange still serves: {body}");
}

/// A service whose document lists an ML-DSA key signs every sign-in step with
/// both its keys, at `hybrid` as at `pq`, whoever asked.
///
/// On a thread of its own: an unoptimised ML-DSA signature under a dispatch
/// this deep takes more than the 2 MiB a test thread has.
#[test]
fn a_service_with_an_ml_dsa_key_signs_its_steps_with_a_proof_set() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(oob_steps_by_posture());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn oob_steps_by_posture() {
    use affinidi_did_common::posture::CryptoPosture;
    let mut w = world(false).await;
    let (identity, _) = did_hosting_common::server::identity::ServiceIdentity::hybrid_for_tests(
        harness::CONTROL,
        9,
    )
    .await
    .unwrap();
    w.state.identity = Some(identity.clone());
    for posture in [CryptoPosture::Hybrid, CryptoPosture::Pq] {
        identity.own_posture().note(posture, None);
        let rid = w.request().await;
        let (status, body) = w.claim(Exchange::Operational, &rid).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body["proof"].as_array().map(Vec::len),
            Some(2),
            "{posture} {body}"
        );
    }
}

// ---- a real role-separated identity ----------------------------------------

/// A key-role DID document for this control plane: its operational,
/// attestation and messaging keys, and the VTA bundle for it (attestation
/// key first, as position must not matter).
fn level_2_identity() -> (
    Value,
    vta_sdk::did_secrets::DidSecretsBundle,
    Secret,
    Secret,
) {
    use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
    use vta_sdk::keys::KeyType;
    let did = harness::CONTROL;
    let attest = Secret::generate_ed25519(None, Some(&[11; 32]));
    let op = Secret::generate_ed25519(None, Some(&[12; 32]));
    let msg = Secret::generate_x25519(None, Some(&[13; 32])).unwrap();
    let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
    let document = json!({
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#attest"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&attest) },
            { "id": format!("{did}#op"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&op) },
            { "id": format!("{did}#msg"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&msg) },
        ],
        "authentication": [format!("{did}#op")],
        "assertionMethod": [format!("{did}#attest")],
        "keyAgreement": [format!("{did}#msg")],
        "keyRoles": {
            "operational": [format!("{did}#op")],
            "attestation": [format!("{did}#attest")],
            "messaging": [format!("{did}#msg")],
        },
        "keyAssurance": { "level": 2 },
    });
    let entry = |kid: &str, key_type, s: &Secret| SecretEntry {
        key_id: format!("{did}#{kid}"),
        key_type,
        private_key_multibase: s.get_private_keymultibase().unwrap(),
    };
    let bundle = DidSecretsBundle {
        did: did.to_string(),
        secrets: vec![
            entry("attest", KeyType::Ed25519, &attest),
            entry("msg", KeyType::X25519, &msg),
            entry("op", KeyType::Ed25519, &op),
        ],
    };
    (document, bundle, attest, op)
}

/// Verifies a proof against one static DID document: the method must be
/// listed under the relationship the proof's purpose names.
struct StaticDocument(Value);

#[async_trait::async_trait]
impl trust_tasks_proof::affinidi::ProofPurposeResolver for StaticDocument {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: trust_tasks_proof::affinidi::ProofPurpose,
    ) -> Result<affinidi_data_integrity::ResolvedKey, affinidi_data_integrity::DataIntegrityError>
    {
        use affinidi_data_integrity::{DataIntegrityError, VerificationMethodResolver};
        let listed = self.0[purpose.as_str()]
            .as_array()
            .is_some_and(|a| a.iter().any(|k| k == vm));
        if !listed {
            return Err(DataIntegrityError::Resolver(format!(
                "{vm} is not listed under {}",
                purpose.as_str()
            )));
        }
        let pk = self.0["verificationMethod"]
            .as_array()
            .and_then(|vms| vms.iter().find(|m| m["id"] == vm))
            .and_then(|m| m["publicKeyMultibase"].as_str())
            .ok_or_else(|| DataIntegrityError::Resolver(format!("{vm} not found")))?;
        affinidi_data_integrity::DidKeyResolver
            .resolve_vm(&format!("did:key:{pk}#{pk}"))
            .await
    }
}

/// A level-2 control plane, its signing key picked by role from a real
/// bundle (kid from the document → secret by `key_id`), signs every reply of
/// a wallet sign-in with its operational key: each verifies against the DID
/// document under `authentication`, by `#op`, and none under the attestation
/// key.
#[tokio::test]
async fn a_level_2_identity_signs_every_reply_with_its_operational_key() {
    use did_hosting_common::server::identity::{
        ServiceIdentity, identity_keys_from_bundle, kids_from_document,
    };
    vti_oob_server::set_redeem_hold_for_tests(Duration::from_millis(50));
    let (document, bundle, _attest, _op) = level_2_identity();
    let kids = kids_from_document(harness::CONTROL, &document).unwrap();
    assert_eq!(kids.signing_kid, format!("{}#op", harness::CONTROL));
    let (signing, _ka) = identity_keys_from_bundle(&bundle, Some(&document)).unwrap();
    did_hosting_common::server::identity::signing_secret_matches(
        &signing,
        &kids.signing_kid,
        kids.signing_public_multibase.as_deref(),
    )
    .expect("the operational key is the one imported");
    let secret = Secret::from_multibase(&signing, Some(&kids.signing_kid)).unwrap();

    let (mut state, dir) = harness::state().await;
    state.identity = Some(
        ServiceIdentity::from_signing_secret(harness::CONTROL, secret)
            .await
            .unwrap(),
    );
    state.oob.pin_level_for_tests(false);
    let m = harness::member(&state, 40, Role::Admin).await;
    let w = World {
        state,
        _dir: dir,
        starter: key(2),
        approver: key(3),
        member: Key {
            did: m.did,
            secret: m.key,
        },
    };

    let verifier = trust_tasks_proof::affinidi::Verifier::with_resolver(Arc::new(StaticDocument(
        document.clone(),
    )));
    let verify = async |reply: &Value| {
        assert_eq!(
            reply["proof"]["verificationMethod"],
            format!("{}#op", harness::CONTROL),
            "{reply}"
        );
        assert_eq!(reply["proof"]["proofPurpose"], "authentication", "{reply}");
        verifier
            .verify_raw(reply)
            .await
            .unwrap_or_else(|e| panic!("{e}: {reply}"));
        // Not as the attestation key: the same proof read for
        // `assertionMethod` names a key not listed there.
        let mut as_attested = reply.clone();
        as_attested["proof"]["proofPurpose"] = json!("assertionMethod");
        assert!(verifier.verify_raw(&as_attested).await.is_err());
    };

    let req = doc(
        &w.starter,
        REQUEST_TYPE,
        json!({"purpose": "login", "mode": "scan"}),
        "authentication",
        None,
    )
    .await;
    let (status, _, created) = post(&w.state, &req, Some(PORTAL)).await;
    assert_eq!(status, 200, "{created}");
    verify(&created).await;
    let rid = created["payload"]["requestId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, step1) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "{step1}");
    verify(&step1).await;
    let (status, step2) = w.prove_as(Exchange::Operational, &rid, &w.member).await;
    assert_eq!(status, 200, "{step2}");
    verify(&step2).await;
    let (status, ok) = w.respond(Exchange::Operational, &rid, &step2).await;
    assert_eq!(status, 200, "{ok}");
    verify(&ok).await;
    let (status, _, redeemed) = w.redeem(&rid).await;
    assert_eq!(status, 200, "{redeemed}");
    verify(&redeemed).await;
}

// ---- the re-review's holds -------------------------------------------------

/// L5: a sign-in record that cannot be read refuses the document that names
/// it as `unavailable` — never admitted as if it named no request.
#[tokio::test]
async fn an_unreadable_record_fails_closed() {
    let w = world(true).await;
    let rid = "CCCCCCCCCCCCCCCCCCCCCC";
    let records = w.state.oob.records().unwrap();
    records
        .requests
        .insert_raw(vti_oob_server::record_key(rid), b"not a record".to_vec())
        .await
        .unwrap();
    let (status, body) = w.claim(Exchange::Operational, rid).await;
    assert_eq!(code(&body), "unavailable", "{status} {body}");
}

/// L2: once the service's DID document no longer lists the key it signs
/// with, it signs nothing — a wallet's document is refused `unavailable`
/// rather than answered with a retired key — until signing resumes.
#[tokio::test]
async fn a_suspended_signing_key_answers_nothing() {
    let w = world(true).await;
    let identity = w.state.identity.as_deref().unwrap();
    identity
        .suspend_signing("test: the document lists another key".into(), Some(2))
        .await;
    let req = doc(
        &w.starter,
        REQUEST_TYPE,
        json!({"purpose": "login", "mode": "scan"}),
        "authentication",
        None,
    )
    .await;
    let (_, _, body) = post(&w.state, &req, Some(PORTAL)).await;
    assert_eq!(code(&body), "unavailable", "{body}");
    assert!(body.get("proof").is_none(), "nothing signed: {body}");
    assert!(identity.resume_signing(Some(2)).await);
    let rid = w.request().await;
    assert!(!rid.is_empty());
}

/// S2: one request cannot fill the accepted-id record. Documents naming it
/// are recorded up to `MAX_IDS_PER_REQUEST`; past that they are refused,
/// rate limited, and nothing more is recorded.
#[tokio::test]
async fn one_request_cannot_fill_the_accepted_id_record() {
    use super::http::MAX_IDS_PER_REQUEST;
    let w = world(true).await;
    let rid = w.request().await;
    let records = w.state.oob.records().unwrap();
    let before = records.accepted_rows_now().await;
    let junk = key(77);
    let mut refused = 0;
    for _ in 0..MAX_IDS_PER_REQUEST + 6 {
        let d = doc(
            &junk,
            CLAIM_V0_4_TYPE,
            json!({"requestId": rid}),
            "authentication",
            Some(&rid),
        )
        .await;
        let (status, _, body) = post(&w.state, &d, None).await;
        if status == 429 && code(&body) == "rateLimited" {
            refused += 1;
        }
    }
    assert_eq!(refused, 6, "everything past the per-request cap is refused");
    let recorded = records.accepted_rows_now().await - before;
    assert_eq!(recorded, MAX_IDS_PER_REQUEST as usize, "and never recorded");
}

/// S1: every proof check is under a global ceiling. Once a budget is spent a
/// document is refused `rateLimited` before its proof is looked at — a
/// broken proof is not `notAuthorized` — and only the budget the document's
/// request picks is consulted.
#[tokio::test]
async fn the_global_ceiling_refuses_before_any_proof_check() {
    let w = world(true).await;
    let rid = w.request().await;
    let broken = async |request_id: &str| {
        let unsigned = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()), "type": CLAIM_V0_4_TYPE,
            "issuer": w.approver.did, "recipient": harness::CONTROL,
            "issuedAt": rfc3339(now_epoch()),
            "parentThreadId": request_id, "payload": {"requestId": request_id},
        });
        let mut d = sign(unsigned, &w.approver.secret, "authentication").await;
        d["proof"]["proofValue"] = json!("z3broken");
        d
    };

    w.state.oob.spend_global_budget_for_tests(false);
    let (status, _, body) = post(&w.state, &broken("BBBBBBBBBBBBBBBBBBBBBB").await, None).await;
    assert_eq!((status, code(&body)), (429, "rateLimited"), "{body}");
    // The live budget is untouched: a broken proof about a live request
    // reaches the proof check, and is refused there.
    let (status, _, body) = post(&w.state, &broken(&rid).await, None).await;
    assert_eq!((status, code(&body)), (403, "notAuthorized"), "{body}");

    w.state.oob.spend_global_budget_for_tests(true);
    let (status, _, body) = post(&w.state, &broken(&rid).await, None).await;
    assert_eq!((status, code(&body)), (429, "rateLimited"), "{body}");
}

/// L2: a `redeem` poll refused for want of a poll slot claims nothing, so it
/// spends none of its request's ids.
#[tokio::test]
async fn a_refused_poll_spends_none_of_its_requests_ids() {
    use super::http::MAX_IDS_PER_REQUEST;
    let w = world(true).await;
    let rid = w.request().await;
    let polls = w.state.oob.polls_for_tests();
    let held = Arc::clone(&polls)
        .acquire_many_owned(super::http::MAX_OPEN_POLLS as u32)
        .await
        .unwrap();
    for _ in 0..MAX_IDS_PER_REQUEST + 2 {
        let (status, _, body) = w.redeem(&rid).await;
        assert_eq!(status, 429, "{body}");
        assert!(
            body.to_string().contains("waiting"),
            "refused for want of a poll slot, not for spent ids: {body}"
        );
    }
    drop(held);
    let (status, body) = w.claim(Exchange::Operational, &rid).await;
    assert_eq!(status, 200, "the request still has its ids: {body}");
}

// ---- a member at key assurance level 2: grant/0.5 ---------------------------

/// A member DID at key assurance level 2: its operational key under
/// `authentication`, its attestation key under `assertionMethod`, each bound
/// to its role.
const LEVEL_2_MEMBER: &str = "did:webvh:QmLevel2Member:member.example";

struct Level2Member {
    /// Signs as `#op`.
    op: Key,
    /// The attestation key's secret, as `#attest`.
    attest: Secret,
}

fn level_2_member() -> (Value, Level2Member) {
    let did = LEVEL_2_MEMBER;
    let mut op = Secret::generate_ed25519(None, Some(&[51; 32]));
    op.id = format!("{did}#op");
    let mut attest = Secret::generate_ed25519(None, Some(&[52; 32]));
    attest.id = format!("{did}#attest");
    let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
    let document = json!({
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#op"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&op) },
            { "id": format!("{did}#attest"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&attest) },
        ],
        "authentication": [format!("{did}#op")],
        "assertionMethod": [format!("{did}#attest")],
        "keyRoles": {
            "operational": [format!("{did}#op")],
            "attestation": [format!("{did}#attest")],
        },
        "keyAssurance": { "level": 2 },
    });
    (
        document,
        Level2Member {
            op: Key {
                did: did.to_string(),
                secret: op,
            },
            attest,
        },
    )
}

/// A control plane (at level 2) whose DID cache holds the level-2 member's
/// document, with that member in the ACL as `role` — or not at all.
async fn level_2_world(role: Option<Role>) -> (World, Secret) {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    vti_oob_server::set_redeem_hold_for_tests(Duration::from_millis(50));
    let (mut state, dir) = harness::state().await;
    state.oob.pin_level_for_tests(false);
    let (document, member) = level_2_member();
    let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    client
        .add_did_document(LEVEL_2_MEMBER, serde_json::from_value(document).unwrap())
        .await;
    let verifier = did_hosting_common::server::trust_tasks::build_verifier(Some(&client)).unwrap();
    verifier.record_deactivation_verdict(LEVEL_2_MEMBER, false);
    // What the grant door's fresh read of the member's log finds.
    verifier.pin_deactivation_for_tests(LEVEL_2_MEMBER, false);
    state.trust_tasks_verifier = Some(verifier);
    state.did_resolver = Some(client);
    if let Some(role) = role {
        did_hosting_common::server::acl::store_acl_entry(
            &state.acl_ks,
            &did_hosting_common::server::acl::AclEntry {
                did: LEVEL_2_MEMBER.into(),
                role,
                label: None,
                created_at: 1_700_000_000,
                max_total_size: None,
                max_did_count: None,
                domains: did_hosting_common::server::domain::DomainScope::All,
            },
        )
        .await
        .unwrap();
    }
    (
        World {
            state,
            _dir: dir,
            starter: key(2),
            approver: key(3),
            member: member.op,
        },
        member.attest,
    )
}

impl World {
    /// `request`, `claim` and `prove` with `ex`, returning the request and
    /// step 2.
    async fn proved(&self, ex: Exchange) -> (String, Value) {
        let rid = self.request().await;
        let (status, step1) = self.claim(ex, &rid).await;
        assert_eq!(status, 200, "{ex:?} claim: {step1}");
        let (status, step2) = self.prove_as(ex, &rid, &self.member).await;
        assert_eq!(status, 200, "{ex:?} prove: {step2}");
        (rid, step2)
    }

    /// A refused `respond` changes nothing a `redeem` could turn into a
    /// session.
    async fn assert_no_session(&self, rid: &str) {
        let (_, _, body) = self.redeem(rid).await;
        assert!(body["payload"].get("ext").is_none(), "{body}");
        assert!(body["payload"].get("subject").is_none(), "{body}");
    }
}

/// A member whose VTA is at key assurance level 2 signs in end to end with
/// the operational exchange: `claim/0.4`, `prove/0.6` carrying `identify/0.2`,
/// and `respond/0.5` carrying a `grant/0.5` its operational key signed for
/// `authentication` (VTI-KEY-089, VTI-KEY-234).
#[tokio::test]
async fn a_level_2_member_signs_in_with_grant_0_5() {
    let (w, _attest) = level_2_world(Some(Role::Admin)).await;
    let (status, h, body) = w.sign_in(Exchange::Grant05).await;
    assert_eq!(status, 200, "{body}");
    w.assert_console_session(&h, &body).await;
}

/// `grant/0.5` from a level-1 member (a `did:key`, whose one key is under
/// every relationship) signs in too, as does the level-1 exchange it replaces.
#[tokio::test]
async fn a_level_1_member_signs_in_with_either_grant() {
    for ex in [Exchange::Attested, Exchange::Operational, Exchange::Grant05] {
        let w = world(true).await;
        let (status, h, body) = w.sign_in(ex).await;
        assert_eq!(status, 200, "{ex:?}: {body}");
        w.assert_console_session(&h, &body).await;
    }
}

/// A `grant/0.5` signed by the level-2 member's attestation key is refused:
/// that key is not under `authentication` (VTI-KEY-022), nor bound to
/// `operational` (VTI-KEY-234).
#[tokio::test]
async fn a_grant_0_5_by_the_attestation_key_is_refused() {
    let (w, attest) = level_2_world(Some(Role::Admin)).await;
    let (rid, step2) = w.proved(Exchange::Grant05).await;
    let grant_as = GrantAs {
        secret: Some(&attest),
        ..GrantAs::member(Exchange::Grant05)
    };
    let (status, body) = w
        .respond_with(Exchange::Grant05, &rid, &step2, grant_as)
        .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    w.assert_no_session(&rid).await;
}

/// A `grant/0.5` made for `assertionMethod` is refused: its version names
/// `authentication` (VTI-KEY-089) — even by the key that is under
/// `assertionMethod`.
#[tokio::test]
async fn a_grant_0_5_signed_for_assertion_method_is_refused() {
    let (w, attest) = level_2_world(Some(Role::Admin)).await;
    let (rid, step2) = w.proved(Exchange::Grant05).await;
    let grant_as = GrantAs {
        secret: Some(&attest),
        purpose: "assertionMethod",
        expired_at: None,
    };
    let (status, body) = w
        .respond_with(Exchange::Grant05, &rid, &step2, grant_as)
        .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    w.assert_no_session(&rid).await;
}

/// From a member that separates its keys by role, even a level-1 grant
/// version is accepted only under its operational key (VTI-KEY-234): a
/// `grant/0.4` by its attestation key, though listed under
/// `assertionMethod`, is refused.
#[tokio::test]
async fn a_level_2_members_attested_grant_is_refused() {
    let (w, attest) = level_2_world(Some(Role::Admin)).await;
    let (rid, step2) = w.proved(Exchange::Operational).await;
    let grant_as = GrantAs {
        secret: Some(&attest),
        ..GrantAs::member(Exchange::Operational)
    };
    let (status, body) = w
        .respond_with(Exchange::Operational, &rid, &step2, grant_as)
        .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    w.assert_no_session(&rid).await;
}

/// An expired `grant/0.5` is refused.
#[tokio::test]
async fn an_expired_grant_0_5_is_refused() {
    let (w, _attest) = level_2_world(Some(Role::Admin)).await;
    let (rid, step2) = w.proved(Exchange::Grant05).await;
    let grant_as = GrantAs {
        expired_at: Some(now_epoch() - 5),
        ..GrantAs::member(Exchange::Grant05)
    };
    let (status, body) = w
        .respond_with(Exchange::Grant05, &rid, &step2, grant_as)
        .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    w.assert_no_session(&rid).await;
}

/// A level-2 identity the ACL does not list is refused at `prove`, before its
/// DID is resolved, and the refusal is held to the two-second floor (T15).
#[tokio::test]
async fn a_level_2_identity_the_acl_does_not_list_is_refused() {
    let (w, _attest) = level_2_world(None).await;
    let rid = w.request().await;
    let (status, _) = w.claim(Exchange::Grant05, &rid).await;
    assert_eq!(status, 200);
    let started = std::time::Instant::now();
    let (status, body) = w.prove_as(Exchange::Grant05, &rid, &w.member).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    assert!(
        started.elapsed() >= vti_oob_server::DEFAULT_PROVE_REFUSAL_FLOOR,
        "a refused prove is held to the floor"
    );
    w.assert_no_session(&rid).await;
}

/// A member whose DID log is deactivated between `prove` and `respond` is
/// refused at `respond`, though the DID cache still serves its document from
/// before the deactivation: the grant door reads the log afresh. The refusal
/// is audited once.
#[tokio::test]
async fn a_member_deactivated_before_respond_is_refused() {
    let (w, _attest) = level_2_world(Some(Role::Admin)).await;
    let (rid, step2) = w.proved(Exchange::Grant05).await;
    w.state
        .trust_tasks_verifier
        .as_ref()
        .unwrap()
        .pin_deactivation_for_tests(LEVEL_2_MEMBER, true);
    let before = w.state.oob.audited_for_tests.lock().unwrap().len();
    let (status, body) = w.respond(Exchange::Grant05, &rid, &step2).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(code(&body), "notAuthorized", "{body}");
    let audited = w.state.oob.audited_for_tests.lock().unwrap()[before..].to_vec();
    assert_eq!(audited.len(), 1, "audited exactly once: {audited:?}");
    w.assert_no_session(&rid).await;
}

/// The session key of one of the approver's own console sessions never signs
/// the approver's decision, in any grant version (VTI-KEY-235): from
/// `grant/0.5` the proof purpose no longer tells them apart. The key is
/// matched in its `did:peer:0` form too.
#[tokio::test]
async fn a_grant_by_a_session_key_of_the_approver_is_refused() {
    for (ex, subject_form) in [
        (Exchange::Grant05, "did:key:"),
        (Exchange::Operational, "did:key:"),
        (Exchange::Grant05, "did:peer:0"),
    ] {
        let w = world(true).await;
        let multikey = w.member.did.strip_prefix("did:key:").unwrap().to_string();
        did_hosting_common::server::auth::session::create_authenticated_session(
            &w.state.sessions_ks,
            w.state.jwt_keys.as_ref().unwrap(),
            &format!("{subject_form}{multikey}"),
            &Role::Admin,
            900,
            3600,
            Some(multikey),
            None,
        )
        .await
        .unwrap();
        let (rid, step2) = w.proved(ex).await;
        let (status, body) = w.respond(ex, &rid, &step2).await;
        assert_ne!(status, 200, "{ex:?} {subject_form}: {body}");
        assert_eq!(
            code(&body),
            "notAuthorized",
            "{ex:?} {subject_form}: {body}"
        );
        w.assert_no_session(&rid).await;
    }
}

/// Another member's session naming the approver's identity key as its
/// session key does not lock the approver out: `auth/authenticate` binds the
/// key its caller names without proof of possession, so only the approver's
/// own sessions count (VTI-KEY-235 is about keys acting for *the approver*).
#[tokio::test]
async fn another_members_session_naming_the_key_does_not_block_the_approver() {
    let w = world(true).await;
    let other = harness::member(&w.state, 41, Role::Admin).await;
    let multikey = w.member.did.strip_prefix("did:key:").unwrap().to_string();
    did_hosting_common::server::auth::session::create_authenticated_session(
        &w.state.sessions_ks,
        w.state.jwt_keys.as_ref().unwrap(),
        &other.did,
        &Role::Admin,
        900,
        3600,
        Some(multikey),
        None,
    )
    .await
    .unwrap();
    let (status, h, body) = w.sign_in(Exchange::Grant05).await;
    assert_eq!(status, 200, "{body}");
    w.assert_console_session(&h, &body).await;
}
