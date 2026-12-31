//! The console's sessions in cookies, end to end over the control plane's
//! router: a sign-in and a renewal with `X-Console-Session: issue` put the
//! tokens into cookies and none into the answer, `current` acts in the
//! cookie's session, and `POST /api/auth/sign-out` ends it.
//!
//! The rules for the header, the origin and the cookies are tested one by one
//! in `did_hosting_common::server::auth::console_session`; here, that the
//! routes apply them. The other two sign-ins are in `src/oob/tests.rs`
//! (`redeem`) and `src/control_tasks/enrol_tests.rs` (passkeys).

use std::sync::Arc;

use affinidi_data_integrity::DidKeyResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::auth::jwt::JwtKeys;
use did_hosting_common::server::auth::session::{get_session_by_refresh, store_refresh_index};
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use did_hosting_control::test_support::TestServer;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const CONTROL: &str = "did:webvh:test:control.example.com";
const TT: &str = "https://trusttasks.org/spec/";
/// `public_url` of the test server.
const HOME: &str = "https://control.test";
const ACCESS: &str = "__Host-did-hosting-access";
const REFRESH: &str = "__Host-did-hosting-refresh";
const REFRESH_REFERENCE: &str = "cookie:did-hosting-refresh";

struct Key {
    did: String,
    secret: Secret,
}

fn key(seed: u8) -> Key {
    let mut secret = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let pk = secret.get_public_keymultibase().expect("multibase");
    let did = format!("did:key:{pk}");
    secret.id = format!("{did}#{pk}");
    Key { did, secret }
}

async fn harness() -> TestServer {
    let mut h = TestServer::start().await;
    h.state.trust_tasks_verifier = Some(Arc::new(TransportBoundVerifier::with_resolver(Arc::new(
        DidKeyResolver,
    ))));
    h
}

/// A `type_uri` request from `issuer`, signed by `by`.
async fn signed(type_uri: &str, issuer: &str, payload: Value, by: &Key) -> Value {
    let typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!("{TT}{type_uri}"),
        "issuer": issuer,
        "recipient": CONTROL,
        "issuedAt": affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap(),
        "payload": payload,
    }))
    .unwrap();
    let mut out = serde_json::to_value(&typed).unwrap();
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &out,
        &by.secret,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .expect("sign");
    out["proof"] = serde_json::to_value(&proof).unwrap();
    out
}

type Headers<'a> = &'a [(&'a str, &'a str)];

async fn send(
    h: &TestServer,
    path: &str,
    headers: Headers<'_>,
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let resp = h
        .router()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .expect("router responds");
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, headers, body)
}

async fn post(h: &TestServer, headers: Headers<'_>, doc: &Value) -> (StatusCode, HeaderMap, Value) {
    send(
        h,
        "/api/trust-tasks",
        headers,
        serde_json::to_vec(doc).unwrap(),
    )
    .await
}

const ISSUE: Headers<'static> = &[("x-console-session", "issue"), ("origin", HOME)];

fn set_cookies(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect()
}

/// The two values an answer set, after checking every attribute.
fn issued(headers: &HeaderMap) -> (String, String) {
    let set = set_cookies(headers);
    assert_eq!(set.len(), 2, "{set:?}");
    let value = |cookie: &str, name: &str| {
        let (pair, attributes) = cookie.split_once("; ").unwrap();
        let max_age = attributes
            .strip_prefix("Path=/; Max-Age=")
            .and_then(|a| a.strip_suffix("; Secure; HttpOnly; SameSite=Lax"))
            .unwrap_or_else(|| panic!("{cookie}"));
        assert!(max_age.parse::<u64>().unwrap() > 0, "{cookie}");
        let value = pair.strip_prefix(&format!("{name}=")).expect(name);
        assert!(!value.is_empty());
        value.to_string()
    };
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    (value(set[0], ACCESS), value(set[1], REFRESH))
}

/// An answer to the console: who is signed in, and neither token anywhere.
fn assert_no_token(body: &Value, access: &str, refresh: &str) {
    let text = body.to_string();
    assert!(!text.contains(access) && !text.contains(refresh), "{body}");
    assert_eq!(
        body["payload"]["tokens"]["accessToken"], "cookie:did-hosting-access",
        "{body}"
    );
    assert_eq!(
        body["payload"]["tokens"]["refreshToken"], REFRESH_REFERENCE,
        "{body}"
    );
}

/// `auth/authenticate/0.3` by `subject`, naming `session_key` if any.
async fn authenticate(h: &TestServer, subject: &Key, session_key: Option<&Key>) -> Value {
    let ask = signed("auth/challenge/0.1", &subject.did, json!({}), subject).await;
    let (status, _, body) = post(h, &[], &ask).await;
    assert_eq!(status, StatusCode::OK, "challenge: {body}");
    let mut payload = json!({
        "challenge": body["payload"]["challenge"],
        "sessionId": body["payload"]["sessionId"],
    });
    if let Some(k) = session_key {
        payload["sessionKey"] = json!(k.did);
    }
    signed("auth/authenticate/0.3", &subject.did, payload, subject).await
}

/// Sign `subject` in at the console with `browser`'s key: the two cookies.
async fn sign_in(h: &TestServer, subject: &Key, browser: &Key) -> (String, String) {
    h.add_acl(&subject.did, Role::Admin).await;
    let doc = authenticate(h, subject, Some(browser)).await;
    let (status, headers, body) = post(h, ISSUE, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, refresh) = issued(&headers);
    assert_no_token(&body, &access, &refresh);
    (access, refresh)
}

async fn list(subject: &Key, browser: &Key) -> Value {
    signed("acl/list/0.3", &subject.did, json!({}), browser).await
}

async fn renewal(token: &str, browser: &Key) -> Value {
    signed(
        "auth/refresh/0.2",
        &browser.did,
        json!({ "refreshToken": token }),
        browser,
    )
    .await
}

async fn live(h: &TestServer, refresh: &str) -> bool {
    get_session_by_refresh(&h.state.sessions_ks, refresh)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn a_console_signs_in_acts_and_renews_without_seeing_a_token() {
    let h = harness().await;
    let (alice, browser) = (key(1), key(2));
    h.add_acl(&alice.did, Role::Admin).await;
    let doc = authenticate(&h, &alice, Some(&browser)).await;
    let (status, headers, body) = post(&h, ISSUE, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, refresh) = issued(&headers);
    assert_no_token(&body, &access, &refresh);
    let session = &body["payload"]["ext"]["com.affinidi.did-hosting"]["session"];
    assert_eq!(session["subject"], alice.did, "{body}");
    assert_eq!(session["role"], "admin", "{body}");
    assert_eq!(session["id"], body["payload"]["session"]["id"], "{body}");
    assert!(session["expiresAt"].is_string() && session["renewableUntil"].is_string());

    // The access cookie alone carries the session: the browser's key signs
    // for the subject only within it.
    let cookie = format!("{ACCESS}={access}");
    let current = |cookie: String| {
        [
            ("x-console-session", "current".to_string()),
            ("origin", HOME.to_string()),
            ("sec-fetch-site", "same-origin".to_string()),
            ("cookie", cookie),
        ]
    };
    let acting = current(cookie);
    let acting: Vec<(&str, &str)> = acting.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let doc = list(&alice, &browser).await;
    let (status, headers, body) = post(&h, &acting, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(set_cookies(&headers).is_empty());

    // Renew by the reference; the old access cookie the browser also sends is
    // not read.
    let both = format!("{ACCESS}={access}; {REFRESH}={refresh}");
    let doc = renewal(REFRESH_REFERENCE, &browser).await;
    let renewing = [
        ("x-console-session", "issue"),
        ("origin", HOME),
        ("cookie", both.as_str()),
    ];
    let (status, headers, body) = post(&h, &renewing, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (new_access, new_refresh) = issued(&headers);
    assert_no_token(&body, &new_access, &new_refresh);
    assert_ne!((&access, &refresh), (&new_access, &new_refresh));

    // The access token it replaced is over; the new one works.
    let doc = list(&alice, &browser).await;
    let (status, _, _) = post(&h, &acting, &doc).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let acting = current(format!("{ACCESS}={new_access}"));
    let acting: Vec<(&str, &str)> = acting.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let doc = list(&alice, &browser).await;
    let (status, _, body) = post(&h, &acting, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn any_other_client_still_gets_its_tokens_and_no_cookie() {
    let h = harness().await;
    let (alice, browser) = (key(3), key(4));
    h.add_acl(&alice.did, Role::Admin).await;
    let doc = authenticate(&h, &alice, Some(&browser)).await;
    // Being a browser at the console's address changes nothing by itself.
    let (status, headers, body) = post(&h, &[("origin", HOME)], &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(set_cookies(&headers).is_empty());
    assert!(body["payload"].get("ext").is_none(), "{body}");
    let tokens = &body["payload"]["tokens"];
    let access = tokens["accessToken"].as_str().unwrap();
    let refresh = tokens["refreshToken"].as_str().unwrap();
    assert!(!access.starts_with("cookie:") && !refresh.starts_with("cookie:"));

    // The bearer works from anywhere, as it did, whatever cookie is beside it.
    let bearer = format!("Bearer {access}");
    let doc = list(&alice, &browser).await;
    let (status, _, body) = post(
        &h,
        &[
            ("authorization", &bearer),
            ("origin", "https://elsewhere.example"),
            ("sec-fetch-site", "cross-site"),
            ("cookie", "__Host-did-hosting-access=junk"),
        ],
        &doc,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A renewal without the header answers with tokens too, and a page that
    // was handed tokens turns them into cookies with it.
    let (status, headers, body) = post(&h, &[], &renewal(refresh, &browser).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(set_cookies(&headers).is_empty());
    let handed = body["payload"]["tokens"]["refreshToken"].as_str().unwrap();
    let (status, headers, body) = post(&h, ISSUE, &renewal(handed, &browser).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, refresh) = issued(&headers);
    assert_no_token(&body, &access, &refresh);
    assert!(!live(&h, handed).await, "the handed token is spent");
}

/// What a page on another site can make a browser send: the cookies, and at
/// worst the header. Nothing is done, and no cookie is set or cleared.
#[tokio::test]
async fn a_forged_request_does_nothing() {
    let h = harness().await;
    let (alice, browser) = (key(5), key(6));
    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    let cookies = format!("{ACCESS}={access}; {REFRESH}={refresh}");
    let elsewhere: [Headers<'_>; 7] = [
        &[],
        &[("origin", "null")],
        &[("origin", HOME), ("origin", HOME)],
        &[("origin", HOME), ("origin", "https://evil.example")],
        &[("origin", "https://evil.example")],
        &[("origin", "http://control.test")],
        &[("origin", HOME), ("sec-fetch-site", "same-site")],
    ];
    for from in elsewhere {
        for (path, mode) in [
            ("/api/trust-tasks", "current"),
            ("/api/trust-tasks", "issue"),
            ("/api/auth/sign-out", "current"),
        ] {
            let mut headers = vec![("x-console-session", mode), ("cookie", cookies.as_str())];
            headers.extend_from_slice(from);
            // A well-signed document does not make up for it.
            let doc = if mode == "issue" {
                renewal(REFRESH_REFERENCE, &browser).await
            } else {
                list(&alice, &browser).await
            };
            let body = serde_json::to_vec(&doc).unwrap();
            let (status, answer, body) = send(&h, path, &headers, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path} {mode} {from:?}");
            assert!(set_cookies(&answer).is_empty());
            assert!(!body.to_string().contains(&access));
        }
    }
    assert!(live(&h, &refresh).await, "neither renewed nor ended");

    // Without the header, all a form can send, the cookies count for nothing.
    let doc = list(&alice, &browser).await;
    let (status, _, body) = post(&h, &[("cookie", cookies.as_str())], &doc).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    let (status, _, _) = send(
        &h,
        "/api/auth/sign-out",
        &[("cookie", cookies.as_str()), ("origin", HOME)],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(live(&h, &refresh).await);
}

#[tokio::test]
async fn a_request_that_names_two_sessions_is_refused() {
    let h = harness().await;
    let (alice, browser) = (key(7), key(8));
    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    let (bearer, cookie) = (format!("Bearer {access}"), format!("{ACCESS}={access}"));
    let base = [("origin", HOME), ("cookie", cookie.as_str())];
    let doc = list(&alice, &browser).await;
    for mode in ["current", "issue"] {
        let mut headers = base.to_vec();
        headers.extend([("x-console-session", mode), ("authorization", &bearer)]);
        let (status, _, _) = post(&h, &headers, &doc).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{mode}");
    }
    for (planted, name) in [("first", "before"), ("last", "after")] {
        let twice = match planted {
            "first" => format!("{ACCESS}=planted; {cookie}"),
            _ => format!("{cookie}; {ACCESS}=planted"),
        };
        let headers = [
            ("x-console-session", "current"),
            ("origin", HOME),
            ("cookie", twice.as_str()),
        ];
        let (status, _, _) = post(&h, &headers, &doc).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "planted {name}");
    }
    assert!(live(&h, &refresh).await);
}

/// `current` with no session, a broken one, or only names that belong to
/// local development.
#[tokio::test]
async fn the_console_without_a_valid_cookie_is_signed_out() {
    let h = harness().await;
    let (alice, browser) = (key(9), key(10));
    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    let doc = list(&alice, &browser).await;
    for cookie in [
        String::new(),
        format!("{ACCESS}="),
        format!("{ACCESS}=junk"),
        format!("{ACCESS}={refresh}"),
        // The names used on http://localhost, with a real token.
        format!("did-hosting-access={access}; did-hosting-refresh={refresh}"),
        // A session that can be renewed, without its access cookie.
        format!("{REFRESH}={refresh}"),
    ] {
        let headers = [
            ("x-console-session", "current"),
            ("origin", HOME),
            ("cookie", cookie.as_str()),
        ];
        let (status, _, _) = post(&h, &headers, &doc).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{cookie}");
    }
}

#[tokio::test]
async fn a_renewal_needs_the_cookie_the_key_and_the_header() {
    let h = harness().await;
    let (alice, browser, thief) = (key(11), key(12), key(13));
    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    let cookie = format!("{REFRESH}={refresh}");
    let with_cookie = [
        ("x-console-session", "issue"),
        ("origin", HOME),
        ("cookie", cookie.as_str()),
    ];
    let good = renewal(REFRESH_REFERENCE, &browser).await;

    // The access cookie without the refresh one.
    let only_access = format!("{ACCESS}={access}");
    let headers = [
        ("x-console-session", "issue"),
        ("origin", HOME),
        ("cookie", only_access.as_str()),
    ];
    // The reference means nothing without the header, nor with `current`.
    let no_header = [("origin", HOME), ("cookie", cookie.as_str())];
    let full = format!("{only_access}; {cookie}");
    let current = [
        ("x-console-session", "current"),
        ("origin", HOME),
        ("cookie", full.as_str()),
    ];
    for headers in [&headers[..], &no_header, &current] {
        let (status, answer, body) = post(&h, headers, &good).await;
        assert_ne!(status, StatusCode::OK, "{headers:?} {body}");
        assert!(set_cookies(&answer).is_empty());
    }
    // Someone else's key, or none.
    let theirs = renewal(REFRESH_REFERENCE, &thief).await;
    let mut unsigned = renewal(REFRESH_REFERENCE, &browser).await;
    unsigned.as_object_mut().unwrap().remove("proof");
    for doc in [theirs, unsigned] {
        let (status, answer, body) = post(&h, &with_cookie, &doc).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(set_cookies(&answer).is_empty());
    }
    // None of it spent the token.
    let again = renewal(REFRESH_REFERENCE, &browser).await;
    let (status, _, body) = post(&h, &with_cookie, &again).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_console_session_is_always_bound_to_a_key() {
    let h = harness().await;
    let alice = key(14);
    h.add_acl(&alice.did, Role::Admin).await;
    let doc = authenticate(&h, &alice, None).await;
    let (status, headers, body) = post(&h, ISSUE, &doc).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(set_cookies(&headers).is_empty());

    // Nor does a session made without one become a console's.
    let doc = authenticate(&h, &alice, None).await;
    let (status, _, body) = post(&h, &[], &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refresh = body["payload"]["tokens"]["refreshToken"].as_str().unwrap();
    let (status, headers, body) = post(&h, ISSUE, &renewal(refresh, &alice).await).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(set_cookies(&headers).is_empty());
    assert!(live(&h, refresh).await, "and is not spent");
}

/// A sign-in sent as `current` has nowhere to put its tokens.
#[tokio::test]
async fn a_sign_in_that_does_not_say_so_is_refused_before_it_starts() {
    let h = harness().await;
    let (alice, browser) = (key(15), key(16));
    let (access, _) = sign_in(&h, &alice, &browser).await;
    let cookie = format!("{ACCESS}={access}");
    let doc = authenticate(&h, &alice, Some(&browser)).await;
    let headers = [
        ("x-console-session", "current"),
        ("origin", HOME),
        ("cookie", cookie.as_str()),
    ];
    let (status, answer, body) = post(&h, &headers, &doc).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(set_cookies(&answer).is_empty());
    assert!(body["payload"].get("tokens").is_none(), "{body}");
}

/// The longest DID the ACL takes still fits a cookie.
#[tokio::test]
async fn the_longest_subject_fits_a_cookie() {
    use did_hosting_common::server::acl::MAX_DID_LEN;
    let h = harness().await;
    let browser = key(17);
    let subject = format!("did:web:{}", "a".repeat(MAX_DID_LEN - "did:web:".len()));
    h.add_acl(&subject, Role::Admin).await;
    let auth = did_hosting_common::server::config::AuthConfig::default();
    let tokens = did_hosting_common::server::auth::session::create_authenticated_session(
        &h.state.sessions_ks,
        h.state.jwt_keys.as_ref().unwrap(),
        &subject,
        &Role::Admin,
        auth.access_token_expiry,
        auth.refresh_token_expiry,
        Some(browser.did.trim_start_matches("did:key:").to_string()),
        Some((vec!["passkey".into()], "aal2".into())),
    )
    .await
    .unwrap();
    let doc = renewal(&tokens.refresh_token, &browser).await;
    let (status, headers, body) = post(&h, ISSUE, &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    issued(&headers);
}

const CLEARED: [&str; 2] = [
    "__Host-did-hosting-access=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
    "__Host-did-hosting-refresh=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
];

async fn sign_out(h: &TestServer, cookie: &str) {
    let headers = [
        ("x-console-session", "current"),
        ("origin", HOME),
        ("cookie", cookie),
    ];
    let (status, answer, _) = send(h, "/api/auth/sign-out", &headers, vec![]).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{cookie}");
    assert_eq!(set_cookies(&answer), CLEARED, "{cookie}");
}

#[tokio::test]
async fn signing_out_ends_the_session_and_clears_both_cookies() {
    let h = harness().await;
    let (alice, browser) = (key(18), key(19));

    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    sign_out(&h, &format!("{ACCESS}={access}; {REFRESH}={refresh}")).await;
    assert!(!live(&h, &refresh).await);

    // Either cookie is enough.
    let (access, refresh) = sign_in(&h, &alice, &browser).await;
    sign_out(&h, &format!("{ACCESS}={access}")).await;
    assert!(!live(&h, &refresh).await);
    let (_, refresh) = sign_in(&h, &alice, &browser).await;
    sign_out(&h, &format!("{REFRESH}={refresh}")).await;
    assert!(!live(&h, &refresh).await);
}

#[tokio::test]
async fn signing_out_works_with_an_expired_or_unknown_session() {
    let h = harness().await;
    let (alice, browser) = (key(20), key(21));
    let (access, refresh) = sign_in(&h, &alice, &browser).await;

    // The same access token, expired an hour ago.
    let keys = h.state.jwt_keys.as_ref().unwrap();
    let mut claims = keys.decode(&access).unwrap();
    claims.exp = JwtKeys::new_claims(String::new(), String::new(), String::new(), 0).exp - 3600;
    let expired = keys.encode(&claims).unwrap();
    assert!(keys.decode(&expired).is_err(), "really expired");
    sign_out(&h, &format!("{ACCESS}={expired}; {REFRESH}={refresh}")).await;
    assert!(!live(&h, &refresh).await, "ended by its refresh cookie");

    // Both gone from the store, unreadable, sent twice, or absent.
    for cookie in [
        format!("{ACCESS}={expired}; {REFRESH}={refresh}"),
        format!("{ACCESS}=junk; {REFRESH}=junk"),
        format!("{ACCESS}=a; {ACCESS}=b; {REFRESH}=a; {REFRESH}=b"),
        String::new(),
    ] {
        sign_out(&h, &cookie).await;
    }
}

/// An access token a renewal has replaced ends nothing: the session it was for
/// has moved on.
#[tokio::test]
async fn signing_out_with_a_replaced_token_leaves_the_session_alone() {
    let h = harness().await;
    let (alice, browser) = (key(22), key(23));
    let (old_access, refresh) = sign_in(&h, &alice, &browser).await;
    let (status, headers, body) = post(&h, ISSUE, &renewal(&refresh, &browser).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (access, refresh) = issued(&headers);
    let keys = h.state.jwt_keys.as_ref().unwrap();
    assert_eq!(
        keys.decode(&old_access).unwrap().session_id,
        keys.decode(&access).unwrap().session_id
    );
    sign_out(&h, &format!("{ACCESS}={old_access}")).await;
    assert!(live(&h, &refresh).await);
}

/// A sign-in of the same subject reuses the session's id. If the replaced
/// refresh token can still be looked up (a race or a store error left its
/// entry behind), signing out with it does not end the newer session.
#[tokio::test]
async fn signing_out_with_an_older_sign_ins_cookie_leaves_the_newer_session_alone() {
    let h = harness().await;
    let (alice, first, second) = (key(31), key(32), key(33));
    let (_, old) = sign_in(&h, &alice, &first).await;
    let (_, new) = sign_in(&h, &alice, &second).await;
    let sessions = &h.state.sessions_ks;
    let id = get_session_by_refresh(sessions, &new)
        .await
        .unwrap()
        .unwrap();
    store_refresh_index(sessions, &old, &id).await.unwrap();

    sign_out(&h, &format!("{REFRESH}={old}")).await;
    assert!(live(&h, &new).await);
    sign_out(&h, &format!("{REFRESH}={new}")).await;
    assert!(!live(&h, &new).await);
}

#[tokio::test]
async fn only_the_consoles_own_sign_out_is_served() {
    let h = harness().await;
    for headers in [
        &[][..],
        &[("origin", HOME)],
        &[("origin", HOME), ("x-console-session", "issue")],
        &[("origin", HOME), ("x-console-session", "yes")],
    ] {
        let (status, answer, _) = send(&h, "/api/auth/sign-out", headers, vec![]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{headers:?}");
        assert!(set_cookies(&answer).is_empty());
    }
}

/// `public_url` decides, not the address the request reached the service at.
#[tokio::test]
async fn behind_a_proxy_only_the_public_address_counts() {
    let h = harness().await;
    let (alice, browser) = (key(25), key(26));
    let (access, _) = sign_in(&h, &alice, &browser).await;
    let cookie = format!("{ACCESS}={access}");
    let doc = list(&alice, &browser).await;
    let from = |origin| {
        [
            ("x-console-session", "current"),
            ("cookie", cookie.as_str()),
            ("host", "10.0.0.5:8532"),
            ("x-forwarded-host", "10.0.0.5:8532"),
            ("origin", origin),
        ]
    };
    let (status, _, body) = post(&h, &from("http://10.0.0.5:8532"), &doc).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "console_origin", "console": HOME }));
    let (status, _, body) = post(&h, &from(HOME), &doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn without_a_usable_public_url_there_are_no_cookie_sessions() {
    for public_url in [None, Some("http://control.test")] {
        let mut h = harness().await;
        Arc::make_mut(&mut h.state.config).public_url = public_url.map(str::to_string);
        let (alice, browser) = (key(27), key(28));
        h.add_acl(&alice.did, Role::Admin).await;
        let doc = authenticate(&h, &alice, Some(&browser)).await;
        let origin = public_url.unwrap_or(HOME);
        let headers = [("x-console-session", "issue"), ("origin", origin)];
        let (status, answer, _) = post(&h, &headers, &doc).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{public_url:?}");
        assert!(set_cookies(&answer).is_empty());
        // The document was not touched: a token client signs in with it.
        let (status, _, body) = post(&h, &[], &doc).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// Step-up is opened with the session's current access token: the cookie's
/// counts as the bearer's does.
#[tokio::test]
async fn a_step_up_is_opened_with_the_cookies_token() {
    let h = harness().await;
    let (alice, browser) = (key(29), key(30));
    let (access, _) = sign_in(&h, &alice, &browser).await;
    let id = h.state.jwt_keys.as_ref().unwrap().decode(&access).unwrap();
    let cookie = format!("{ACCESS}={access}");
    let doc = || {
        signed(
            "auth/step-up/start/0.2",
            &alice.did,
            json!({ "sessionId": id.session_id }),
            &alice,
        )
    };
    let unknown = "auth/step-up/start:sessionUnknown";
    let (_, _, body) = post(&h, &[("cookie", cookie.as_str())], &doc().await).await;
    assert_eq!(body["payload"]["code"], unknown, "{body}");
    let headers = [
        ("x-console-session", "current"),
        ("origin", HOME),
        ("cookie", cookie.as_str()),
    ];
    let (_, _, body) = post(&h, &headers, &doc().await).await;
    assert_ne!(body["payload"]["code"], unknown, "{body}");
}

#[tokio::test]
async fn the_login_page_learns_where_the_console_works() {
    async fn console(h: &TestServer) -> Value {
        let request = Request::get("/api/sign-in/readiness")
            .body(Body::empty())
            .unwrap();
        let resp = h.router().oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        // Present either way: absent means a control plane without cookies.
        body.get("console").expect("console").clone()
    }

    let mut h = harness().await;
    assert_eq!(console(&h).await, json!(HOME));

    Arc::make_mut(&mut h.state.config).public_url = Some("http://control.test".into());
    assert_eq!(console(&h).await, Value::Null);
}
