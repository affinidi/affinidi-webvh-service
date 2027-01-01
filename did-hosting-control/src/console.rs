//! The console's cookie sessions on this control plane: the tasks that issue a
//! session put its tokens into cookies instead of their answer, and
//! [`sign_out`] ends the session and clears them. The rules a request must
//! meet, and the cookies themselves, are
//! [`did_hosting_common::server::auth::console_session`].
//!
//! An answer is signed, so its tokens are taken out before it is built
//! ([`ConsoleExchange::keep`]), and the cookies join the HTTP response once it
//! has succeeded ([`deliver`]). If it has not, nobody holds the session, and
//! it is ended.

use std::sync::OnceLock;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tracing::{error, info, warn};

use did_hosting_common::epoch_to_rfc3339;
use did_hosting_common::server::auth::console_session::{
    ACCESS_COOKIE_REFERENCE, ConsoleMode, ConsoleOrigin, IssuedTokens, REFRESH_COOKIE_REFERENCE,
    console_request, console_sign_in,
};
use did_hosting_common::server::auth::extractor::AuthState;
use did_hosting_common::server::auth::session::{
    Cause, HeldToken, end_session_holding, get_session_by_refresh, now_epoch,
};
use did_hosting_common::server::error::AppError;

use crate::messaging::HttpsFacts;
use crate::server::AppState;

/// One console request ([`console_request`] has allowed it), and the session
/// it issued, if it did.
pub(crate) struct ConsoleExchange {
    origin: ConsoleOrigin,
    mode: ConsoleMode,
    issued: OnceLock<IssuedCookies>,
}

struct IssuedCookies {
    session_id: String,
    /// The access token's `jti`: which sign-in of `session_id` this is.
    token_id: String,
    cookies: Vec<HeaderValue>,
}

impl ConsoleExchange {
    /// `None` for a request that is not the console's; an error for one that
    /// claims to be and may not.
    pub(crate) fn open(state: &AppState, headers: &HeaderMap) -> Result<Option<Self>, AppError> {
        let origin = state.console_origin();
        let mode = console_request(headers, origin.as_ref())?;
        Ok(mode.zip(origin).map(|(mode, origin)| Self {
            origin,
            mode,
            issued: OnceLock::new(),
        }))
    }

    /// For `auth/oob/redeem`, which hands a session over in cookies only: a
    /// request without the header is read as `issue`, under the same rules.
    pub(crate) fn sign_in(state: &AppState, headers: &HeaderMap) -> Result<Self, AppError> {
        let origin = state.console_origin();
        console_sign_in(headers, origin.as_ref())?;
        Ok(Self {
            origin: origin.ok_or(AppError::ConsoleOrigin { console: None })?,
            mode: ConsoleMode::Issue,
            issued: OnceLock::new(),
        })
    }

    /// Keep `tokens` (a Trust Task's `TokenResponse`) for the cookies, and
    /// return the `ext` that tells the console whose session it now has. If
    /// they do not fit into cookies, the session is ended.
    pub(crate) async fn keep(&self, state: &AppState, tokens: &Value) -> Result<Value, AppError> {
        let access = tokens["accessToken"]
            .as_str()
            .ok_or_else(|| AppError::Internal("the sign-in issued no access token".into()))?;
        let claims = state
            .jwt_keys
            .as_deref()
            .ok_or_else(|| AppError::Config("auth not configured".into()))?
            .decode(access)?;
        let now = now_epoch();
        let refresh = tokens["refreshToken"]
            .as_str()
            .zip(tokens["refreshExpiresIn"].as_u64())
            .map(|(token, left)| (token.to_string(), left));
        let renewable_until = refresh.as_ref().map(|(_, left)| now.saturating_add(*left));
        let cookies = self.origin.issue(&IssuedTokens {
            session_id: claims.session_id.clone(),
            access: access.to_string(),
            access_max_age: claims.exp.saturating_sub(now),
            refresh,
        });
        let kept = cookies.and_then(|cookies| {
            self.issued
                .set(IssuedCookies {
                    session_id: claims.session_id.clone(),
                    token_id: claims.jti.clone(),
                    cookies,
                })
                .map_err(|_| AppError::Internal("one request issued two sessions".into()))
        });
        if let Err(e) = kept {
            end_undelivered(state, &claims.session_id, &claims.jti).await;
            return Err(e);
        }
        let mut session = json!({
            "id": claims.session_id,
            "subject": claims.sub,
            "role": claims.role,
            "expiresAt": epoch_to_rfc3339(claims.exp),
        });
        if let Some(until) = renewable_until {
            session["renewableUntil"] = json!(epoch_to_rfc3339(until));
        }
        Ok(json!({ crate::oob::http::SESSION_EXT_NAMESPACE: { "session": session } }))
    }

    /// [`Self::keep`] the tokens of `payload`, an answer whose `tokens` the
    /// specification requires: references to the cookies take their place.
    pub(crate) async fn withhold(
        &self,
        state: &AppState,
        payload: &mut Value,
    ) -> Result<(), AppError> {
        let ext = self.keep(state, &payload["tokens"]).await?;
        payload["tokens"]["accessToken"] = json!(ACCESS_COOKIE_REFERENCE);
        if payload["tokens"].get("refreshToken").is_some() {
            payload["tokens"]["refreshToken"] = json!(REFRESH_COOKIE_REFERENCE);
        }
        payload["ext"] = ext;
        Ok(())
    }
}

/// Where a task that issues a session puts its tokens: into the console's
/// cookies (`Some`), or in the answer, as for every other client. Asked before
/// anything is spent. A console request that did not say it is signing in is
/// refused: its tokens may go nowhere.
pub(crate) fn delivery<'a>(
    https: Option<&'a HttpsFacts<'_>>,
) -> Result<Option<&'a ConsoleExchange>, AppError> {
    match https.and_then(|h| h.console.as_ref()) {
        None => Ok(None),
        Some(c) if c.mode == ConsoleMode::Issue => Ok(Some(c)),
        Some(_) => Err(AppError::invalid(
            "the console signs in and renews with `X-Console-Session: issue`",
        )),
    }
}

/// The refresh token an `auth/refresh` names: the one it holds, or for
/// [`REFRESH_COOKIE_REFERENCE`] in a console renewal, the cookie's.
pub(crate) fn presented_refresh_token(
    https: Option<&HttpsFacts<'_>>,
    presented: &str,
) -> Result<String, AppError> {
    if presented != REFRESH_COOKIE_REFERENCE {
        return Ok(presented.to_string());
    }
    let none = || AppError::Unauthorized("the request carries no refresh cookie".into());
    let console = delivery(https)?.ok_or_else(none)?;
    let headers = https.map(|h| h.headers).ok_or_else(none)?;
    console.origin.refresh_token(headers)?.ok_or_else(none)
}

/// Put the cookies of the session `console` issued on `answer`, or end that
/// session when the answer is no success.
pub(crate) async fn deliver(
    state: &AppState,
    console: Option<ConsoleExchange>,
    answer: Result<Response, AppError>,
) -> Result<Response, AppError> {
    let Some(issued) = console.and_then(|c| c.issued.into_inner()) else {
        return answer;
    };
    match answer {
        Ok(mut response) if response.status() == StatusCode::OK => {
            set_cookies(&mut response, issued.cookies);
            Ok(response)
        }
        refused => {
            end_undelivered(state, &issued.session_id, &issued.token_id).await;
            refused
        }
    }
}

fn set_cookies(response: &mut Response, cookies: Vec<HeaderValue>) {
    let headers = response.headers_mut();
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

async fn end_undelivered(state: &AppState, session_id: &str, token_id: &str) {
    let cause = Cause::service("its tokens could not be delivered");
    if let Err(e) = end_session(state, session_id, HeldToken::Access(token_id), cause).await {
        error!(error = %e, "could not end a console session that was not delivered");
    }
}

/// End `session_id` and what a sign-in stored beside it, if `held` is still
/// its token: a later sign-in of the same subject may have taken over the id.
async fn end_session(
    state: &AppState,
    session_id: &str,
    held: HeldToken<'_>,
    cause: Cause<'_>,
) -> Result<bool, AppError> {
    let ended = end_session_holding(&state.sessions_ks, session_id, held, cause).await?;
    if ended {
        crate::trust_tasks_auth::delete_auth_proxy_meta(state, session_id).await?;
    }
    Ok(ended)
}

/// `POST /api/auth/sign-out`: end the console's session and clear its cookies.
///
/// Not a Trust Task: only an HTTP answer can clear cookies no script can
/// reach, and signing out must work when the browser has lost the key a
/// document is signed with. It takes no body, and nothing but the console's
/// own request ([`console_request`]).
///
/// Either cookie names the session, so an expired access token does not keep
/// one alive. The cookies are cleared whatever they held; `503` says that the
/// session could not be ended here and runs until it expires.
pub(crate) async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let console = ConsoleExchange::open(&state, &headers)?
        .filter(|c| c.mode == ConsoleMode::Current)
        .ok_or_else(|| AppError::invalid("sign out with `X-Console-Session: current`"))?;
    let status = match end_cookie_sessions(&state, &console.origin, &headers).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(e) => {
            error!(error = %e, "console sign-out: the session could not be ended");
            StatusCode::SERVICE_UNAVAILABLE
        }
    };
    let mut response = status.into_response();
    set_cookies(&mut response, console.origin.clear()?);
    Ok(response)
}

async fn end_cookie_sessions(
    state: &AppState,
    console: &ConsoleOrigin,
    headers: &HeaderMap,
) -> Result<(), AppError> {
    let signed_out = Cause::subject("signed out of the console");
    // A cookie that cannot be read, or a token that does not verify, names no
    // session; the cookies are cleared all the same.
    let access = console.access_token(headers).ok().flatten();
    let claims = state
        .jwt_keys
        .as_deref()
        .zip(access)
        .and_then(|(keys, token)| keys.decode(&token).ok());
    if let Some(claims) = claims {
        let held = HeldToken::Access(&claims.jti);
        end_session(state, &claims.session_id, held, signed_out).await?;
    }
    if let Some(token) = console.refresh_token(headers).ok().flatten()
        && let Some(session_id) = get_session_by_refresh(&state.sessions_ks, &token).await?
    {
        end_session(state, &session_id, HeldToken::Refresh(&token), signed_out).await?;
    }
    Ok(())
}

/// At start-up: say at which address the console works, or that nobody can
/// sign in to it and why. It is one address only, so an operator who opens
/// another finds the reason here.
pub(crate) fn log_console_address(state: &AppState) {
    match console_address(state.config.public_url.as_deref()) {
        Ok((origin, true)) => {
            info!(console = %origin, "the console works only at this address (public_url)");
        }
        Ok((origin, false)) => warn!(
            console = %origin,
            "the console works only at this address (public_url), and over plain http its session \
             cookies are not `Secure`: for local development only"
        ),
        Err(reason) => {
            warn!("nobody can sign in to the console: {reason}. API clients are not affected");
        }
    }
}

/// The console's origin and whether its cookies are `Secure`, or why no
/// console session is possible. The reason does not repeat the value, which
/// may be anything.
fn console_address(public_url: Option<&str>) -> Result<(String, bool), &'static str> {
    let url = public_url.ok_or("public_url is not set")?;
    let origin = ConsoleOrigin::from_public_url(url).ok_or(
        "public_url is neither an https address nor http on this machine (such as http://localhost)",
    )?;
    let secure = origin.as_str().starts_with("https:");
    Ok((origin.as_str().to_string(), secure))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_tasks::harness;
    use did_hosting_common::server::acl::Role;
    use did_hosting_common::server::auth::session::{
        SessionUpdate, create_authenticated_session, get_session, update_session_with,
    };

    fn exchange(state: &AppState) -> ConsoleExchange {
        let mut headers = HeaderMap::new();
        headers.insert("x-console-session", HeaderValue::from_static("issue"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://control.test"),
        );
        ConsoleExchange::open(state, &headers).unwrap().unwrap()
    }

    async fn session(state: &AppState) -> (String, Value) {
        let tokens = create_authenticated_session(
            &state.sessions_ks,
            state.jwt_keys.as_ref().unwrap(),
            "did:example:dana",
            &Role::Admin,
            900,
            86400,
            None,
            None,
        )
        .await
        .unwrap();
        let id = tokens.session_id.clone();
        let tokens = serde_json::to_value(tokens.into_canonical().tokens).unwrap();
        (id, tokens)
    }

    async fn is_live(state: &AppState, id: &str) -> bool {
        get_session(&state.sessions_ks, id).await.unwrap().is_some()
    }

    #[test]
    fn the_start_up_log_names_the_address_or_the_reason() {
        let at = |url| console_address(Some(url));
        // As a browser writes it: no path, no default port.
        assert_eq!(
            at("HTTPS://Dids.Example.org:443/x/"),
            Ok(("https://dids.example.org".into(), true))
        );
        assert_eq!(
            at("https://dids.example.org:8443"),
            Ok(("https://dids.example.org:8443".into(), true))
        );
        assert_eq!(
            at("http://localhost:8534"),
            Ok(("http://localhost:8534".into(), false))
        );
        assert!(console_address(None).unwrap_err().contains("not set"));
        for url in ["http://dids.example.org", "dids.example.org", ""] {
            assert!(at(url).unwrap_err().contains("neither"), "{url}");
        }
    }

    #[tokio::test]
    async fn only_a_success_carries_the_cookies_and_anything_else_ends_the_session() {
        let (state, _dir) = harness::state().await;
        for (answer, delivered) in [
            (Ok(StatusCode::OK), true),
            (Ok(StatusCode::NO_CONTENT), false),
            (Ok(StatusCode::FORBIDDEN), false),
            (Err(AppError::Internal("no reply".into())), false),
        ] {
            let (id, tokens) = session(&state).await;
            let console = exchange(&state);
            console.keep(&state, &tokens).await.unwrap();
            let answer = answer.map(IntoResponse::into_response);
            let got = deliver(&state, Some(console), answer).await;
            let cookies = got.map_or(0, |r| {
                r.headers().get_all(header::SET_COOKIE).iter().count()
            });
            assert_eq!(cookies, if delivered { 2 } else { 0 });
            assert_eq!(is_live(&state, &id).await, delivered);
        }
    }

    /// A second sign-in of the same subject takes over the id while the first
    /// one's answer is on its way, and fails.
    #[tokio::test]
    async fn an_answer_that_fails_does_not_end_a_later_sign_in() {
        let (state, _dir) = harness::state().await;
        let (id, tokens) = session(&state).await;
        let console = exchange(&state);
        console.keep(&state, &tokens).await.unwrap();
        let update = update_session_with(&state.sessions_ks, &id, |s| {
            s.token_id = Some("the-second-sign-in".into());
            true
        })
        .await
        .unwrap();
        assert!(matches!(update, SessionUpdate::Updated(_)));
        let failed = Err(AppError::Internal("no reply".into()));
        assert!(deliver(&state, Some(console), failed).await.is_err());
        assert!(is_live(&state, &id).await);
    }

    #[tokio::test]
    async fn a_session_that_does_not_fit_a_cookie_is_ended() {
        let (state, _dir) = harness::state().await;
        let (id, mut tokens) = session(&state).await;
        let keys = state.jwt_keys.as_deref().unwrap();
        let mut claims = keys
            .decode(tokens["accessToken"].as_str().unwrap())
            .unwrap();
        claims.sub = format!("did:example:{}", "a".repeat(4096));
        tokens["accessToken"] = json!(keys.encode(&claims).unwrap());
        assert!(exchange(&state).keep(&state, &tokens).await.is_err());
        assert!(!is_live(&state, &id).await);
    }
}
