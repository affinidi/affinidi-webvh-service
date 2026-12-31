//! The management console's session, held in cookies no script can read.
//!
//! A request takes part only by naming [`CONSOLE_SESSION_HEADER`]:
//!
//! | value | meaning |
//! |---|---|
//! | `current` | act in the session the access cookie holds |
//! | `issue` | sign in or renew: the answer's tokens go into cookies |
//!
//! Without the header a request is what it always was: its `Authorization`
//! header counts, and any cookie it carries is ignored, never a fallback for a
//! bearer token that did not authenticate. With the header, `Authorization`
//! may not be present: a request names one credential, or is refused.
//!
//! **Forged requests.** A browser attaches cookies by itself, so
//! [`console_request`] refuses a request with the header unless it comes from
//! the console's own origin ([`ConsoleOrigin`], from `public_url`): exactly
//! one `Origin`, equal to it, and `Sec-Fetch-Site: same-origin` when the
//! browser sends that. It runs before any cookie is read, and for sign-ins
//! too, so another site can neither act in a session nor plant one. A bearer
//! request is not checked: no browser attaches that header by itself. `Host`
//! and `X-Forwarded-*` are never consulted, so a proxy in front changes
//! nothing.
//!
//! **Ports.** A browser sends a host's cookies to every port of it. The names
//! carry a port that is not the default, so two consoles on one host keep
//! separate sessions; the service on the other port still receives them.
//!
//! Nothing here logs a token or a cookie, and the cookie headers it writes are
//! marked sensitive.

use axum::http::{HeaderMap, HeaderValue, header};
use axum_extra::headers::authorization::Bearer;
use axum_extra::headers::{Authorization, HeaderMapExt};
use tracing::warn;

use crate::server::error::AppError;

/// The request header that says a request is the console's, and what it does
/// with the session cookies ([`ConsoleMode`]).
pub const CONSOLE_SESSION_HEADER: &str = "x-console-session";

/// What stands in a Trust Task member that must hold an access token, when a
/// cookie holds it. Not a token: nothing accepts it as one.
pub const ACCESS_COOKIE_REFERENCE: &str = "cookie:did-hosting-access";

/// What stands in a Trust Task member that must hold a refresh token, when a
/// cookie holds it: in the answer, and in the console's `auth/refresh`.
pub const REFRESH_COOKIE_REFERENCE: &str = "cookie:did-hosting-refresh";

const ACCESS_COOKIE: &str = "did-hosting-access";
const REFRESH_COOKIE: &str = "did-hosting-refresh";

/// The largest name and value every browser stores (RFC 6265bis §5.6). A
/// larger cookie is dropped without a word, so none is sent.
const MAX_COOKIE_BYTES: usize = 4096;

/// What a console request does with the session cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleMode {
    /// Acts in the session the access cookie holds.
    Current,
    /// Signs in or renews. The access cookie is not read.
    Issue,
}

/// The console's one address, and so the only origin its cookies are taken
/// from and given to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleOrigin {
    origin: String,
    /// `https`. Plain `http` is accepted on a loopback host alone, for local
    /// development, where browsers disagree on `Secure` and `__Host-`.
    secure: bool,
    /// A port other than the scheme's default.
    port: Option<u16>,
}

impl ConsoleOrigin {
    /// From the service's `public_url`: `https`, or `http` on a loopback host.
    /// `None` for anything else, which leaves cookie sessions off.
    pub fn from_public_url(public_url: &str) -> Option<Self> {
        if !crate::did::is_https_or_loopback(public_url) {
            return None;
        }
        let url = url::Url::parse(public_url).ok()?;
        let origin = url.origin();
        origin.is_tuple().then(|| Self {
            origin: origin.ascii_serialization(),
            secure: url.scheme() == "https",
            port: url.port(),
        })
    }

    /// The origin, as a browser writes it.
    pub fn as_str(&self) -> &str {
        &self.origin
    }

    fn cookie_name(&self, name: &str) -> String {
        // `__Host-`: a browser takes the cookie only when it is `Secure`,
        // `Path=/` and names no domain, so no other host can plant one.
        let prefix = if self.secure { "__Host-" } else { "" };
        match self.port {
            Some(port) => format!("{prefix}{name}-{port}"),
            None => format!("{prefix}{name}"),
        }
    }

    /// The access token the request's cookie holds.
    pub fn access_token(&self, headers: &HeaderMap) -> Result<Option<String>, AppError> {
        cookie_value(headers, &self.cookie_name(ACCESS_COOKIE))
    }

    /// The refresh token the request's cookie holds.
    pub fn refresh_token(&self, headers: &HeaderMap) -> Result<Option<String>, AppError> {
        cookie_value(headers, &self.cookie_name(REFRESH_COOKIE))
    }

    fn set_cookie(&self, name: &str, value: &str, max_age: u64) -> Result<HeaderValue, AppError> {
        let name = self.cookie_name(name);
        // The characters RFC 6265 allows in a value, less the quote.
        let plain = value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\'));
        if !plain {
            return Err(AppError::Internal(
                "a session token cannot be put in a cookie".into(),
            ));
        }
        if name.len() + value.len() > MAX_COOKIE_BYTES {
            return Err(AppError::Internal(format!(
                "a session cookie would exceed the {MAX_COOKIE_BYTES} bytes a browser stores"
            )));
        }
        let secure = if self.secure { "; Secure" } else { "" };
        let mut cookie = HeaderValue::try_from(format!(
            "{name}={value}; Path=/; Max-Age={max_age}{secure}; HttpOnly; SameSite=Lax"
        ))
        .map_err(|_| AppError::Internal("a session cookie is not a header value".into()))?;
        cookie.set_sensitive(true);
        Ok(cookie)
    }

    /// The `Set-Cookie` headers that hand a session's tokens to the console.
    pub fn issue(&self, tokens: &IssuedTokens) -> Result<Vec<HeaderValue>, AppError> {
        // A session without a refresh token clears the one of the session
        // before it: the two cookies always belong together.
        let (refresh, refresh_max_age) = match &tokens.refresh {
            Some((token, max_age)) => (token.as_str(), *max_age),
            None => ("", 0),
        };
        Ok(vec![
            self.set_cookie(ACCESS_COOKIE, &tokens.access, tokens.access_max_age)?,
            self.set_cookie(REFRESH_COOKIE, refresh, refresh_max_age)?,
        ])
    }

    /// The `Set-Cookie` headers that remove the console's cookies.
    pub fn clear(&self) -> Result<Vec<HeaderValue>, AppError> {
        Ok(vec![
            self.set_cookie(ACCESS_COOKIE, "", 0)?,
            self.set_cookie(REFRESH_COOKIE, "", 0)?,
        ])
    }
}

/// Tokens on their way into cookies.
#[derive(Clone)]
pub struct IssuedTokens {
    pub session_id: String,
    pub access: String,
    pub access_max_age: u64,
    /// The refresh token and the seconds it has left.
    pub refresh: Option<(String, u64)>,
}

impl std::fmt::Debug for IssuedTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedTokens")
            .field("session_id", &self.session_id)
            .field("access", &"<redacted>")
            .field("access_max_age", &self.access_max_age)
            .field("refresh", &self.refresh.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Whether the request is the console's, and what it asks for. `None` without
/// [`CONSOLE_SESSION_HEADER`]; an error when the request has the header and
/// may not use it. See the module docs for the rules.
pub fn console_request(
    headers: &HeaderMap,
    console: Option<&ConsoleOrigin>,
) -> Result<Option<ConsoleMode>, AppError> {
    let mut values = headers.get_all(CONSOLE_SESSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let mode = match (value.as_bytes(), values.next()) {
        (b"current", None) => ConsoleMode::Current,
        (b"issue", None) => ConsoleMode::Issue,
        _ => {
            return Err(AppError::invalid(
                "X-Console-Session must be sent once, as `current` or `issue`",
            ));
        }
    };
    console_sign_in(headers, console)?;
    Ok(Some(mode))
}

/// Whether the request may have a session put into cookies: it names no other
/// session, and comes from the console's own origin. The rules of
/// [`console_request`] apart from its header, for a task that hands a session
/// over in no other way and so needs no header to say it.
pub fn console_sign_in(
    headers: &HeaderMap,
    console: Option<&ConsoleOrigin>,
) -> Result<(), AppError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(AppError::invalid(
            "a request names one session: a cookie session and Authorization cannot be combined",
        ));
    }
    let Some(console) = console else {
        warn!("console request refused: public_url is not https, nor http on a loopback host");
        return Err(AppError::ConsoleOrigin { console: None });
    };
    let fetch_site_allows = headers
        .get_all("sec-fetch-site")
        .iter()
        .all(|v| v.as_bytes() == b"same-origin");
    if !origin_is(headers, &console.origin) || !fetch_site_allows {
        warn!(
            console = %console.origin,
            "console request refused: not sent from the console's own origin"
        );
        return Err(AppError::ConsoleOrigin {
            console: Some(console.origin.clone()),
        });
    }
    Ok(())
}

/// The one access token a request presents: its bearer token, or for a console
/// request in the current session, the access cookie's. `None` when the
/// request presents no session: neither header, or a sign-in.
pub fn session_token(
    headers: &HeaderMap,
    console: Option<&ConsoleOrigin>,
) -> Result<Option<String>, AppError> {
    match console_request(headers, console)? {
        Some(ConsoleMode::Issue) => Ok(None),
        Some(ConsoleMode::Current) => {
            let token = console
                .map(|c| c.access_token(headers))
                .transpose()?
                .flatten();
            // The console said it has a session, so none is a refusal.
            token.map(Some).ok_or_else(|| {
                AppError::Unauthorized("the request carries no console session".into())
            })
        }
        None if !headers.contains_key(header::AUTHORIZATION) => Ok(None),
        None => match headers.typed_try_get::<Authorization<Bearer>>() {
            Ok(Some(bearer)) => Ok(Some(bearer.token().to_string())),
            _ => {
                warn!("auth rejected: invalid Authorization header");
                Err(AppError::Unauthorized(
                    "missing or invalid Authorization header".into(),
                ))
            }
        },
    }
}

/// Exactly one `Origin` header, equal to `expected`, which is in the canonical
/// form browsers send.
fn origin_is(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    matches!((values.next(), values.next()), (Some(v), None) if v.as_bytes() == expected.as_bytes())
}

/// The value of the cookie `name`. An empty one counts as absent. More than
/// one is refused rather than chosen from.
fn cookie_value(headers: &HeaderMap, name: &str) -> Result<Option<String>, AppError> {
    let mut found = None;
    for line in headers.get_all(header::COOKIE) {
        // Another cookie on the line may hold any byte: read past it.
        for pair in line.as_bytes().split(|b| *b == b';') {
            let Some(value) = pair
                .trim_ascii()
                .strip_prefix(name.as_bytes())
                .and_then(|rest| rest.strip_prefix(b"="))
            else {
                continue;
            };
            let value = std::str::from_utf8(value)
                .map_err(|_| AppError::Unauthorized("unreadable session cookie".into()))?;
            if found.replace(value.to_string()).is_some() {
                warn!("auth rejected: a session cookie was sent more than once");
                return Err(AppError::Unauthorized(
                    "a session cookie was sent more than once".into(),
                ));
            }
        }
    }
    Ok(found.filter(|v| !v.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "https://control.example.com";

    fn https() -> ConsoleOrigin {
        ConsoleOrigin::from_public_url("https://control.example.com/").unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(*name, value.parse().unwrap());
        }
        h
    }

    fn console(pairs: &[(&'static str, &str)]) -> Result<Option<ConsoleMode>, AppError> {
        console_request(&headers(pairs), Some(&https()))
    }

    fn tokens(access: &str) -> IssuedTokens {
        IssuedTokens {
            session_id: "s-1".into(),
            access: access.into(),
            access_max_age: 900,
            refresh: Some(("refresh-1".into(), 86400)),
        }
    }

    #[test]
    fn only_https_or_a_loopback_public_url_has_cookie_sessions() {
        for good in [
            "https://a.example",
            "https://a.example:8443/x",
            "http://localhost:8532",
            "http://127.0.0.1:8532",
            "http://[::1]:8532",
        ] {
            assert!(ConsoleOrigin::from_public_url(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "a.example",
            "http://a.example",
            "http://10.0.0.5:8532",
            "http://localhost.evil.example",
            "file:///x",
        ] {
            assert!(ConsoleOrigin::from_public_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn cookies_have_exactly_these_attributes() {
        let set = https().issue(&tokens("jwt")).unwrap();
        let text: Vec<&str> = set.iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(
            text,
            [
                "__Host-did-hosting-access=jwt; Path=/; Max-Age=900; Secure; HttpOnly; SameSite=Lax",
                "__Host-did-hosting-refresh=refresh-1; Path=/; Max-Age=86400; Secure; HttpOnly; SameSite=Lax",
            ]
        );
        for cookie in &set {
            assert!(cookie.is_sensitive(), "never printed by a header log");
        }
        let cleared = https().clear().unwrap();
        assert_eq!(
            cleared[0],
            "__Host-did-hosting-access=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            cleared[1],
            "__Host-did-hosting-refresh=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn a_loopback_console_gets_cookies_every_browser_takes_over_http() {
        let local = ConsoleOrigin::from_public_url("http://localhost").unwrap();
        assert_eq!(
            local.issue(&tokens("jwt")).unwrap()[0],
            "did-hosting-access=jwt; Path=/; Max-Age=900; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn the_loopback_names_are_never_read_when_public_url_is_https() {
        // Any sibling host can plant an unprefixed name.
        let planted = headers(&[(
            "cookie",
            "did-hosting-access=planted; did-hosting-refresh=planted",
        )]);
        assert_eq!(https().access_token(&planted).unwrap(), None);
        assert_eq!(https().refresh_token(&planted).unwrap(), None);
    }

    #[test]
    fn two_consoles_on_one_host_keep_their_sessions_apart() {
        let a = https();
        let b = ConsoleOrigin::from_public_url("https://control.example.com:8443").unwrap();
        let set = b.issue(&tokens("b-jwt")).unwrap();
        assert!(
            set[0]
                .to_str()
                .unwrap()
                .starts_with("__Host-did-hosting-access-8443=b-jwt;")
        );
        // A browser sends both consoles' cookies to both.
        let both = headers(&[(
            "cookie",
            "__Host-did-hosting-access=a-jwt; __Host-did-hosting-access-8443=b-jwt",
        )]);
        assert_eq!(a.access_token(&both).unwrap().as_deref(), Some("a-jwt"));
        assert_eq!(b.access_token(&both).unwrap().as_deref(), Some("b-jwt"));
        // The scheme's own port, written out, is no port.
        assert_eq!(
            ConsoleOrigin::from_public_url("https://control.example.com:443").unwrap(),
            a
        );
    }

    #[test]
    fn a_session_without_a_refresh_token_drops_the_last_ones() {
        let mut t = tokens("jwt");
        t.refresh = None;
        let set = https().issue(&t).unwrap();
        assert!(
            set[1]
                .to_str()
                .unwrap()
                .contains("refresh=; Path=/; Max-Age=0")
        );
    }

    #[test]
    fn a_token_no_browser_would_store_or_that_breaks_the_header_is_refused() {
        let long = "a".repeat(MAX_COOKIE_BYTES);
        for bad in [long.as_str(), "a;b", "a b", "a\r\nb", "é"] {
            assert!(https().issue(&tokens(bad)).is_err());
        }
    }

    #[test]
    fn tokens_are_not_printed() {
        let shown = format!("{:?}", tokens("secret-access"));
        assert!(!shown.contains("secret-access") && !shown.contains("refresh-1"));
    }

    #[test]
    fn the_header_takes_one_known_value() {
        use ConsoleMode::*;
        assert_eq!(console(&[]).unwrap(), None);
        let from_home = |value: &str| console(&[(CONSOLE_SESSION_HEADER, value), ("origin", HOME)]);
        assert_eq!(from_home("current").unwrap(), Some(Current));
        assert_eq!(from_home("issue").unwrap(), Some(Issue));
        for bad in ["", "Current", "1", "current, issue"] {
            assert!(
                matches!(from_home(bad), Err(AppError::Validation { .. })),
                "{bad}"
            );
        }
        let twice = console(&[
            (CONSOLE_SESSION_HEADER, "current"),
            (CONSOLE_SESSION_HEADER, "current"),
            ("origin", HOME),
        ]);
        assert!(matches!(twice, Err(AppError::Validation { .. })));
    }

    #[test]
    fn another_origin_none_or_two_are_refused() {
        for mode in ["current", "issue"] {
            for origin in [
                "null",
                "",
                "http://control.example.com",
                "https://control.example.com:8443",
                "https://evil.control.example.com",
                "https://control.example.com.evil.example",
                "https://example.com",
                "https://control.example.com/",
                "https://CONTROL.example.com",
            ] {
                let got = console(&[(CONSOLE_SESSION_HEADER, mode), ("origin", origin)]);
                assert!(
                    matches!(got, Err(AppError::ConsoleOrigin { .. })),
                    "{mode} {origin}"
                );
            }
            let none = console(&[(CONSOLE_SESSION_HEADER, mode)]);
            assert!(matches!(none, Err(AppError::ConsoleOrigin { .. })));
            for second in [HOME, "null", "https://evil.example"] {
                let two = console(&[
                    (CONSOLE_SESSION_HEADER, mode),
                    ("origin", HOME),
                    ("origin", second),
                ]);
                assert!(
                    matches!(two, Err(AppError::ConsoleOrigin { .. })),
                    "{second}"
                );
            }
        }
    }

    #[test]
    fn the_address_a_proxy_uses_inside_counts_for_nothing() {
        let behind_proxy = |origin: &str| {
            console(&[
                (CONSOLE_SESSION_HEADER, "current"),
                ("host", "10.0.0.5:8532"),
                ("x-forwarded-host", "10.0.0.5:8532"),
                ("x-forwarded-proto", "http"),
                ("origin", origin),
            ])
        };
        assert!(behind_proxy(HOME).is_ok());
        for inside in ["http://10.0.0.5:8532", "https://10.0.0.5:8532"] {
            assert!(matches!(
                behind_proxy(inside),
                Err(AppError::ConsoleOrigin { .. })
            ));
        }
    }

    #[test]
    fn a_browser_that_says_the_request_crossed_origins_is_believed() {
        let with = |site: &str| {
            console(&[
                (CONSOLE_SESSION_HEADER, "current"),
                ("origin", HOME),
                ("sec-fetch-site", site),
            ])
        };
        assert!(with("same-origin").is_ok());
        for site in ["same-site", "cross-site", "none", ""] {
            assert!(
                matches!(with(site), Err(AppError::ConsoleOrigin { .. })),
                "{site}"
            );
        }
    }

    #[test]
    fn no_console_origin_means_no_console_session() {
        let h = headers(&[(CONSOLE_SESSION_HEADER, "issue"), ("origin", HOME)]);
        assert!(matches!(
            console_request(&h, None),
            Err(AppError::ConsoleOrigin { console: None })
        ));
        assert_eq!(console_request(&HeaderMap::new(), None).unwrap(), None);
    }

    #[test]
    fn a_request_presents_one_token() {
        let home = https();
        let token = |pairs: &[(&'static str, &str)]| session_token(&headers(pairs), Some(&home));
        let cookie = ("cookie", "a=b; __Host-did-hosting-access=c-tok; z=1");
        let current = (CONSOLE_SESSION_HEADER, "current");
        let issue = (CONSOLE_SESSION_HEADER, "issue");
        let origin = ("origin", HOME);
        let bearer = ("authorization", "Bearer b-tok");

        assert_eq!(token(&[]).unwrap(), None);
        assert_eq!(token(&[bearer]).unwrap().as_deref(), Some("b-tok"));
        // A cookie without the console's header is nothing at all.
        assert_eq!(token(&[cookie]).unwrap(), None);
        assert_eq!(token(&[cookie, bearer]).unwrap().as_deref(), Some("b-tok"));
        // ... and never what a broken bearer falls back to.
        for broken in ["Basic x", "Bearer", ""] {
            assert!(matches!(
                token(&[cookie, ("authorization", broken)]),
                Err(AppError::Unauthorized(_))
            ));
        }
        // The access cookie acts alone, without the refresh one.
        assert_eq!(
            token(&[cookie, current, origin]).unwrap().as_deref(),
            Some("c-tok")
        );
        assert_eq!(token(&[cookie, issue, origin]).unwrap(), None);
        assert!(matches!(
            token(&[current, origin]),
            Err(AppError::Unauthorized(_))
        ));
        for mode in [current, issue] {
            assert!(matches!(
                token(&[cookie, mode, origin, bearer]),
                Err(AppError::Validation { .. })
            ));
        }
    }

    #[test]
    fn a_cookie_sent_twice_is_refused_not_chosen_from() {
        for lines in [
            vec!["__Host-did-hosting-access=a; __Host-did-hosting-access=b"],
            vec!["__Host-did-hosting-access=a", "__Host-did-hosting-access=b"],
            vec!["__Host-did-hosting-access=; __Host-did-hosting-access=b"],
        ] {
            let mut pairs = vec![(CONSOLE_SESSION_HEADER, "current"), ("origin", HOME)];
            pairs.extend(lines.iter().map(|l| ("cookie", *l)));
            assert!(matches!(
                session_token(&headers(&pairs), Some(&https())),
                Err(AppError::Unauthorized(_))
            ));
        }
    }

    #[test]
    fn a_cookie_is_found_by_its_whole_name() {
        let h = headers(&[(
            "cookie",
            "x__Host-did-hosting-access=no; __Host-did-hosting-access2=no",
        )]);
        assert_eq!(https().access_token(&h).unwrap(), None);
        let mut h = HeaderMap::new();
        h.append(
            "cookie",
            HeaderValue::from_bytes(b"odd=\xff; __Host-did-hosting-refresh=r=1").unwrap(),
        );
        assert_eq!(https().refresh_token(&h).unwrap().as_deref(), Some("r=1"));
    }
}
