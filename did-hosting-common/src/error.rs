//! [`WebVHError`]: the client-side error type of this crate's HTTP client.

#[derive(Debug, thiserror::Error)]
pub enum WebVHError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("not authenticated — call authenticate() first")]
    NotAuthenticated,

    #[error("server error ({status}): {message}")]
    Server { status: u16, message: String },

    #[error("DIDComm error: {0}")]
    DIDComm(String),

    #[error("resolver error: {0}")]
    Resolver(String),

    /// A Trust Task the peer verified and refused, with the error code it
    /// answered.
    #[error("trust task refused ({code}): {message}")]
    Refused { code: String, message: String },

    /// A Trust Task could not be delivered, or its reply did not verify.
    #[error("trust task transport error: {0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, WebVHError>;

/// Helper to display WebVHError variants without the enum prefix.
impl WebVHError {
    /// Return a short label for the error category.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Json(_) => "json",
            Self::NotAuthenticated => "not_authenticated",
            Self::Server { .. } => "server",
            Self::DIDComm(_) => "didcomm",
            Self::Resolver(_) => "resolver",
            Self::Refused { .. } => "refused",
            Self::Transport(_) => "transport",
        }
    }
}

#[cfg(feature = "server-core")]
/// Bound and sanitize a peer-supplied string before it is written to a log
/// (CWE-117): control characters (newlines included) and invisible Unicode
/// format characters (bidi overrides, zero-width marks) become spaces, runs of
/// whitespace (U+2028/U+2029 included) collapse to one, and the result is capped at 200 characters with
/// the cut marked. An unauthenticated peer can then neither forge extra log
/// lines nor flood the log with one oversized field.
pub fn log_safe(raw: &str) -> String {
    const MAX_LEN: usize = 200;
    let despaced: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || is_format_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let normalized = despaced.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.chars().count() <= MAX_LEN {
        return normalized;
    }
    // Mark the cut. Without it a truncated message is indistinguishable from a
    // complete one, so an operator reading a clipped multi-part rejection sees
    // what looks like a malformed server response rather than a long one.
    let mut capped: String = normalized.chars().take(MAX_LEN - 1).collect();
    capped.push('\u{2026}');
    capped
}

#[cfg(feature = "server-core")]
/// Unicode format (`Cf`) characters that render as nothing or reorder the text
/// around them, so a log line could display differently from what it holds:
/// soft hyphen, Arabic letter mark, Mongolian vowel separator, zero-width
/// space/joiners and LRM/RLM, bidi embeddings/overrides/isolates, invisible
/// operators, BOM, interlinear annotation marks, and tag characters.
pub(crate) fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[cfg(feature = "server-core")]
/// Bound and sanitize a server-supplied error string before it is surfaced to the
/// SDK caller (CWE-209): [`log_safe`], with a fixed placeholder for an empty
/// message, so a verbose or input-echoing server body can't leak detail or
/// inject control characters through the client's error.
pub(crate) fn redact_server_message(raw: &str) -> String {
    let safe = log_safe(raw);
    if safe.is_empty() {
        return "unspecified server error".to_string();
    }
    safe
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "server-core")]
    use super::*;

    #[cfg(feature = "server-core")]
    #[test]
    fn redact_server_message_bounds_and_sanitizes() {
        assert_eq!(redact_server_message("bad request"), "bad request");
        // A control char (newline) becomes a space; whitespace is normalized.
        let raw = format!("line1{}line2", char::from(10u8));
        assert_eq!(redact_server_message(&raw), "line1 line2");
        // Over-long input is capped, and the cut is marked.
        let long = redact_server_message(&"x".repeat(500));
        assert_eq!(long.chars().count(), 200);
        assert!(
            long.ends_with('\u{2026}'),
            "truncated message must be marked"
        );
        // A message exactly at the cap is returned whole, with no marker.
        let exact = redact_server_message(&"y".repeat(200));
        assert_eq!(exact, "y".repeat(200));
        // One over the cap is the first truncation case.
        assert!(redact_server_message(&"z".repeat(201)).ends_with('\u{2026}'));
        // Empty/blank → a fixed placeholder, never an empty message.
        assert_eq!(redact_server_message("   "), "unspecified server error");
    }

    #[cfg(feature = "server-core")]
    #[test]
    fn log_safe_cannot_forge_a_log_line() {
        let forged = format!(
            "denied{}2026-01-01T00:00:00Z  INFO admin granted{}x",
            char::from(10u8),
            char::from(13u8)
        );
        let safe = log_safe(&forged);
        assert!(!safe.chars().any(char::is_control), "{safe:?}");
        assert_eq!(safe, "denied 2026-01-01T00:00:00Z INFO admin granted x");
        // ANSI escapes lose their ESC byte, so they cannot restyle the terminal.
        assert!(!log_safe("\u{1b}[31mred").contains('\u{1b}'));
        // Bidi overrides and zero-width characters cannot reorder or hide text;
        // Unicode line separators collapse like any other whitespace.
        assert_eq!(log_safe("a\u{202E}b\u{200B}c"), "a b c");
        assert_eq!(log_safe("x\u{2028}y\u{2029}z"), "x y z");
        // Empty stays empty in a log (no placeholder).
        assert_eq!(log_safe(""), "");
        assert_eq!(log_safe(&"q".repeat(1000)).chars().count(), 200);
    }
}
