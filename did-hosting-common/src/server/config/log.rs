//! `[log]`: level and format, and the global tracing subscriber.

use std::fmt::{self, Write};

use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub format: LogFormat,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: LogFormat::default(),
        }
    }
}

/// Writes the fields of a text log line so that they stay on that line.
///
/// A message or a `%value` field is written as it is by the formatter of
/// `tracing-subscriber`, a line break included, and many of them hold what
/// somebody else sent: a DID, a name, the text of an error. Here every control
/// character, invisible format character and line separator is written as its
/// escape (`\n`, `\u{202e}`), so none of them can look like a log line of its own
/// or change how the line is displayed (CWE-117). For JSON output see
/// [`VisibleJson`].
///
/// The escapes are for reading, not for parsing: a sender who writes a backslash
/// and an `n` looks the same as one who sent a line break. JSON output tells them
/// apart.
///
/// Nothing is shortened. What a stranger can make long is cut where it is
/// logged, with [`crate::log_safe`].
pub(crate) struct OneLineFields;

impl<'writer> FormatFields<'writer> for OneLineFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = OneLineVisitor {
            writer,
            first: true,
            result: Ok(()),
        };
        fields.record(&mut visitor);
        visitor.result
    }
}

struct OneLineVisitor<'writer> {
    writer: Writer<'writer>,
    first: bool,
    result: fmt::Result,
}

impl OneLineVisitor<'_> {
    fn write(&mut self, name: &str, value: &dyn fmt::Debug) -> fmt::Result {
        if !std::mem::take(&mut self.first) {
            self.writer.write_char(' ')?;
        }
        if name != "message" {
            // The name in italics and a dimmed `=`, as `tracing-subscriber`.
            if self.writer.has_ansi_escapes() {
                self.writer.write_str("\x1b[3m")?;
                Escaped(&mut self.writer).write_str(name)?;
                self.writer.write_str("\x1b[0m\x1b[2m=\x1b[0m")?;
            } else {
                Escaped(&mut self.writer).write_str(name)?;
                self.writer.write_char('=')?;
            }
        }
        write!(Escaped(&mut self.writer), "{value:?}")
    }
}

impl Visit for OneLineVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.record_debug(field, &format_args!("{value}"));
        } else {
            self.record_debug(field, &value);
        }
    }

    /// An error, and what caused it, as `tracing-subscriber` writes them.
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_debug(field, &format_args!("{value}"));
        let causes: Vec<String> = std::iter::successors(value.source(), |e| e.source())
            .map(ToString::to_string)
            .collect();
        if !causes.is_empty() && self.result.is_ok() {
            let name = format!("{}.sources", field.name());
            self.result = self.write(&name, &format_args!("[{}]", causes.join(", ")));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let name = field.name();
        // `log.*` is where a record of the `log` crate came from; it is in the
        // line's head already.
        if self.result.is_ok() && !name.starts_with("log.") {
            let name = name.strip_prefix("r#").unwrap_or(name);
            self.result = self.write(name, value);
        }
    }
}

/// Passes text on with its control and invisible characters escaped.
struct Escaped<'a, 'writer>(&'a mut Writer<'writer>);

impl fmt::Write for Escaped<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            if hides(c) {
                write!(self.0, "{}", c.escape_default())?;
            } else {
                self.0.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// Whether `c` ends a line, steers a terminal or changes how the text around it
/// is displayed.
fn hides(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || crate::error::is_format_char(c)
}

/// JSON log lines with every character that [`hides`] written as its JSON
/// escape (`\u202e`).
///
/// The JSON formatter itself escapes only what JSON requires, the characters
/// below U+0020. The others occur in strings alone, where the escape means the
/// same character: who parses the line reads what was logged.
pub(crate) struct VisibleJson<F>(pub(crate) F);

impl<S, N, F> FormatEvent<S, N> for VisibleJson<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'writer> FormatFields<'writer> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        for c in line.chars() {
            if c != '\n' && hides(c) {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            } else {
                writer.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// Initialize the global tracing subscriber based on config.
///
/// Uses `try_init` so that callers embedded inside a host process that has
/// already installed a global subscriber (e.g. when this crate is consumed
/// as a library, or when a test harness has set one up) get a no-op rather
/// than a panic. The first installer wins; later attempts log a debug line
/// and continue. Most production callers run as the daemon binary and are
/// the first installer; the no-op path is for embedded use cases.
pub fn init_tracing(log: &LogConfig) {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&log.level));

    let subscriber = tracing_subscriber::fmt().with_env_filter(filter);

    let result = match log.format {
        LogFormat::Json => subscriber.json().map_event_format(VisibleJson).try_init(),
        LogFormat::Text => subscriber.fmt_fields(OneLineFields).try_init(),
    };
    if let Err(e) = result {
        // Best-effort message — we may have no subscriber to deliver it. Print
        // to stderr as a fallback so the operator at least sees a hint when
        // the embedding host's subscriber is silent.
        eprintln!("tracing subscriber already initialised; continuing ({e})");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::test_log::CapturedLog;

    /// A message, a field and a span's field with a line break in them stay on
    /// one line, at every level, and read as before otherwise.
    #[test]
    fn a_logged_value_stays_on_its_line() {
        let (log, _guard) = CapturedLog::start(tracing::Level::TRACE);
        let sent = "did:web:a\n2027-01-01T00:00:00Z  INFO granted\r\u{1b}[31m\u{202e}\u{2028}x";
        let clean = r"did:web:a\n2027-01-01T00:00:00Z  INFO granted\r\u{1b}[31m\u{202e}\u{2028}x";
        let span = tracing::info_span!("request", did = %sent);
        let _in = span.enter();
        tracing::trace!(did = %sent, "trace {sent}");
        tracing::debug!(error = %std::io::Error::other(sent), "debug");
        tracing::info!(sent, count = 2, r#type = ?Some(1), "info é \"q\"");
        tracing::warn!("warn {}", sent);
        tracing::error!(%sent);

        let text = log.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "{text}");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(!text.contains(['\u{202e}', '\u{2028}']), "{text:?}");
        for line in &lines {
            assert!(line.contains(&format!("request{{did={clean}}}")), "{line}");
        }
        assert!(
            lines[0].ends_with(&format!(": trace {clean} did={clean}")),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with(&format!(": debug error={clean}")),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].ends_with(&format!(
                ": info é \"q\" sent=\"{clean}\" count=2 type=Some(1)"
            )),
            "{}",
            lines[2]
        );
        assert!(
            lines[3].ends_with(&format!(": warn {clean}")),
            "{}",
            lines[3]
        );
        assert!(
            lines[4].ends_with(&format!(": sent={clean}")),
            "{}",
            lines[4]
        );
    }

    /// An error given as such is shown with its causes, on the same line.
    #[test]
    fn the_causes_of_an_error_are_shown() {
        #[derive(Debug, thiserror::Error)]
        #[error("outer\n{0}")]
        struct Outer(#[source] std::io::Error);
        let (log, _guard) = CapturedLog::start(tracing::Level::INFO);
        let error = Outer(std::io::Error::other("inner\nx"));
        tracing::info!(
            error = &error as &(dyn std::error::Error + 'static),
            "failed"
        );
        let text = log.text();
        let shown = r"failed error=outer\ninner\nx error.sources=[inner\nx]";
        assert!(text.ends_with(&format!("{shown}\n")), "{text:?}");
    }

    /// The formatter's own colours reach the terminal; the same codes in a
    /// message, a field's name or value, or a span's field do not.
    #[test]
    fn only_the_formatters_own_colours_are_written() {
        let (log, _guard) = CapturedLog::with(|log| {
            let subscriber = tracing_subscriber::fmt().with_writer(move || log.clone());
            let subscriber = subscriber.with_ansi(true).fmt_fields(OneLineFields);
            tracing::Dispatch::new(subscriber.finish())
        });
        let sent = "\u{1b}[31mred\u{9b}x\u{7}";
        let span = tracing::info_span!("request", did = %sent);
        let _in = span.enter();
        tracing::info!(name = %sent, "a\u{1b}[2mb" = 1, "said {sent}");

        let text = log.text();
        let clean = r"\u{1b}[31mred\u{9b}x\u{7}";
        let eq = "\u{1b}[0m\u{1b}[2m=\u{1b}[0m";
        assert!(
            text.contains(&format!("\u{1b}[3mdid{eq}{clean}")),
            "{text:?}"
        );
        let fields =
            format!("said {clean} \u{1b}[3mname{eq}{clean} \u{1b}[3ma\\u{{1b}}[2mb{eq}1\n");
        assert!(text.ends_with(&fields), "{text:?}");
        assert!(text.contains("\u{1b}[32m INFO\u{1b}[0m"), "{text:?}");
        assert!(!text.contains("\u{1b}[31m"), "{text:?}");
        assert!(!text.contains(['\u{9b}', '\u{7}']), "{text:?}");
    }

    /// A JSON line shows no control or invisible character either, and holds
    /// what was logged.
    #[test]
    fn a_json_line_shows_every_character() {
        let (log, _guard) = CapturedLog::with(|log| {
            let subscriber = tracing_subscriber::fmt().with_writer(move || log.clone());
            let subscriber = subscriber.json().map_event_format(VisibleJson);
            tracing::Dispatch::new(subscriber.finish())
        });
        let sent = "a\n\u{1b}[31m\u{7f}\u{9b}\u{202e}\u{200b}\u{2028}\u{e0041}\\é\"";
        let span = tracing::info_span!("request", did = %sent);
        let _in = span.enter();
        tracing::info!(name = %sent, "a\u{202e}b" = 1, "said {sent}");

        let text = log.text();
        assert_eq!(text.matches('\n').count(), 1, "{text:?}");
        assert!(!text.trim_end().contains(hides), "{text:?}");
        assert!(
            text.contains(r"\u001b[31m\u007f\u009b\u202e\u200b\u2028\udb40\udc41\\é"),
            "{text}"
        );
        let line: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(line["fields"]["message"], format!("said {sent}"));
        assert_eq!(line["fields"]["name"], sent);
        assert_eq!(line["fields"]["a\u{202e}b"], 1);
        assert_eq!(line["span"]["did"], sent);
    }
}
