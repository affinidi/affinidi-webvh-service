//! What a test logs, read back by that test. For tests only.

use std::sync::{Arc, Mutex, OnceLock};

use tracing::dispatcher::Dispatch;
use tracing::subscriber::{DefaultGuard, NoSubscriber};

/// What this thread logs while the guard of [`CapturedLog::start`] lives.
#[derive(Clone, Default)]
pub struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CapturedLog {
    /// Capture this thread's log, up to `level`.
    ///
    /// Whether a log line is wanted at all is decided once for the process,
    /// when a thread first reaches it. While `tracing` knows of a single
    /// subscriber it asks only the one of that thread, so another test, with
    /// none, would turn the line off for this one too. A second subscriber
    /// that is always there has it ask all of them.
    pub fn start(level: tracing::Level) -> (Self, DefaultGuard) {
        Self::with(|log| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(level)
                .with_writer(move || log.clone())
                .with_ansi(false)
                .fmt_fields(crate::server::config::OneLineFields);
            Dispatch::new(subscriber.finish())
        })
    }

    /// [`Self::start`] with the subscriber `make` gives for the log.
    pub(crate) fn with(make: impl FnOnce(Self) -> Dispatch) -> (Self, DefaultGuard) {
        static SECOND: OnceLock<Dispatch> = OnceLock::new();
        SECOND.get_or_init(|| Dispatch::new(NoSubscriber::new()));
        let log = Self::default();
        let guard = tracing::dispatcher::set_default(&make(log.clone()));
        (log, guard)
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line that another thread, which captures nothing, reaches first is
    /// still captured here.
    #[test]
    fn a_line_first_reached_by_another_thread_is_captured() {
        let line = || tracing::warn!("said by both");
        let (log, _guard) = CapturedLog::start(tracing::Level::INFO);
        std::thread::spawn(line).join().unwrap();
        assert_eq!(log.text(), "");
        line();
        assert_eq!(log.text().matches("said by both").count(), 1);
    }
}
