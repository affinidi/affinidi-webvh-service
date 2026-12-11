//! **Retired configuration settings**: the registry of `config.toml` settings
//! a service no longer reads, and what an upgrade does with each.
//!
//! An operator who upgrades keeps the `config.toml` setup wrote. Every config
//! table is `deny_unknown_fields`, so a key whose field was removed would stop
//! the service at start. Each binary therefore lists the settings it retired
//! (`did-hosting-server`, `did-hosting-control` and `did-hosting-daemon` each
//! have a `RETIRED_SETTINGS`), and [`Disposition`] says what happens:
//!
//! - **[`Ignore`](Disposition::Ignore)**: the value no longer has any effect,
//!   or dropping it is as safe or safer. The service loads without it, warns,
//!   and at startup comments the line out of the file when it can write it
//!   ([`migrate_file`]); `config-migrate` does the same offline.
//! - **[`Refuse`](Disposition::Refuse)**: dropping it would silently weaken a
//!   security control or change where data or keys come from. The service does
//!   not start, and the error names the fix.
//!
//! **The rule for choosing.** Never mark a setting `Ignore` if ignoring it
//! weakens a security control or changes stored data without the operator
//! knowing. When only some values are safe to drop, say so with
//! [`Applies::Bool`] and add a second, `Refuse` entry for the rest.
//!
//! A config lives only in the file (and the environment): the store holds no
//! settings, so there is nothing to tolerate there. `[fjall]` is an ordinary
//! table of the file and is covered like any other.
//!
//! Mirrors the VTA's `vta-config` registry, so operators of both see the same
//! comment format.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::server::error::AppError;

/// What an upgrade does with a retired setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// No effect any more: load without it, warn, comment it out.
    Ignore,
    /// Dropping it would weaken security or change data: refuse to start.
    Refuse,
}

/// Which values of a retired key an entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// Whatever the value (a table, an array of tables, a string …).
    AnyValue,
    /// Only this boolean.
    Bool(bool),
}

impl Applies {
    fn matches(self, value: &toml::Value) -> bool {
        match self {
            Applies::AnyValue => true,
            Applies::Bool(b) => value.as_bool() == Some(b),
        }
    }
}

/// One retired setting.
#[derive(Debug)]
pub struct RetiredSetting {
    /// Dotted path as `config.toml` spells it (`trust_tasks.enforce_proofs`).
    /// May name a whole table or array of tables (`watchers`).
    pub path: &'static str,
    /// The values this entry covers.
    pub applies: Applies,
    /// When it was retired: date and change.
    pub retired_in: &'static str,
    /// One line, no secrets, no newlines: written into the file above the
    /// commented-out line.
    pub reason: &'static str,
    /// What the operator should do. For `Refuse` this is the error.
    pub guidance: &'static str,
    pub disposition: Disposition,
    /// The value can hold a secret: never logged or shown, and not kept in
    /// the commented-out line (`<value removed>`).
    pub value_is_secret: bool,
}

/// A binary's registry: one or more lists (its own and shared sections').
pub type Registry = &'static [&'static [RetiredSetting]];

impl RetiredSetting {
    /// The setting as a log line shows it: `[section] key`, plus the value
    /// only when it is a boolean (never a secret).
    pub fn display(&self) -> String {
        let mut out = match self.path.rsplit_once('.') {
            Some((s, k)) => format!("[{s}] {k}"),
            None => self.path.to_string(),
        };
        if let Applies::Bool(b) = self.applies {
            out.push_str(if b { " = true" } else { " = false" });
        }
        out
    }
}

fn entries(registry: Registry) -> impl Iterator<Item = &'static RetiredSetting> {
    registry.iter().flat_map(|list| list.iter())
}

/// The value at a dotted path, walking tables only.
fn value_at<'a>(table: &'a toml::Table, path: &str) -> Option<&'a toml::Value> {
    let mut parts = path.split('.');
    let mut value = table.get(parts.next()?)?;
    for part in parts {
        value = value.as_table()?.get(part)?;
    }
    Some(value)
}

/// Every retired setting `table` holds, in registry order, at most one per
/// path (entries with the same path are tried in order; the first match wins).
pub fn find(table: &toml::Table, registry: Registry) -> Vec<&'static RetiredSetting> {
    let mut found: Vec<&'static RetiredSetting> = Vec::new();
    for setting in entries(registry) {
        if found.iter().any(|f| f.path == setting.path) {
            continue;
        }
        if let Some(value) = value_at(table, setting.path)
            && setting.applies.matches(value)
        {
            found.push(setting);
        }
    }
    found
}

/// The refusal for every `Refuse` entry in `found`, or `None`.
pub fn refusals(found: &[&'static RetiredSetting]) -> Option<String> {
    let lines: Vec<String> = found
        .iter()
        .filter(|s| s.disposition == Disposition::Refuse)
        .map(|s| format!("{}: {}", s.display(), s.guidance))
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The config text to parse: `text` itself, or — when it holds `Ignore`
/// settings — `text` without them, so the strict parser accepts a file an
/// older version wrote. A `Refuse` setting fails the load, naming the fix.
///
/// Nothing is written or logged here (a CLI subcommand loads the config
/// too); the file is edited at startup by [`migrate_file`].
pub fn tolerate<'a>(
    text: &'a str,
    registry: Registry,
    file: &Path,
) -> Result<Cow<'a, str>, AppError> {
    // A file that does not parse at all is the typed parser's to report,
    // with its line and column.
    let Ok(table) = text.parse::<toml::Table>() else {
        return Ok(Cow::Borrowed(text));
    };
    let found = find(&table, registry);
    if let Some(refused) = refusals(&found) {
        return Err(AppError::Config(format!(
            "{} holds settings this version no longer accepts:\n{refused}",
            file.display()
        )));
    }
    let ignored: Vec<_> = found
        .into_iter()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect();
    if ignored.is_empty() {
        return Ok(Cow::Borrowed(text));
    }
    // Prefer the commented-out text: it keeps the typed parser's line
    // numbers meaningful. Otherwise drop the keys from the parsed table.
    let stamp = Stamp {
        date: "0000-00-00",
        service: "",
        version: "",
    };
    if let Ok(rewrite) = comment_out(text, &ignored, &stamp)
        && rewrite.manual.is_empty()
        && let Some(new) = rewrite.text
    {
        return Ok(Cow::Owned(new));
    }
    let mut table = table;
    for s in &ignored {
        let path: Vec<&str> = s.path.split('.').collect();
        remove_path(&mut table, &path);
    }
    toml::to_string(&table)
        .map(Cow::Owned)
        .map_err(|e| AppError::Config(format!("failed to re-serialise {}: {e}", file.display())))
}

/// `[secrets]` keys every service retired when secrets moved to
/// `vti-secrets` (#237). All refused: the service no longer reads keys from
/// where these say they are, so starting without them would start it with
/// other keys, or none.
pub static SECRETS_RETIRED: &[RetiredSetting] = &[
    RetiredSetting {
        path: "secrets.plaintext",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#237)",
        reason: "keys are no longer kept in config.toml",
        guidance: "`[secrets.plaintext]` kept the service's private keys in config.toml; \
                   secrets now live in the `[secrets] backend` (vti-secrets) and these are not \
                   read. Recreate the deployment's secrets with `setup`, then delete the section.",
        disposition: Disposition::Refuse,
        value_is_secret: true,
    },
    RetiredSetting {
        path: "secrets.plaintext_bootstrap_seed",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#237)",
        reason: "the offline-bootstrap seed lives in the secrets backend",
        guidance: "`plaintext_bootstrap_seed` is no longer read: an offline setup in progress \
                   cannot be completed from it. Re-run the offline setup, then delete the line.",
        disposition: Disposition::Refuse,
        value_is_secret: true,
    },
    RetiredSetting {
        path: "secrets.plaintext_mode",
        applies: Applies::Bool(false),
        retired_in: "2026-09-28 (#237)",
        reason: "`false` was the default; the backend is chosen by `backend`",
        guidance: "Remove the line; `[secrets] backend` selects the backend.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
    },
    RetiredSetting {
        path: "secrets.plaintext_mode",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#237)",
        reason: "replaced by `backend = \"plaintext\"` and `confirm_plaintext`",
        guidance: "`plaintext_mode = true` is no longer read, and keys stored that way are not \
                   found. Plaintext secrets are for tests only: set `backend = \"plaintext\"` and \
                   `confirm_plaintext = true` (or choose a secure backend) and recreate the \
                   secrets with `setup`, then delete the line.",
        disposition: Disposition::Refuse,
        value_is_secret: false,
    },
];

// ── Commenting retired lines out ────────────────────────────────────────────

/// What a commented-out line is stamped with.
#[derive(Debug, Clone, Copy)]
pub struct Stamp<'a> {
    /// `YYYY-MM-DD`.
    pub date: &'a str,
    /// The crate doing the edit (`did-hosting-server`).
    pub service: &'a str,
    /// Its version.
    pub version: &'a str,
}

impl Stamp<'_> {
    fn line(&self, reason: &str) -> String {
        format!(
            "# {} retired ({} {}): {reason}",
            self.date, self.service, self.version
        )
    }
}

/// One setting commented out.
#[derive(Debug, Clone)]
pub struct Edit {
    pub setting: &'static RetiredSetting,
    /// 1-based line in the original file where it starts.
    pub line: usize,
    /// How many original lines it covered.
    pub lines: usize,
}

/// A setting the rewriter leaves for a person, and why.
#[derive(Debug, Clone)]
pub struct ManualEdit {
    pub setting: &'static RetiredSetting,
    pub line: Option<usize>,
    pub why: &'static str,
}

/// The result of [`comment_out`].
#[derive(Debug, Clone, Default)]
pub struct Rewrite {
    /// The new text, `None` when nothing changed.
    pub text: Option<String>,
    pub edits: Vec<Edit>,
    pub manual: Vec<ManualEdit>,
}

/// What one line of the file is.
#[derive(Debug, Clone, PartialEq)]
enum Line {
    /// Blank or a comment.
    Other,
    /// A `[table]` or `[[array]]` header.
    Header { path: Vec<String> },
    /// `key = value`; `cont` further lines belong to the value.
    Key {
        path: Vec<String>,
        key_text: String,
        cont: usize,
    },
    /// A continuation line of a multi-line value.
    Cont,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    Normal,
    Basic,
    Literal,
    MlBasic,
    MlLiteral,
}

/// Scan the rest of a line from `state` with bracket depth `depth`. `None`
/// when a single-line string is left open.
fn lex_line(line: &str, mut state: Lex, mut depth: usize) -> Option<(Lex, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match state {
            Lex::Normal => match c {
                b'#' => break,
                b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                    state = Lex::MlBasic;
                    i += 2;
                }
                b'"' => state = Lex::Basic,
                b'\'' if bytes[i..].starts_with(b"'''") => {
                    state = Lex::MlLiteral;
                    i += 2;
                }
                b'\'' => state = Lex::Literal,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            },
            Lex::Basic => match c {
                b'\\' => i += 1,
                b'"' => state = Lex::Normal,
                _ => {}
            },
            Lex::Literal => {
                if c == b'\'' {
                    state = Lex::Normal;
                }
            }
            Lex::MlBasic => match c {
                b'\\' => i += 1,
                b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                    let mut end = i + 3;
                    while end < bytes.len() && bytes[end] == b'"' && end < i + 5 {
                        end += 1;
                    }
                    state = Lex::Normal;
                    i = end - 1;
                }
                _ => {}
            },
            Lex::MlLiteral => {
                if bytes[i..].starts_with(b"'''") {
                    let mut end = i + 3;
                    while end < bytes.len() && bytes[end] == b'\'' && end < i + 5 {
                        end += 1;
                    }
                    state = Lex::Normal;
                    i = end - 1;
                }
            }
        }
        i += 1;
    }
    match state {
        Lex::Basic | Lex::Literal => None,
        _ => Some((state, depth)),
    }
}

/// Parse a dotted key (`a.b`, `"a b".c`, `'x'`) from the start of `s`;
/// returns its parts and the rest after the key and whitespace.
fn parse_key(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s.trim_start();
    loop {
        let (part, after) = if let Some(r) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = r.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        let (_, e) = chars.next()?;
                        match e {
                            '"' | '\\' => out.push(e),
                            _ => return None,
                        }
                    }
                    '"' => {
                        end = Some(i);
                        break;
                    }
                    _ => out.push(c),
                }
            }
            let end = end?;
            (out, &r[end + 1..])
        } else if let Some(r) = rest.strip_prefix('\'') {
            let end = r.find('\'')?;
            (r[..end].to_string(), &r[end + 1..])
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            (rest[..end].to_string(), &rest[end..])
        };
        parts.push(part);
        rest = after.trim_start();
        match rest.strip_prefix('.') {
            Some(r) => rest = r.trim_start(),
            None => return Some((parts, rest)),
        }
    }
}

fn strip_eol(line: &str) -> (&str, &str) {
    if let Some(s) = line.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = line.strip_suffix('\n') {
        (s, "\n")
    } else {
        (line, "")
    }
}

/// Classify every line. `None` when the file has something this scanner does
/// not read with confidence.
fn scan(lines: &[&str]) -> Option<Vec<Line>> {
    let mut out = vec![Line::Other; lines.len()];
    let mut table: Vec<String> = Vec::new();
    let mut cont: Option<(usize, Lex, usize)> = None; // (key line, state, depth)
    for (index, raw) in lines.iter().enumerate() {
        let (line, _) = strip_eol(raw);
        if let Some((start, state, depth)) = cont {
            let (state, depth) = lex_line(line, state, depth)?;
            out[index] = Line::Cont;
            if let Line::Key { cont: n, .. } = &mut out[start] {
                *n += 1;
            }
            cont = (state != Lex::Normal || depth > 0).then_some((start, state, depth));
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(header) = trimmed.strip_prefix('[') {
            let (inner, array) = match header.strip_prefix('[') {
                Some(h) => (h, true),
                None => (header, false),
            };
            let (parts, rest) = parse_key(inner)?;
            let rest = rest.strip_prefix(']')?;
            let rest = if array { rest.strip_prefix(']')? } else { rest };
            let rest = rest.trim_start();
            if !(rest.is_empty() || rest.starts_with('#')) {
                return None;
            }
            table = parts.clone();
            out[index] = Line::Header { path: parts };
            continue;
        }
        let (key, rest) = parse_key(trimmed)?;
        let value = rest.strip_prefix('=')?;
        let (state, depth) = lex_line(value, Lex::Normal, 0)?;
        if state != Lex::Normal || depth > 0 {
            cont = Some((index, state, depth));
        }
        let key_len = trimmed.len() - rest.len();
        let mut path = table.clone();
        path.extend(key);
        out[index] = Line::Key {
            path,
            key_text: trimmed[..key_len].trim_end().to_string(),
            cont: 0,
        };
    }
    if cont.is_some() {
        return None;
    }
    Some(out)
}

/// Remove the value at `path` from `table`; `true` when it was there.
fn remove_path(table: &mut toml::Table, path: &[&str]) -> bool {
    match path {
        [] => false,
        [leaf] => table.remove(*leaf).is_some(),
        [head, rest @ ..] => match table.get_mut(*head) {
            Some(toml::Value::Table(t)) => remove_path(t, rest),
            _ => false,
        },
    }
}

/// Drop tables along `path` that are empty in `expected` and absent in
/// `actual`: removing a table's only key can take an implicit table with it.
fn prune_empty(expected: &mut toml::Table, actual: &toml::Table, path: &[&str]) {
    if let [head, rest @ ..] = path
        && !rest.is_empty()
    {
        match (expected.get_mut(*head), actual.get(*head)) {
            (Some(toml::Value::Table(e)), Some(toml::Value::Table(a))) => prune_empty(e, a, rest),
            (Some(toml::Value::Table(e)), None) => {
                prune_empty(e, &toml::Table::new(), rest);
                if e.is_empty() {
                    expected.remove(*head);
                }
            }
            _ => {}
        }
    }
}

fn starts_with(path: &[String], target: &[&str]) -> bool {
    path.len() >= target.len() && path.iter().zip(target).all(|(a, b)| a == b)
}

/// Comment each `Ignore` setting in `settings` out of `text`, changing
/// nothing else. A `key = value` becomes
///
/// ```toml
/// # 2026-12-10 retired (did-hosting-server 0.13.0): <reason>
/// # key = value
/// ```
///
/// and a setting that is a whole table (`[watcher_sync]`) or array of tables
/// (`[[watchers]]`) has its header and every key line under it commented the
/// same way, under one stamp. A secret's value is not kept: the line becomes
/// `# key = <value removed>`. A key set inside an inline table, or a file the
/// scanner cannot read with confidence, is reported in [`Rewrite::manual`].
///
/// The result must parse to exactly the original minus the commented
/// settings; otherwise nothing is edited and everything is reported manual.
/// `Refuse` settings are never edited.
pub fn comment_out(
    text: &str,
    settings: &[&'static RetiredSetting],
    stamp: &Stamp<'_>,
) -> Result<Rewrite, String> {
    let original: toml::Table = text
        .parse()
        .map_err(|e| format!("the file does not parse as TOML: {e}"))?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut rewrite = Rewrite::default();
    let wanted: Vec<&'static RetiredSetting> = settings
        .iter()
        .copied()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect();
    if wanted.is_empty() {
        return Ok(rewrite);
    }
    let Some(kinds) = scan(&lines) else {
        rewrite.manual = wanted
            .into_iter()
            .map(|setting| ManualEdit {
                setting,
                line: None,
                why: "the file has a construct this editor does not rewrite",
            })
            .collect();
        return Ok(rewrite);
    };

    // Per original line: `None` = keep, `Some(lines)` = replace (each without
    // its line ending).
    let mut replace: Vec<Option<Vec<String>>> = vec![None; lines.len()];
    for setting in &wanted {
        let target: Vec<&str> = setting.path.split('.').collect();
        let mut first: Option<usize> = None;
        let mut covered = 0;
        let mut in_block = false;
        let mut inline_holder: Option<usize> = None;
        let mut i = 0;
        while i < lines.len() {
            match &kinds[i] {
                Line::Header { path } => {
                    in_block = starts_with(path, &target);
                    if in_block {
                        let (body, _) = strip_eol(lines[i]);
                        let new =
                            vec![stamp.line(setting.reason), format!("# {}", body.trim_end())];
                        first.get_or_insert(i);
                        replace[i] = Some(new);
                        covered += 1;
                    }
                }
                Line::Key {
                    path,
                    key_text,
                    cont,
                } => {
                    let hit = in_block || starts_with(path, &target);
                    if !hit
                        && path.len() < target.len()
                        && target.iter().zip(path).all(|(a, b)| a == b)
                    {
                        inline_holder = Some(i);
                    }
                    if hit {
                        let (body, _) = strip_eol(lines[i]);
                        let indent = &body[..body.len() - body.trim_start().len()];
                        let mut new = Vec::new();
                        if !in_block {
                            new.push(format!("{indent}{}", stamp.line(setting.reason)));
                            first.get_or_insert(i);
                        }
                        if setting.value_is_secret {
                            new.push(format!("{indent}# {key_text} = <value removed>"));
                            replace[i] = Some(new);
                            for c in 1..=*cont {
                                replace[i + c] = Some(Vec::new());
                            }
                        } else {
                            new.push(format!("{indent}# {}", body.trim_start().trim_end()));
                            replace[i] = Some(new);
                            for c in 1..=*cont {
                                let (b, _) = strip_eol(lines[i + c]);
                                replace[i + c] = Some(vec![format!("# {}", b.trim_end())]);
                            }
                        }
                        covered += 1 + cont;
                        i += cont;
                    }
                }
                Line::Other | Line::Cont => {}
            }
            i += 1;
        }
        match first {
            Some(line) => rewrite.edits.push(Edit {
                setting,
                line: line + 1,
                lines: covered,
            }),
            None => rewrite.manual.push(ManualEdit {
                setting,
                line: inline_holder.map(|l| l + 1),
                why: if inline_holder.is_some() {
                    "it is set inside an inline table"
                } else {
                    "its line could not be found"
                },
            }),
        }
    }
    if rewrite.edits.is_empty() {
        return Ok(rewrite);
    }

    let mut out = String::with_capacity(text.len() + 128 * rewrite.edits.len());
    // The file's own line ending, for a last line that has none.
    let file_eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    for (index, line) in lines.iter().enumerate() {
        match &replace[index] {
            Some(new) => {
                let (_, eol) = strip_eol(line);
                let eol_or_nl = if eol.is_empty() { file_eol } else { eol };
                let n = new.len();
                for (k, l) in new.iter().enumerate() {
                    out.push_str(l);
                    // The file's last line may have no newline; keep that.
                    out.push_str(if k + 1 == n { eol } else { eol_or_nl });
                }
            }
            None => out.push_str(line),
        }
    }

    // The edit must mean exactly "these settings are gone".
    let verified = out.parse::<toml::Table>().ok().is_some_and(|actual| {
        let mut expected = original.clone();
        for edit in &rewrite.edits {
            let path: Vec<&str> = edit.setting.path.split('.').collect();
            if !remove_path(&mut expected, &path) {
                return false;
            }
            prune_empty(&mut expected, &actual, &path);
        }
        expected == actual
    });
    if !verified {
        let edits = std::mem::take(&mut rewrite.edits);
        rewrite.manual.extend(edits.into_iter().map(|e| ManualEdit {
            setting: e.setting,
            line: Some(e.line),
            why: "the edited file would not read the same without it",
        }));
        return Ok(rewrite);
    }
    rewrite.text = Some(out);
    Ok(rewrite)
}

// ── Writing the file ────────────────────────────────────────────────────────

/// Where [`write_rewrite`] put things.
#[derive(Debug, Clone)]
pub struct Written {
    /// The file replaced (a symlink's target).
    pub path: PathBuf,
    /// The copy of the original, when one was kept.
    pub backup: Option<PathBuf>,
}

/// Replace `path` with `new_text` atomically (temp file beside it, fsync,
/// rename, fsync the directory), keeping its permissions and owner, after
/// keeping a copy of the original as `<name>.bak-<date>` (an existing copy for
/// that date is never overwritten).
///
/// `expected` is what the file held when `new_text` was computed; if it no
/// longer does, nothing is written. Set `keep_backup` to `false` when an
/// edited line held a secret, so the secret does not survive in the copy.
/// Any failure — a read-only file or mount (a Kubernetes ConfigMap) — leaves
/// the original untouched and is returned for the caller to report.
pub fn write_rewrite(
    path: &Path,
    expected: &str,
    new_text: &str,
    date: &str,
    keep_backup: bool,
) -> std::io::Result<Written> {
    use std::io::Write;

    let real = std::fs::canonicalize(path)?;
    let current = std::fs::read_to_string(&real)?;
    if current != expected {
        return Err(std::io::Error::other(
            "the file changed while it was being edited; not replacing it",
        ));
    }
    // A file made read-only stays unedited even where its directory would
    // allow replacing it; this also fails on a read-only mount.
    drop(std::fs::OpenOptions::new().write(true).open(&real)?);
    let meta = std::fs::metadata(&real)?;
    let dir = real
        .parent()
        .ok_or_else(|| std::io::Error::other("the file has no parent directory"))?;
    let name = real
        .file_name()
        .ok_or_else(|| std::io::Error::other("the file has no name"))?
        .to_string_lossy()
        .into_owned();

    let backup = if keep_backup {
        let backup = dir.join(format!("{name}.bak-{date}"));
        match create_like(&backup, &meta) {
            Ok(mut f) => {
                f.write_all(current.as_bytes())?;
                f.sync_all()?;
                Some(backup)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Some(backup),
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let tmp = dir.join(format!(".{name}.retired-{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut f = create_like(&tmp, &meta)?;
        f.write_all(new_text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &real)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(Written { path: real, backup })
}

/// Create `path` (which must not exist) with the permissions and owner of
/// `like`; fails rather than leave a file with another owner.
fn create_like(path: &Path, like: &std::fs::Metadata) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(like.permissions().mode() & 0o7777);
    }
    let file = options.open(path)?;
    let fixed = (|| {
        // The umask may have narrowed the mode; set it exactly.
        file.set_permissions(like.permissions())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mine = file.metadata()?;
            let uid = (mine.uid() != like.uid()).then_some(like.uid());
            let gid = (mine.gid() != like.gid()).then_some(like.gid());
            if uid.is_some() || gid.is_some() {
                std::os::unix::fs::fchown(&file, uid, gid)?;
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    if let Err(e) = fixed {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(file)
}

// ── Startup and the CLI ─────────────────────────────────────────────────────

/// Today, UTC, `YYYY-MM-DD`.
pub fn today() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

/// What [`migrate_file`] did, for the caller to print or log.
#[derive(Debug, Default)]
pub struct Migration {
    /// Settings commented out (or, on a dry run, that would be), with the
    /// 1-based line each starts on.
    pub commented: Vec<(&'static RetiredSetting, usize)>,
    /// Settings left in place, with the line when known and why.
    pub left: Vec<(&'static RetiredSetting, Option<usize>, String)>,
    /// `Refuse` settings the file holds.
    pub refused: Vec<&'static RetiredSetting>,
    /// The new text (dry run: what would be written).
    pub new_text: Option<String>,
    /// Where it was written.
    pub written: Option<Written>,
}

/// Comment the `Ignore` settings of `registry` out of the file at `path`.
/// `dry_run` computes the edit without writing. A write that fails (a
/// read-only file) is reported per setting in [`Migration::left`], never as
/// an error: the service has already loaded without them.
pub fn migrate_file(
    path: &Path,
    registry: Registry,
    stamp: &Stamp<'_>,
    dry_run: bool,
) -> Result<Migration, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("{} does not parse as TOML: {e}", path.display()))?;
    let found = find(&table, registry);
    let mut m = Migration {
        refused: found
            .iter()
            .copied()
            .filter(|s| s.disposition == Disposition::Refuse)
            .collect(),
        ..Default::default()
    };
    let ignored: Vec<_> = found
        .into_iter()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect();
    if ignored.is_empty() {
        return Ok(m);
    }
    let rewrite = comment_out(&text, &ignored, stamp)?;
    m.left.extend(
        rewrite
            .manual
            .iter()
            .map(|e| (e.setting, e.line, e.why.to_string())),
    );
    let Some(new_text) = rewrite.text else {
        return Ok(m);
    };
    if dry_run {
        m.commented = rewrite.edits.iter().map(|e| (e.setting, e.line)).collect();
        m.new_text = Some(new_text);
        return Ok(m);
    }
    let keep_backup = !rewrite.edits.iter().any(|e| e.setting.value_is_secret);
    match write_rewrite(path, &text, &new_text, stamp.date, keep_backup) {
        Ok(written) => {
            m.commented = rewrite.edits.iter().map(|e| (e.setting, e.line)).collect();
            m.written = Some(written);
            m.new_text = Some(new_text);
        }
        Err(e) => m.left.extend(rewrite.edits.iter().map(|ed| {
            (
                ed.setting,
                Some(ed.line),
                format!("the file is not writable: {e}"),
            )
        })),
    }
    Ok(m)
}

/// At startup, after logging is up: comment the retired `Ignore` settings out
/// of the config file the service loaded, and log what happened — key paths
/// and line numbers only, never values. Never fails the start.
pub fn migrate_at_startup(path: &Path, registry: Registry, service: &str, version: &str) {
    if path.as_os_str().is_empty() {
        return;
    }
    let date = today();
    let stamp = Stamp {
        date: &date,
        service,
        version,
    };
    match migrate_file(path, registry, &stamp, false) {
        Ok(m) => {
            for (s, line) in &m.commented {
                tracing::warn!(
                    file = %path.display(),
                    line,
                    setting = %s.display(),
                    retired = s.retired_in,
                    "retired setting commented out of the config file: {}",
                    s.reason
                );
            }
            if let Some(w) = &m.written {
                match &w.backup {
                    Some(b) => {
                        tracing::info!(file = %w.path.display(), backup = %b.display(), "config file rewritten; the original is kept beside it")
                    }
                    None => {
                        tracing::info!(file = %w.path.display(), "config file rewritten; no copy kept, because a removed line held a secret")
                    }
                }
            }
            for (s, line, why) in &m.left {
                tracing::warn!(
                    file = %path.display(),
                    line = line.map(|l| l as i64).unwrap_or(-1),
                    setting = %s.display(),
                    "retired setting ignored but left in the config file ({why}): {}. {}",
                    s.reason,
                    s.guidance
                );
            }
        }
        Err(e) => {
            tracing::warn!(file = %path.display(), "could not check the config file for retired settings: {e}")
        }
    }
}

#[cfg(test)]
#[path = "retired_tests.rs"]
mod tests;
