//! Door census: every function in the workspace that reads the service's
//! held keys goes through `did_hosting_common::server::revocation`, or is
//! listed in [`EXEMPT`] with the reason it need not.
//!
//! A revoked key is refused at every use. Checking that at each door
//! separately is how a door gets missed; this census is what makes a new door
//! decide.
//!
//! How it reads the source:
//!
//! - Comments are stripped and string and character literals blanked before
//!   anything is matched, so neither comment text nor a message can make a
//!   function count as a door, or as routed.
//! - Only the item under a `#[cfg(test)]` attribute is skipped (a test
//!   function, a `mod tests { .. }` block, a `mod tests;` declaration), never
//!   the rest of the file; `_tests.rs` files and `tests/` directories are
//!   test code too.
//! - A function is its signature and its brace-matched body.
//! - It is a door when it names one of [`TOUCHES`]; it is routed when it
//!   makes an actual call into the module ([`routed`]): a
//!   `revocation::…(` call, a `RevokedSet::…` associated item, an
//!   `enforce_revocations…(` call, a `refuse_*if_revoked(` call, or a
//!   `RevokedSet` query (`.contains_secret(`, `.contains_private(`). A bare
//!   name, a `use` or a type in a signature does not count.
//! - The revocation module itself is the owner, not a door.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What reads a held key: the secret store, its blob and the key material in
/// it, and the loaders that turn it into live keys.
const TOUCHES: &[&str] = &[
    "ServerSecrets",
    "dyn SecretStore",
    "impl SecretStore",
    "secret_store.get(",
    ".signing_key",
    ".key_agreement_key",
    ".operating_keys",
    ".retired",
    ".to_secret()",
    "signing_key_for(",
    "key_agreement_key_for(",
    "secrets_for(",
    "extra_ka_keys(",
];

/// The module's own source: the owner of revocation, not a door.
const OWNER: &str = "did-hosting-common/src/server/revocation.rs";

/// Doors that need not route, and why. `path::function`. Every reason is
/// about what the function does with key material, and is checked by
/// [`every_exemption_is_still_an_unrouted_door`] to still apply to a door.
const EXEMPT: &[(&str, &str)] = &[
    // -- the secret store itself: plumbing, never a use of a key -------------
    (
        "did-hosting-common/src/server/secret_store/mod.rs::get",
        "a backend read, returned to a caller listed here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::set",
        "a backend write",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::fmt",
        "redacting Debug: prints no key",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::signing_key_for",
        "a lookup; every caller that uses the key it returns is a door here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::key_agreement_key_for",
        "a lookup; every caller that uses the key it returns is a door here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::create_secret_store",
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-control/src/secret_store/mod.rs::create_secret_store",
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-server/src/secret_store/mod.rs::create_secret_store",
        "constructs a backend; reads no key",
    ),
    (
        "webvh-watcher/src/secret_store.rs::create_secret_store",
        "constructs a backend; reads no key",
    ),
    (
        "webvh-witness/src/secret_store/mod.rs::create_secret_store",
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-common/src/server/vta_setup/export.rs::fmt",
        "redacting Debug: prints no key",
    ),
    (
        "did-hosting-common/src/server/health.rs::check_secrets",
        "the `health` CLI: reports whether the blob loads, uses no key",
    ),
    // -- boot: the blob goes to load_identity, which loads no revoked key ------
    (
        "did-hosting-daemon/src/main.rs::load_secrets",
        "reads the blob at boot for load_identity (secrets_for refuses revoked keys) and \
         build_control",
    ),
    (
        "did-hosting-daemon/src/main.rs::build_control",
        "hands the blob to the control plane's AppState::build, which reads only the JWT key",
    ),
    (
        "did-hosting-control/src/server.rs::build",
        "reads only the JWT key (init_jwt_keys); the identity comes from load_identity",
    ),
    (
        "did-hosting-control/src/main.rs::run_control",
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "did-hosting-server/src/main.rs::run_server",
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "webvh-witness/src/main.rs::run_server",
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "did-hosting-server/src/server.rs::auto_bootstrap_dids",
        "takes the blob and uses none of it",
    ),
    (
        "did-hosting-common/src/server/init.rs::init_jwt_keys",
        "the JWT key is the service's session key, never a DID key the log can revoke",
    ),
    // -- identity: helpers that delete, or name kids --------------------------
    (
        "did-hosting-common/src/server/identity.rs::retired_entry",
        "a lookup for secrets_for and extra_ka_keys, which filter by RevokedSet",
    ),
    (
        "did-hosting-common/src/server/identity.rs::extra_kids_for",
        "names the kids extra_ka_keys returns, filtered by the RevokedSet it is given",
    ),
    (
        "did-hosting-common/src/server/identity.rs::establish_generation",
        "loads keys only through secrets_for and extra_ka_keys, which filter by the \
         RevokedSet reload_screened gives it",
    ),
    (
        "did-hosting-common/src/server/identity.rs::prune_retired",
        "only deletes expired retired material",
    ),
    (
        "did-hosting-common/src/server/identity.rs::retire_generation_now",
        "the kill switch: only deletes a generation's keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::expire_generation",
        "only deletes a generation's keys",
    ),
    (
        "did-hosting-common/src/server/cli_identity.rs::run_retire_generation",
        "the kill switch's CLI: only deletes retired keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::operating_keys_from_bundle",
        "decodes a bundle; plan_bundle_import refuses its revoked keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::operating_keys_from_role_keys",
        "setup: decodes keys the VTA just minted for a new identity",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::held_public",
        "derives public keys for a comparison",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::check_no_vta_keys",
        "compares public keys only",
    ),
    // -- imports: helpers of plan_bundle_import / plan_pair_import ------------
    (
        "did-hosting-common/src/server/cli.rs::read_existing_secrets",
        "reads what an import replaces; plan_*_import purges it",
    ),
    (
        "did-hosting-common/src/server/cli.rs::store_import_plan",
        "writes a plan plan_*_import has refused revoked keys of and purged",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::holds_identity",
        "compares public keys only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::refuse_update_keys",
        "compares public keys only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::refuse_retired_kid_reuse",
        "compares kids only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::retire_replaced",
        "files replaced keys as retired; plan_bundle_import purges after it",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::non_identity_secrets",
        "the JWT key and VTA credential only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::staged_raise_pair",
        "selects from a bundle plan_bundle_import has refused revoked keys of",
    ),
    // -- setup and uninstall: fresh keys, or deleting them --------------------
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::run_uninstall_unchecked",
        "deletes the secrets",
    ),
    (
        "did-hosting-common/src/server/vta_setup/cli.rs::run_offline_open_cli",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/offline.rs::open_offline_bootstrap_response",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/offline.rs::key_roles_result",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/online.rs::reply_to_outcome",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-control/src/setup.rs::run_setup",
        "setup: fresh keys",
    ),
    (
        "did-hosting-control/src/setup.rs::write_config_and_secrets",
        "setup: fresh keys",
    ),
    (
        "did-hosting-control/src/setup.rs::run_setup_offline_complete",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-control/src/setup_recipe.rs::apply_recipe",
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_wizard",
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_self_managed_setup",
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_setup_offline_complete",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-daemon/src/setup.rs::finalize_daemon_setup",
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup_recipe.rs::apply_recipe",
        "setup: fresh keys",
    ),
    (
        "did-hosting-server/src/setup.rs::run_wizard",
        "setup: fresh keys",
    ),
    (
        "did-hosting-server/src/setup.rs::run_setup_offline_complete",
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-server/src/setup_recipe.rs::apply_recipe",
        "setup: fresh keys",
    ),
    (
        "webvh-watcher/src/setup.rs::apply_recipe",
        "setup: fresh keys",
    ),
    (
        "webvh-witness/src/setup.rs::run_wizard",
        "setup: fresh keys",
    ),
    (
        "webvh-witness/src/setup.rs::run_setup_offline_complete",
        "setup: keys the VTA just minted",
    ),
    (
        "webvh-witness/src/setup_recipe.rs::apply_recipe",
        "setup: fresh keys",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "target" | "tests" | "fuzz" | "node_modules")
                || name.starts_with('.')
            {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(path);
        }
    }
}

/// `source` with comments removed and the contents of string and character
/// literals blanked (their delimiters kept), lengths of lines preserved
/// where it is cheap. Lifetimes are left alone.
fn strip(source: &str) -> String {
    let c: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < c.len() {
        // Line comment.
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // Block comment, nested.
        if c[i] == '/' && c.get(i + 1) == Some(&'*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string: r"..", r#".."#, br"..".
        if (c[i] == 'r' || (c[i] == 'b' && c.get(i + 1) == Some(&'r')))
            && (i == 0 || !is_ident(c[i - 1]))
        {
            let mut j = if c[i] == 'b' { i + 2 } else { i + 1 };
            let mut hashes = 0;
            while c.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if c.get(j) == Some(&'"') {
                out.push('"');
                j += 1;
                loop {
                    if j >= c.len() {
                        break;
                    }
                    if c[j] == '"' && (0..hashes).all(|h| c.get(j + 1 + h) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    if c[j] == '\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                out.push('"');
                i = j;
                continue;
            }
        }
        // String.
        if c[i] == '"' {
            out.push('"');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                } else if c[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push('"');
            i += 1;
            continue;
        }
        // Character literal (a lifetime has no closing quote two along).
        if c[i] == '\'' {
            if c.get(i + 1) == Some(&'\\') {
                let mut j = i + 2;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                out.push_str("' '");
                i = j + 1;
                continue;
            }
            if c.get(i + 2) == Some(&'\'') {
                out.push_str("' '");
                i += 3;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

fn is_ident(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Where the item starting at or after `from` ends: past its matching `}`
/// when a `{` comes before any `;` at depth zero, else past the `;`.
fn item_end(c: &[char], from: usize) -> usize {
    let mut i = from;
    // Further attributes on the same item.
    loop {
        while i < c.len() && c[i].is_whitespace() {
            i += 1;
        }
        if c.get(i) == Some(&'#') && c.get(i + 1) == Some(&'[') {
            i = matching(c, i + 1, '[', ']');
        } else {
            break;
        }
    }
    let mut paren = 0i32;
    while i < c.len() {
        match c[i] {
            '(' | '[' => paren += 1,
            ')' | ']' => paren -= 1,
            ';' if paren == 0 => return i + 1,
            '{' if paren == 0 => return matching(c, i, '{', '}'),
            _ => {}
        }
        i += 1;
    }
    c.len()
}

/// Past the `close` matching the `open` at `at`.
fn matching(c: &[char], at: usize, open: char, close: char) -> usize {
    let mut depth = 0i32;
    let mut i = at;
    while i < c.len() {
        if c[i] == open {
            depth += 1;
        } else if c[i] == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    c.len()
}

/// `stripped` with every item under a `#[cfg(test)]` attribute blanked.
fn without_test_items(stripped: &str) -> Vec<char> {
    let mut c: Vec<char> = stripped.chars().collect();
    let pattern: Vec<char> = "#[cfg(test)]".chars().collect();
    let mut i = 0;
    while i + pattern.len() <= c.len() {
        if c[i..i + pattern.len()] == pattern[..] {
            let end = item_end(&c, i + pattern.len());
            for ch in &mut c[i..end] {
                if *ch != '\n' {
                    *ch = ' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    c
}

/// Every function in `c`: `(name, signature and body, [`compact`]ed)`.
/// A declaration without a body (a trait's) is its signature alone.
fn functions(c: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < c.len() {
        let starts_fn = c[i] == 'f'
            && c[i + 1] == 'n'
            && c[i + 2].is_whitespace()
            && (i == 0 || !is_ident(c[i - 1]));
        if !starts_fn {
            i += 1;
            continue;
        }
        let mut j = i + 2;
        while j < c.len() && c[j].is_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < c.len() && is_ident(c[j]) {
            j += 1;
        }
        if j == name_start {
            i += 2;
            continue;
        }
        let name: String = c[name_start..j].iter().collect();
        let end = item_end(c, j);
        out.push((name, compact(&c[i..end])));
        i = j;
    }
    out
}

/// `c` with whitespace removed, except one space where it separates two
/// identifier characters (so `&'a ServerSecrets` keeps its token boundary,
/// and `secret_store\n    .get(` reads `secret_store.get(`).
fn compact(c: &[char]) -> String {
    let mut out = String::with_capacity(c.len());
    let mut pending_space = false;
    for &ch in c {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && is_ident(ch) && out.chars().last().is_some_and(is_ident) {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch);
    }
    out
}

/// Whether `hay` holds `token` as a token: an identifier character at either
/// end of `token` must not run on into the text around it.
fn has_token(hay: &str, token: &str) -> bool {
    let first_ident = token.chars().next().is_some_and(is_ident);
    let last_ident = token.chars().last().is_some_and(is_ident);
    hay.match_indices(token).any(|(at, _)| {
        let before_ok = !first_ident || hay[..at].chars().last().is_none_or(|ch| !is_ident(ch));
        let after_ok = !last_ident
            || hay[at + token.len()..]
                .chars()
                .next()
                .is_none_or(|ch| !is_ident(ch));
        before_ok && after_ok
    })
}

/// Whether `text` (whitespace removed) calls into the revocation module.
fn routed(text: &str) -> bool {
    // `revocation::<path>(` and `RevokedSet::<item>`.
    for (prefix, needs_call) in [("revocation::", true), ("RevokedSet::", false)] {
        for (at, _) in text.match_indices(prefix) {
            if text[..at].chars().last().is_some_and(is_ident) {
                continue;
            }
            let rest = &text[at + prefix.len()..];
            let path: String = rest
                .chars()
                .take_while(|ch| is_ident(*ch) || *ch == ':')
                .collect();
            if path.is_empty() || !path.chars().next().is_some_and(is_ident) {
                continue;
            }
            if !needs_call || rest[path.len()..].starts_with('(') {
                return true;
            }
            // `revocation::RevokedSet::load(…)` reaches here with a path
            // ending in an item; `revocation::RevokedSet::default()` too.
            if path.contains("RevokedSet::") {
                return true;
            }
        }
    }
    [
        "enforce_revocations(",
        "enforce_revocations_at_boot(",
        "refuse_if_revoked(",
        "refuse_secret_if_revoked(",
        "refuse_private_if_revoked(",
        ".contains_secret(",
        ".contains_private(",
    ]
    .iter()
    .any(|call| has_token(text, call))
}

/// `(door, routed)` for every function that touches a held key. Functions of
/// one name in one file are one door, routed only if every one is.
fn doors() -> Vec<(String, bool)> {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();
    let mut merged: Vec<(String, bool)> = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == OWNER {
            continue;
        }
        let source = std::fs::read_to_string(&file).unwrap();
        let code = without_test_items(&strip(&source));
        for (name, text) in functions(&code) {
            if !TOUCHES.iter().any(|t| has_token(&text, t)) {
                continue;
            }
            let door = format!("{rel}::{name}");
            let is_routed = routed(&text);
            match merged.iter_mut().find(|(d, _)| *d == door) {
                Some((_, r)) => *r &= is_routed,
                None => merged.push((door, is_routed)),
            }
        }
    }
    merged
}

#[test]
fn the_scanner_reads_comments_literals_and_test_items_correctly() {
    let source = r##"
// fn commented() { let s: ServerSecrets; }
/* fn blocked() { ServerSecrets } */
fn message() { let m = "ServerSecrets revocation::purge("; }
fn lifetime<'a>(s: &'a ServerSecrets) { let c = '{'; }
#[cfg(test)]
fn under_test(s: &ServerSecrets) {}
#[cfg(test)]
mod tests { fn inside(s: &ServerSecrets) {} }
fn after(s: &ServerSecrets) { revocation::purge(s, &set); }
fn named_only(s: &ServerSecrets) { use revocation::RevokedSet; }
fn assoc(s: &ServerSecrets) { let r = RevokedSet::default(); }
"##;
    let code = without_test_items(&strip(source));
    let found: Vec<(String, bool)> = functions(&code)
        .into_iter()
        .filter(|(_, text)| TOUCHES.iter().any(|t| has_token(text, t)))
        .map(|(name, text)| (name, routed(&text)))
        .collect();
    assert_eq!(
        found,
        vec![
            ("lifetime".to_string(), false),
            ("after".to_string(), true),
            ("named_only".to_string(), false),
            ("assoc".to_string(), true),
        ]
    );
    assert!(!has_token("x.retired_at", ".retired"));
    assert!(has_token("x.retired.iter()", ".retired"));
}

#[test]
fn every_door_to_a_held_key_routes_through_revocation() {
    let doors = doors();
    assert!(
        doors
            .iter()
            .any(|(d, routed)| d.ends_with("::rotate_keys") && *routed),
        "the census sees the doors it is meant to: {doors:?}"
    );
    let exempt: BTreeSet<&str> = EXEMPT.iter().map(|(d, _)| *d).collect();
    let unrouted: Vec<&str> = doors
        .iter()
        .filter(|(d, routed)| !routed && !exempt.contains(d.as_str()))
        .map(|(d, _)| d.as_str())
        .collect();
    assert!(
        unrouted.is_empty(),
        "these functions read the service's held keys without calling into \
         `did_hosting_common::server::revocation` (refuse_if_revoked, purge, \
         RevokedSet): route them, or add them to EXEMPT with the reason they need \
         not:\n  {}",
        unrouted.join("\n  ")
    );
}

#[test]
fn every_exemption_is_still_an_unrouted_door() {
    let doors = doors();
    for (door, why) in EXEMPT {
        assert!(!why.is_empty());
        match doors.iter().find(|(d, _)| d == door) {
            None => panic!("EXEMPT lists `{door}`, which no longer reads a held key: remove it"),
            Some((_, true)) => {
                panic!("EXEMPT lists `{door}`, which now routes through revocation: remove it")
            }
            Some(_) => {}
        }
    }
}
