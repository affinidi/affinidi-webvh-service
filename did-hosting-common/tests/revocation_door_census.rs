//! Door census: every function in the workspace that reads the service's
//! held keys (`ServerSecrets`, its `signing_key` / `key_agreement_key` /
//! `operating_keys`, `signing_key_for` / `key_agreement_key_for`) goes
//! through `did_hosting_common::server::revocation`, or is listed below with
//! the reason it need not.
//!
//! A revoked key is refused at every use. Checking that at each door
//! separately is how a door gets missed; this census is what makes a new door
//! decide. A function "goes through" the module when its body names
//! `revocation::`, the module's `RevokedSet`, or `enforce_revocations`.
//!
//! Function bodies are found by text: from one `fn` line to the next, test
//! code (`_tests.rs`, `tests/`, everything after `#[cfg(test)]`) excluded.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What reads a held key.
const TOUCHES: &[&str] = &[
    "ServerSecrets",
    ".signing_key",
    ".key_agreement_key",
    ".operating_keys",
    "signing_key_for(",
    "key_agreement_key_for(",
];

/// What routes through the revocation module.
const ROUTES: &[&str] = &["revocation::", "RevokedSet", "enforce_revocations"];

/// Doors that need not route, and why. `path::function`.
const EXEMPT: &[(&str, &str)] = &[
    // -- the secret store itself: plumbing, never a use ---------------------
    (
        "did-hosting-common/src/server/secret_store/mod.rs::deserialize",
        "decodes the stored blob",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::fmt",
        "redacting Debug",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::get",
        "backend read",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::set",
        "backend write",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::is_key_agreement_type",
        "classifies a key type",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::to_secret",
        "decodes one key; callers decide",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::signing_key_for",
        "a lookup; every caller that uses the key is a door listed here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::key_agreement_key_for",
        "a lookup; every caller that uses the key is a door listed here",
    ),
    (
        "did-hosting-common/src/server/vta_setup/export.rs::fmt",
        "redacting Debug",
    ),
    (
        "did-hosting-common/src/server/vta_setup/offline.rs::fmt",
        "redacting Debug",
    ),
    // -- identity loading: helpers whose callers filter -----------------------
    (
        "did-hosting-common/src/server/identity.rs::secrets_for",
        "load_identity and reload_screened filter its result through RevokedSet",
    ),
    (
        "did-hosting-common/src/server/identity.rs::extra_ka_keys",
        "load_identity and reload_screened filter its result through RevokedSet",
    ),
    (
        "did-hosting-common/src/server/identity.rs::extra_kids_for",
        "names kids only; no key material",
    ),
    (
        "did-hosting-common/src/server/identity.rs::retired_entry",
        "a lookup for secrets_for",
    ),
    (
        "did-hosting-common/src/server/identity.rs::drop_expired_held_over",
        "only removes keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::prune_retired",
        "only removes expired material; called after a purge",
    ),
    (
        "did-hosting-common/src/server/identity.rs::save_current_generation",
        "writes a generation record (public keys)",
    ),
    (
        "did-hosting-common/src/server/identity.rs::carried_doc_version",
        "reads a generation's document version",
    ),
    (
        "did-hosting-common/src/server/identity.rs::establish_generation",
        "reload_against enforces revocations before it and drops revoked keys after",
    ),
    (
        "did-hosting-common/src/server/identity.rs::identity_keys_from_bundle",
        "reads a bundle; plan_bundle_import refuses revoked keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::operating_keys_from_bundle",
        "reads a bundle; plan_bundle_import refuses revoked keys",
    ),
    (
        "did-hosting-common/src/server/init.rs::init_jwt_keys",
        "the JWT key is never a DID key, never revoked in the log",
    ),
    // -- imports: helpers of plan_bundle_import / plan_pair_import -----------
    (
        "did-hosting-common/src/server/cli.rs::read_existing_secrets",
        "reads what an import replaces; the plan purges",
    ),
    (
        "did-hosting-common/src/server/cli.rs::store_import_plan",
        "writes a plan that plan_*_import purged",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::holds_identity",
        "compares public keys only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::non_identity_secrets",
        "JWT key and VTA credential only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::refuse_retired_kid_reuse",
        "compares kids only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::retire_replaced",
        "files replaced keys; plan_bundle_import purges after",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::staged_raise_pair",
        "selects from a bundle plan_bundle_import has refused revoked keys of",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::held_public",
        "derives public keys for a check",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::check_no_vta_keys",
        "compares public keys only",
    ),
    // -- setup and uninstall: fresh keys, or deleting them --------------------
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::refuse_overwrite",
        "tests for presence",
    ),
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::run_uninstall_unchecked",
        "deletes the secrets",
    ),
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::prompt_uninstall_confirmation",
        "tests for presence",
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
    // -- boot: hands the secrets to load_identity -----------------------------
    (
        "did-hosting-control/src/server.rs::build",
        "passes the secrets to load_identity, which filters them",
    ),
    (
        "did-hosting-server/src/server.rs::auto_bootstrap_dids",
        "takes the secrets and uses none",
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
            if matches!(
                name.as_str(),
                "target" | "tests" | "fuzz" | "node_modules" | ".git"
            ) || name.starts_with('.')
            {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(path);
        }
    }
}

/// The name of the function a line starts, if it starts one.
fn fn_name(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    for prefix in [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "const ",
        "async ",
        "unsafe ",
    ] {
        if let Some(r) = rest.strip_prefix(prefix) {
            rest = r;
        }
    }
    for prefix in ["const ", "async ", "unsafe "] {
        if let Some(r) = rest.strip_prefix(prefix) {
            rest = r;
        }
    }
    let rest = rest.strip_prefix("fn ")?;
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// `(door, routed)` for every function that touches a held key.
fn doors() -> Vec<(String, bool)> {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();
    let mut out = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&file).unwrap();
        let mut current: Option<(String, bool, bool)> = None;
        let flush = |c: Option<(String, bool, bool)>, out: &mut Vec<(String, bool)>| {
            if let Some((name, touches, routed)) = c
                && touches
            {
                out.push((format!("{rel}::{name}"), routed));
            }
        };
        for line in text.lines() {
            if line.starts_with("#[cfg(test)]") {
                break;
            }
            if let Some(name) = fn_name(line) {
                // A function of the same name already seen in this file (an
                // impl's `fmt`, `get`): merge.
                flush(current.take(), &mut out);
                current = Some((name.to_string(), false, false));
            }
            if let Some((_, touches, routed)) = current.as_mut() {
                *touches |= TOUCHES.iter().any(|t| line.contains(t));
                *routed |= ROUTES.iter().any(|r| line.contains(r));
            }
        }
        flush(current.take(), &mut out);
    }
    // One entry per door: routed only if every same-named body routes.
    let mut merged: Vec<(String, bool)> = Vec::new();
    for (door, routed) in out {
        match merged.iter_mut().find(|(d, _)| *d == door) {
            Some((_, r)) => *r &= routed,
            None => merged.push((door, routed)),
        }
    }
    merged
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
        "these functions read the service's held keys without going through \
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
