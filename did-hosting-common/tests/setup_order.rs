//! What the VTA mints for a service is in the setup's memory only until setup
//! has written the config and stored the secrets. So every setup checks first
//! that it can do that, does it before anything that waits (a question to the
//! operator, or to the VTA), and asks the VTA about the context last.
//!
//! This reads the text of each setup function, and no more. It does not see a
//! question asked inside a function that one calls, nor a return in between:
//! what is printed when a setup fails after saving is up to `SavedContext`.

use std::path::Path;

/// Each setup that provisions online: its file, its function, the call that
/// mints, and the call that stores what was minted.
const SETUPS: &[(&str, &str, &str, &str)] = &[
    (
        "did-hosting-control/src/setup.rs",
        "fn run_setup(",
        "run_online_provision(",
        "write_config_and_secrets(",
    ),
    (
        "did-hosting-server/src/setup.rs",
        "fn run_wizard(",
        "run_online_provision(",
        "secret_store.set(",
    ),
    (
        "did-hosting-daemon/src/setup.rs",
        "fn run_wizard(",
        "run_online_provision(",
        "finalize_daemon_setup(",
    ),
    (
        "webvh-witness/src/setup.rs",
        "fn run_wizard(",
        "run_online_provision(",
        "secret_store.set(",
    ),
    (
        "did-hosting-control/src/setup_recipe.rs",
        "",
        "run_vta_for_recipe(&",
        "secret_store.set(",
    ),
    (
        "did-hosting-server/src/setup_recipe.rs",
        "",
        "run_vta_for_recipe(&",
        "secret_store.set(",
    ),
    (
        "did-hosting-daemon/src/setup_recipe.rs",
        "",
        "run_vta_for_recipe(&",
        "secret_store.set(",
    ),
    (
        "webvh-witness/src/setup_recipe.rs",
        "",
        "run_vta_for_recipe(&",
        "secret_store.set(",
    ),
    (
        "webvh-watcher/src/setup.rs",
        "",
        "run_vta_for_recipe(&",
        ".set(&secrets)",
    ),
];

/// What the daemon's wizard calls to save, and which ends with the context.
const DAEMON_SAVES: (&str, &str, &str) = (
    "did-hosting-daemon/src/setup.rs",
    "async fn finalize_daemon_setup(",
    "secret_store.set(",
);

fn read(file: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    std::fs::read_to_string(root.join(file)).unwrap()
}

/// `text` before and after the first `what`.
fn split<'a>(file: &str, text: &'a str, what: &str) -> (&'a str, &'a str) {
    text.split_once(what)
        .unwrap_or_else(|| panic!("{file}: no `{what}`"))
}

fn waits_for_nobody(file: &str, text: &str, until: &str) {
    for waits in ["prompt", "interact", ".record("] {
        assert!(!text.contains(waits), "{file}: `{waits}` before `{until}`");
    }
}

/// The rest of a function after it stored the secrets: the context is recorded
/// after everything that can fail.
fn records_the_context_last(file: &str, rest: &str) {
    let rest = &rest[..rest.find("\n}\n").unwrap()];
    let (_, rest) = split(file, rest, ".saved(");
    let (_, rest) = split(file, rest, ".record()");
    assert!(
        !rest.contains(".await?") && !rest.contains(")?;"),
        "{file}: a step after the context is recorded"
    );
}

#[test]
fn setup_stores_what_the_vta_minted_before_it_waits_again() {
    for (file, function, mint, store) in SETUPS {
        let text = read(file);
        let (_, body) = split(file, &text, function);
        let (before, minted) = split(file, body, mint);
        assert!(
            before.contains("check_before_provisioning("),
            "{file}: mints before it checks that it can save"
        );
        let (between, stored) = split(file, minted, store);
        waits_for_nobody(file, between, store);
        if *store != "finalize_daemon_setup(" {
            records_the_context_last(file, stored);
        }
    }
    let (file, function, store) = DAEMON_SAVES;
    let text = read(file);
    let (_, body) = split(file, &text, function);
    let (before, stored) = split(file, body, store);
    waits_for_nobody(file, before, store);
    records_the_context_last(file, stored);
}
