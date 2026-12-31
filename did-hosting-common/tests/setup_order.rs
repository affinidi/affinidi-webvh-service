//! What the VTA mints for a service is in the setup's memory only until setup
//! has written the config and stored the secrets. So every setup does that
//! before anything that waits: a question to the operator, or to the VTA.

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

#[test]
fn setup_stores_what_the_vta_minted_before_it_waits_again() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for (file, function, mint, store) in SETUPS {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let after = |text: &str, what: &str| {
            let at = text.find(what);
            let at = at.unwrap_or_else(|| panic!("{file}: no `{what}`"));
            text[at + what.len()..].to_string()
        };
        let minted = after(&after(&text, function), mint);
        let stored = after(&minted, store);
        let between = &minted[..minted.len() - stored.len() - store.len()];
        for waits in ["prompt", "interact", ".record("] {
            assert!(
                !between.contains(waits),
                "{file}: `{waits}` before `{store}`"
            );
        }
        let rest = &stored[..stored.find("\n}\n").unwrap()];
        assert!(
            rest.contains(".record("),
            "{file}: the context is not recorded"
        );
    }
}
