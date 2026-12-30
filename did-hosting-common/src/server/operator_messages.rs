//! `OperatorMessages` implementations for the four webvh setup binaries.
//!
//! These are passed to `vta_sdk::provision_client::run_provision` (and the
//! headless `run_phase1_init` / `run_phase2_connect`) so the SDK's runners
//! and CLI driver render the right integration label and `pnm contexts
//! create` command for each binary.

use vta_sdk::provision_client::OperatorMessages;

/// How long a printed grant gives the operator to finish the setup.
const SETUP_WINDOW: &str = "1h";

/// Beside a printed grant: what its time limit is.
pub const SETUP_WINDOW_NOTE: &str =
    "  Finish the setup within the hour. It moves the grant to an administrator
  key the VTA makes, which does not expire. Without the time limit, or with
  a plain expiry, the VTA refuses the last step.";

/// Two forms of a grant. A setup key is replaced by the administrator the VTA
/// mints, so its entry needs a claim deadline; the Fig release of the VTA, which
/// this release ships with, spells that as an expiry with a hand-off.
/// Continuation lines are indented for a command printed after four spaces.
fn both_forms(fig: String, newer: String) -> String {
    format!("{fig}\n\n    For a VTA newer than the Fig release:\n\n    {newer}")
}

/// Create the context and let `setup_did` provision in it.
fn new_context_grant(context_id: &str, name: &str, setup_did: &str) -> String {
    let command = |window: String| {
        format!(
            "pnm contexts create --id {context_id} --name \"{name}\" \\\n      \
             --admin-did {setup_did} {window}"
        )
    };
    both_forms(
        command(format!("--admin-expires {SETUP_WINDOW} --admin-handoff")),
        command(format!("--admin-claim-by {SETUP_WINDOW}")),
    )
}

/// Let `setup_did` provision in a context that exists.
pub fn existing_context_grant(context_id: &str, setup_did: &str) -> String {
    let command = |window: String| {
        format!(
            "pnm acl create --did {setup_did} --role admin \\\n      \
             --contexts {context_id} {window}"
        )
    };
    both_forms(
        command(format!("--expires {SETUP_WINDOW} --handoff")),
        command(format!("--claim-by {SETUP_WINDOW}")),
    )
}

/// Steps 2 and 3 of an offline setup: what the VTA's administrator runs. The
/// administrator provisions, so the key in the request is granted nothing.
pub fn offline_admin_steps(context_id: &str) -> String {
    format!(
        "    2. Ask them to create the VTA context (skip if it exists), either:
         pnm contexts create --id {context_id} --name {context_id}
       or, on the VTA host with the VTA stopped and unsealed:
         vta contexts create --id {context_id}
    3. Ask them to seal the response, the same way:
         pnm bootstrap provision-integration --request <request-file> \\
           --context {context_id} --out <bundle-file>
       or:
         vta bootstrap provision-integration --request <request-file> \\
           --out <bundle-file>"
    )
}

/// Messages for the `did-hosting-daemon` binary (unified server + control + witness).
pub struct WebvhDaemonMessages;

impl OperatorMessages for WebvhDaemonMessages {
    fn integration_label(&self) -> &str {
        "DID Hosting daemon"
    }

    fn integration_label_lower(&self) -> &str {
        "did hosting daemon"
    }

    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        new_context_grant(context_id, "DID Hosting daemon", setup_did)
    }
}

/// Messages for the `did-hosting-server` binary (standalone DID hosting server).
pub struct WebvhServerMessages;

impl OperatorMessages for WebvhServerMessages {
    fn integration_label(&self) -> &str {
        "DID Hosting server"
    }

    fn integration_label_lower(&self) -> &str {
        "did hosting server"
    }

    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        new_context_grant(context_id, "DID Hosting server", setup_did)
    }
}

/// Messages for the `did-hosting-control` binary (standalone management plane).
pub struct WebvhControlMessages;

impl OperatorMessages for WebvhControlMessages {
    fn integration_label(&self) -> &str {
        "DID Hosting control plane"
    }

    fn integration_label_lower(&self) -> &str {
        "did hosting control plane"
    }

    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        new_context_grant(context_id, "DID Hosting control plane", setup_did)
    }
}

/// Messages for the `webvh-witness` binary (standalone witness service).
pub struct WebvhWitnessMessages;

impl OperatorMessages for WebvhWitnessMessages {
    fn integration_label(&self) -> &str {
        "WebVH witness"
    }

    fn integration_label_lower(&self) -> &str {
        "webvh witness"
    }

    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        new_context_grant(context_id, "WebVH witness", setup_did)
    }
}

/// Messages for the `webvh-watcher` binary (standalone watcher service).
pub struct WebvhWatcherMessages;

impl OperatorMessages for WebvhWatcherMessages {
    fn integration_label(&self) -> &str {
        "WebVH watcher"
    }

    fn integration_label_lower(&self) -> &str {
        "webvh watcher"
    }

    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        new_context_grant(context_id, "WebVH watcher", setup_did)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_distinct_per_binary() {
        let labels = [
            WebvhDaemonMessages.integration_label(),
            WebvhServerMessages.integration_label(),
            WebvhControlMessages.integration_label(),
            WebvhWitnessMessages.integration_label(),
        ];
        for (i, a) in labels.iter().enumerate() {
            for b in labels.iter().skip(i + 1) {
                assert_ne!(a, b, "duplicate label: {a}");
            }
        }
    }

    #[test]
    fn pnm_command_includes_context_did_and_label() {
        let cmd = WebvhDaemonMessages
            .pnm_admin_command_hint("prod-webvh", "did:key:z6MkExampleDaemonKey");
        assert!(cmd.contains("--id prod-webvh"));
        assert!(cmd.contains("--admin-did did:key:z6MkExampleDaemonKey"));
        assert!(cmd.contains("--name \"DID Hosting daemon\""));
    }

    /// The setup key's entry is moved to another key, which a current VTA
    /// allows with a claim deadline and a Fig VTA with a hand-off. A plain
    /// expiry is refused by both.
    #[test]
    fn every_grant_lets_the_setup_key_be_replaced() {
        let messages: [&dyn OperatorMessages; 5] = [
            &WebvhDaemonMessages,
            &WebvhServerMessages,
            &WebvhControlMessages,
            &WebvhWitnessMessages,
            &WebvhWatcherMessages,
        ];
        for m in messages {
            let hint = m.pnm_admin_command_hint("ctx", "did:key:z6MkA");
            let (fig, newer) = hint.split_once("newer than the Fig release").unwrap();
            assert!(fig.contains("--admin-did did:key:z6MkA --admin-expires 1h --admin-handoff\n"));
            assert!(!fig.contains("--admin-claim-by"), "{fig}");
            assert!(newer.ends_with("--admin-did did:key:z6MkA --admin-claim-by 1h"));
        }
        let hint = existing_context_grant("ctx", "did:key:z6MkA");
        let (fig, newer) = hint.split_once("newer than the Fig release").unwrap();
        assert!(fig.contains("--contexts ctx --expires 1h --handoff\n"));
        assert!(!fig.contains("--claim-by"), "{fig}");
        assert!(newer.ends_with("--contexts ctx --claim-by 1h"));
    }

    /// Offline, the administrator provisions: the request's key gets no entry.
    #[test]
    fn the_offline_steps_grant_nothing() {
        let steps = offline_admin_steps("ctx");
        assert!(steps.contains("pnm contexts create --id ctx --name ctx\n"));
        assert!(steps.contains("vta contexts create --id ctx\n"));
        assert!(!steps.contains("--admin"), "{steps}");
    }

    #[test]
    fn server_command_uses_hosting_server_label() {
        let cmd = WebvhServerMessages
            .pnm_admin_command_hint("prod-webvh", "did:key:z6MkExampleServerKey");
        assert!(cmd.contains("--name \"DID Hosting server\""));
    }

    #[test]
    fn control_command_uses_control_plane_label() {
        let cmd = WebvhControlMessages
            .pnm_admin_command_hint("prod-webvh", "did:key:z6MkExampleControlKey");
        assert!(cmd.contains("--name \"DID Hosting control plane\""));
    }

    #[test]
    fn witness_command_uses_witness_label() {
        let cmd = WebvhWitnessMessages
            .pnm_admin_command_hint("prod-webvh", "did:key:z6MkExampleWitnessKey");
        assert!(cmd.contains("--name \"WebVH witness\""));
    }
}
