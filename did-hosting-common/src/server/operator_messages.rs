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
/// mints, so its entry needs a claim deadline; the Fig release of the VTA
/// spells that as an expiry with a hand-off. Continuation lines are indented
/// for a command printed after four spaces.
fn both_forms(current: String, fig: String) -> String {
    format!("{current}\n\n    For a VTA of the Fig release, which lacks that option:\n\n    {fig}")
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
        command(format!("--admin-claim-by {SETUP_WINDOW}")),
        command(format!("--admin-expires {SETUP_WINDOW} --admin-handoff")),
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
        command(format!("--claim-by {SETUP_WINDOW}")),
        command(format!("--expires {SETUP_WINDOW} --handoff")),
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

/// The rights of a service's credential that follows changes of its DID's keys:
/// an administrator's, with the right to keys that wait, and without
/// `key-export`, under which the VTA gives no key before it is in use.
fn key_change_rights() -> String {
    let admin = vta_sdk::acl::role_capability_ceiling("admin").unwrap_or_default();
    let mut rights: Vec<&str> = admin.to_vec();
    rights.retain(|right| *right != "key-export");
    rights.push("context-secrets-release");
    rights.join(",")
}

/// How the VTA's administrator lets the service follow a change of its DID's
/// keys. Setup cannot ask for this: the VTA binds the right to the entry that
/// holds it, and never moves it from the setup key to the credential.
pub fn key_change_grant(context_id: &str, credential_did: &str) -> String {
    format!(
        "  OPTIONAL, and only for a service that reaches its VTA over TSP or DIDComm:
  with the right `context-secrets-release` it receives the new keys of its own
  DID before they are in use. Without it, a change of the DID's keys needs an
  administrator, and the service has the new keys only once they are in use.
  To grant it, an unrestricted administrator of the VTA runs:

    pnm acl update {credential_did} \\
      --contexts {context_id} \\
      --capabilities {}

  The list replaces the credential's rights. It names all an administrator has
  except `key-export`, which would keep the VTA from giving keys early. Do not
  run it for a service that reaches its VTA over REST only: that one fetches its
  keys by `key-export` and could not fetch them any more. A VTA of the Fig
  release does not have this right and refuses the command.",
        key_change_rights()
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
            let (current, fig) = hint.split_once("Fig release").unwrap();
            assert!(current.contains("--admin-did did:key:z6MkA --admin-claim-by 1h\n"));
            assert!(!current.contains("--admin-expires"), "{current}");
            assert!(fig.ends_with("--admin-did did:key:z6MkA --admin-expires 1h --admin-handoff"));
        }
        let hint = existing_context_grant("ctx", "did:key:z6MkA");
        let (current, fig) = hint.split_once("Fig release").unwrap();
        assert!(
            current.contains("--contexts ctx --claim-by 1h\n") && !current.contains("--expires")
        );
        assert!(fig.ends_with("--contexts ctx --expires 1h --handoff"));
    }

    /// The command names this service's own context and credential. Its list
    /// replaces the rights held, so it names every one but `key-export`.
    #[test]
    fn the_key_change_grant_keeps_every_other_right() {
        let text = key_change_grant("ctx", "did:key:z6MkA");
        let (_, command) = text.split_once("    pnm ").unwrap();
        let (command, _) = command.split_once("\n\n").unwrap();
        let args: Vec<&str> = command.split_whitespace().filter(|a| *a != "\\").collect();
        let (list, rest) = args.split_last().unwrap();
        let expected = "acl update did:key:z6MkA --contexts ctx --capabilities";
        assert_eq!(rest.join(" "), expected);
        let rights: Vec<&str> = list.split(',').collect();
        let admin = vta_sdk::acl::role_capability_ceiling("admin").unwrap();
        for right in admin {
            assert_eq!(rights.contains(right), *right != "key-export", "{right}");
        }
        assert!(vta_sdk::acl::ADDITIVE_CAPABILITIES.contains(&"context-secrets-release"));
        assert_eq!(rights.last(), Some(&"context-secrets-release"));
        assert_eq!(rights.len(), admin.len());
        for says in [
            "only for a service that reaches its VTA over TSP or DIDComm",
            "an unrestricted administrator",
            "Without it",
            "replaces",
            "Do not\n  run it for a service that reaches its VTA over REST only",
        ] {
            assert!(text.contains(says), "{says}");
        }
    }

    /// The runbook gives the same list.
    #[test]
    fn the_runbook_names_the_same_rights() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/identity-rotation-runbook.md"
        );
        let runbook = std::fs::read_to_string(path).unwrap();
        assert!(runbook.contains(&format!("--capabilities {}\n", key_change_rights())));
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
