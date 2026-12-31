//! Online provisioning: asking a reachable VTA for this service's DID over
//! DIDComm (`vta_sdk::provision_client`) and turning its reply into setup
//! outcomes.

use super::*;
use crate::server::operator_messages::key_change_grant;

// ---------------------------------------------------------------------------
// Online provision-integration helper
//
// Wraps the SDK's `vta_sdk::provision_client::run_provision` for the three
// webvh setup wizards. Each binary owns its own dialoguer prompts (config
// path, public URL, host/port, log/data dir, secrets backend, mediator
// choice, admin ACL) and calls into here for the VTA round-trip itself.
// ---------------------------------------------------------------------------

/// Inputs the consumer (each binary's setup wizard) gathers before
/// invoking the online provision-integration round-trip.
pub struct OnlineProvisionInputs {
    /// VTA DID the integration is provisioning into.
    pub vta_did: String,
    /// VTA context the integration will live in.
    pub context_id: String,
    /// Pre-built `ProvisionAsk` (e.g. from
    /// `ProvisionAsk::did_host_http` or `did_host_didcomm`).
    pub ask: vta_sdk::provision_client::ProvisionAsk,
    /// Per-binary user-facing labels and `pnm contexts create` command
    /// hint.
    pub messages: std::sync::Arc<dyn vta_sdk::provision_client::OperatorMessages>,
    /// Setup did:key the operator just enrolled at the VTA via the
    /// printed PNM command. The wizard mints + persists this; we
    /// consume it here.
    pub setup_key: vta_sdk::provision_client::EphemeralSetupKey,
}

/// Result of a successful online provision-integration round-trip,
/// flattened into the shape the wizard needs to write `ServerSecrets`,
/// `AppConfig`, the DID document log file, and the local DID store.
pub struct OnlineProvisionOutcome {
    /// Integration DID minted by the VTA (the binary's own service DID).
    pub integration_did: String,
    /// Multibase-encoded Ed25519 signing key for the integration DID.
    pub integration_signing_key_mb: String,
    /// Multibase-encoded X25519 key-agreement key for the integration DID.
    pub integration_ka_key_mb: String,
    /// Every key of a key-role integration (level 2), by role and kid — its
    /// post-quantum keys included — for `ServerSecrets::operating_keys`.
    /// Empty for a level-1 integration, whose pair above is all it holds.
    pub integration_operating_keys: Vec<crate::server::secret_store::OperatingKey>,
    /// `did.jsonl` content for the integration DID. Present when the
    /// template emitted a `WebvhLog` output (every webvh template does
    /// today).
    pub did_log_entry: Option<String>,
    /// Long-term admin DID. Equals the rolled-over DID minted by the
    /// VTA's `vta-admin` template render; the ephemeral setup DID is
    /// throwaway after this point.
    pub admin_did: String,
    /// Multibase-encoded Ed25519 private key paired with `admin_did`.
    pub admin_signing_key_mb: String,
    /// VTA DID the integration was provisioned against. Echoed back so
    /// the wizard can populate `config.vta.did` and run mediator lookup.
    pub vta_did: String,
    /// REST URL advertised by the VTA's DID document. Persisted so the
    /// runtime can re-authenticate without re-resolving the VTA DID.
    pub vta_url: Option<String>,
    /// Pre-encoded `vta_credential` value for `ServerSecrets` — base64url
    /// of a JSON `CredentialBundle` keyed to the rolled-over admin DID.
    /// The runtime path is unchanged: it deserialises this and calls
    /// `SessionStore::login` exactly like before.
    pub vta_credential_b64: String,
    /// The VTA context the DID was minted in, to be confirmed and recorded once
    /// all the rest of this is saved ([`SavedContext::record`]).
    pub context: MintedContext,
}

/// Drive the online provision-integration round-trip end-to-end.
///
/// The wizard is responsible for everything around this call: minting +
/// printing + confirming the setup DID, prompting for VTA DID / context,
/// picking the ask, etc. This helper just runs the round-trip, drains
/// progress events to stderr, and flattens the reply into the shape the
/// wizard's persistence layer needs.
pub async fn online_provision_setup(
    inputs: OnlineProvisionInputs,
) -> Result<OnlineProvisionOutcome, Box<dyn std::error::Error>> {
    use vta_sdk::provision_client::{VtaIntent, run_provision};

    let OnlineProvisionInputs {
        vta_did,
        context_id: _,
        ask,
        messages,
        setup_key,
    } = inputs;

    // `run_provision` replaces a choice of hosting server, or of none, over
    // DIDComm; the flight leaves the ask as it is.
    if ask.integration_template_vars.contains_key("WEBVH_SERVER") {
        return Box::pin(online_provision_flight(vta_did, setup_key, ask, messages)).await;
    }

    let setup_did = setup_key.did.clone();
    let setup_pk_mb = setup_key.private_key_multibase().to_string();
    let context_id = ask.context.clone();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let drain = tokio::spawn(async move { drain_provision_events_to_stderr(&mut rx).await });

    let reply = run_provision(
        VtaIntent::FullSetup,
        vta_did.clone(),
        setup_did,
        setup_pk_mb.clone(),
        ask,
        None,
        messages,
        tx,
    )
    .await?;

    // Make sure the event drain finishes before we keep going so the
    // operator sees the final lines before our success summary.
    let _ = drain.await;

    reply_to_outcome(reply, vta_did, &setup_pk_mb, context_id)
}

/// Drive the online provision-integration round-trip *honouring the
/// operator's explicit webvh choice already baked into `ask`*.
///
/// The default [`online_provision_setup`] above delegates to the SDK's
/// `run_provision`, which always auto-picks a registered webvh hosting
/// server (server-managed mode) and refuses to guess when 2+ are
/// registered — it gives the operator no say in *where* their DID is
/// published. This helper replicates `run_provision`'s orchestration but
/// deliberately bypasses that auto-pick: on the DIDComm preflight it hands
/// `run_provision_flight` `None`/`None` for the server/path arguments so
/// the `WEBVH_SERVER` / `WEBVH_DOMAIN` / `WEBVH_PATH` vars already present
/// in `ask` flow through verbatim. That makes an explicit server choice —
/// or an explicit *serverless* choice — work on both transports.
///
/// The REST path needs no special handling: its one-shot attempt already
/// forwards the ask's vars unchanged. Transport is auto-selected
/// (DIDComm-first when both are advertised), matching `run_provision`'s
/// default. Events are rendered to stderr for UX parity with
/// [`online_provision_setup`].
pub async fn online_provision_flight(
    vta_did: String,
    setup_key: vta_sdk::provision_client::EphemeralSetupKey,
    ask: vta_sdk::provision_client::ProvisionAsk,
    messages: std::sync::Arc<dyn vta_sdk::provision_client::OperatorMessages>,
) -> Result<OnlineProvisionOutcome, Box<dyn std::error::Error>> {
    use vta_sdk::provision_client::{
        VtaEvent, VtaIntent, run_connection_test, run_provision_flight,
    };

    let setup_did = setup_key.did.clone();
    let setup_pk_mb = setup_key.private_key_multibase().to_string();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(run_connection_test(
        VtaIntent::FullSetup,
        vta_did.clone(),
        setup_did.clone(),
        setup_pk_mb.clone(),
        ask.clone(),
        None,
        tx,
    ));

    while let Some(event) = rx.recv().await {
        match event {
            // REST one-shot path completes here.
            VtaEvent::Connected { reply, .. } => {
                return reply_to_outcome(reply, vta_did, &setup_pk_mb, ask.context);
            }
            VtaEvent::Failed(reason) => {
                eprintln!();
                eprintln!("  ✗ {reason}");
                return Err(reason.into());
            }
            // DIDComm FullSetup: preflight done — drive the flight with the
            // explicit choice baked into `ask` (None/None → no auto-pick).
            VtaEvent::PreflightDone {
                rest_url,
                mediator_did,
                ..
            } => {
                let (ftx, mut frx) = tokio::sync::mpsc::unbounded_channel();
                tokio::spawn(run_provision_flight(
                    vta_did.clone(),
                    setup_did.clone(),
                    setup_pk_mb.clone(),
                    mediator_did,
                    rest_url,
                    ask.clone(),
                    None,
                    None,
                    messages.clone(),
                    ftx,
                ));
                while let Some(fev) = frx.recv().await {
                    match fev {
                        VtaEvent::Connected { reply, .. } => {
                            return reply_to_outcome(reply, vta_did, &setup_pk_mb, ask.context);
                        }
                        VtaEvent::Failed(reason) => {
                            eprintln!();
                            eprintln!("  ✗ {reason}");
                            return Err(reason.into());
                        }
                        other => render_event_to_stderr(other),
                    }
                }
                return Err("provisioning ended without a terminal event".into());
            }
            other => render_event_to_stderr(other),
        }
    }

    Err("provisioning ended without a terminal event".into())
}

/// Flatten a successful `VtaReply` into the [`OnlineProvisionOutcome`]
/// shape the wizard's persistence layer needs. Shared by
/// [`online_provision_setup`] (the `run_provision`-based path) and
/// [`online_provision_flight`] (the explicit-webvh-choice path) so both
/// produce an identical outcome from the same reply.
///
/// `setup_pk_mb` is the ephemeral setup key's private half, used as the
/// admin signing key when the VTA performed no admin rollover (the setup
/// DID is then itself the long-term admin DID).
pub(super) fn reply_to_outcome(
    reply: vta_sdk::provision_client::VtaReply,
    vta_did: String,
    setup_pk_mb: &str,
    context_id: String,
) -> Result<OnlineProvisionOutcome, Box<dyn std::error::Error>> {
    use vta_sdk::provision_client::VtaReply;

    let result = match reply {
        VtaReply::Full(boxed) => *boxed,
        VtaReply::AdminOnly(_) => {
            return Err(
                "VTA returned an AdminOnly reply but FullSetup was requested — \
                 this is a wiring bug; please report"
                    .into(),
            );
        }
    };

    let integration_did = result
        .integration_did()
        .ok_or("provision reply missing integration DID")?
        .to_string();
    let integration_keys = result
        .integration_key()
        .ok_or("provision reply missing integration key material")?;
    let integration_signing_key_mb = integration_keys.signing_key.private_key_multibase.clone();
    let integration_ka_key_mb = integration_keys.ka_key.private_key_multibase.clone();
    // A key-role integration's full set: the pair above is only its Ed25519
    // `operational` and X25519 `messaging` keys.
    let integration_operating_keys = match result.integration_role_keys() {
        Some(role_keys) => crate::server::identity::operating_keys_from_role_keys(role_keys)?,
        None => Vec::new(),
    };

    let did_log_entry = result.webvh_log().map(str::to_string);

    let admin_did = result.admin_did().to_string();
    let admin_signing_key_mb = match result.admin_key() {
        Some(km) => km.signing_key.private_key_multibase.clone(),
        // No rollover happened: the setup DID *is* the long-term admin
        // DID. Fall back to the setup key's private half.
        None => setup_pk_mb.to_string(),
    };

    let vta_url = result.payload.config.vta_url.clone();

    let vta_credential_b64 = build_vta_credential_b64(
        &admin_did,
        &admin_signing_key_mb,
        &vta_did,
        vta_url.as_deref(),
    )?;

    let context = MintedContext {
        credential: CredentialBundle {
            did: admin_did.clone(),
            private_key_multibase: admin_signing_key_mb.clone(),
            vta_did: vta_did.clone(),
            vta_url: vta_url.clone(),
        },
        context_id,
        minted: integration_did.clone(),
    };

    Ok(OnlineProvisionOutcome {
        integration_did,
        integration_signing_key_mb,
        integration_ka_key_mb,
        integration_operating_keys,
        did_log_entry,
        admin_did,
        admin_signing_key_mb,
        vta_did,
        vta_url,
        vta_credential_b64,
        context,
    })
}

/// How long setup waits for the VTA to say which DID a context has.
const CONTEXT_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The VTA context a service's DID was minted in.
#[derive(Clone)]
pub struct MintedContext {
    /// The service's own credential for the VTA.
    pub(super) credential: CredentialBundle,
    pub(super) context_id: String,
    /// The DID just minted.
    pub(super) minted: String,
}

impl MintedContext {
    /// The context, once the config at `config_path` and the secrets are
    /// saved. What is left is to [record](SavedContext::record) it.
    pub fn saved(self, config_path: &Path) -> SavedContext {
        SavedContext {
            context: self,
            config_path: config_path.to_path_buf(),
            open: true,
        }
    }

    /// Ask the VTA which DID the context has, and write the context as `[vta]
    /// context_id` to the config at `config_path` when it is the one just
    /// minted: the service then fetches its keys from there. A context shared
    /// with another service has that one's DID, and the VTA's answers about
    /// that DID's keys would be taken for this one's.
    ///
    /// Never fails the setup, since the service runs without fetching keys:
    /// what is left to do is printed.
    async fn confirm(&self, config_path: &Path) {
        eprintln!();
        eprintln!(
            "  Checking the VTA context `{}`, for up to {} s. Everything else is saved.",
            self.context_id,
            CONTEXT_ANSWER_TIMEOUT.as_secs()
        );
        // Boxed: held inline, the VTA client's future makes a service's `main`
        // too deep for the compiler of the minimum Rust version.
        let ask = Box::pin(crate::server::key_pull::context_did(
            &self.credential,
            &self.context_id,
        ));
        let answer = tokio::time::timeout(CONTEXT_ANSWER_TIMEOUT, ask)
            .await
            .unwrap_or_else(|_| Err("the VTA did not answer in time".into()));
        self.record_answer(answer, config_path);
    }

    pub(super) fn record_answer(&self, answer: Result<Option<String>, String>, config_path: &Path) {
        let context_id = &self.context_id;
        let written = check_context(context_id, &self.minted, answer).and_then(|()| {
            write_context_id(config_path, context_id).map_err(|e| {
                format!(
                    "{} could not be changed ({e}). Set context_id = \"{context_id}\" under [vta] \
                     there.",
                    config_path.display()
                )
            })
        });
        match written {
            Ok(()) => {
                eprintln!(
                    "  [OK] The service will fetch its keys from the VTA context `{context_id}`"
                );
                eprintln!();
                eprintln!("{}", key_change_grant(context_id, &self.credential.did));
                eprintln!();
            }
            Err(why) => {
                eprintln!();
                eprintln!("  NOTE: this service will not fetch its keys from the VTA by itself.");
                eprintln!("  {why}");
                eprintln!();
            }
        }
    }
}

/// A [`MintedContext`] whose service is saved, but which is not in the config
/// yet. A setup that fails before it [records](Self::record) the context says
/// so when this is dropped.
pub struct SavedContext {
    context: MintedContext,
    config_path: std::path::PathBuf,
    open: bool,
}

impl SavedContext {
    /// Confirm the context with the VTA and add it to the config. The last step
    /// of a setup: it waits for the VTA, and everything else is done by then.
    pub async fn record(mut self) {
        self.open = false;
        self.context.confirm(&self.config_path).await;
    }

    /// What the operator does by hand when setup stops before
    /// [`Self::record`].
    pub(super) fn left_to_do(&self) -> Option<String> {
        self.open.then(|| {
            check_context(
                &self.context.context_id,
                &self.context.minted,
                Err("setup stopped before that".into()),
            )
            .unwrap_err()
        })
    }
}

impl Drop for SavedContext {
    fn drop(&mut self) {
        if let Some(todo) = self.left_to_do() {
            eprintln!();
            eprintln!("  NOTE: the service will not fetch its keys from the VTA by itself yet.");
            eprintln!("  {todo}");
            eprintln!();
        }
    }
}

/// Set `[vta] context_id` in the config that setup just wrote. The file may hold
/// secrets, so it is replaced whole or not at all, with no copy kept.
fn write_context_id(
    config_path: &Path,
    context_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(config_path)?;
    // Only the parser's message: its full text can show a line of the file.
    let mut config: toml::Table =
        toml::from_str(&text).map_err(|e: toml::de::Error| e.message().to_string())?;
    config
        .entry("vta")
        .or_insert_with(|| toml::Table::new().into())
        .as_table_mut()
        .ok_or("[vta] is not a table")?
        .insert("context_id".into(), context_id.into());
    let new = toml::to_string_pretty(&config)?;
    crate::server::config::retired::write_rewrite(config_path, &text, &new, "", false)?;
    Ok(())
}

/// Whether `answer`, the DID the VTA says `context_id` has, is `minted`. The
/// error says why not, and what the operator can do.
pub(super) fn check_context(
    context_id: &str,
    minted: &str,
    answer: Result<Option<String>, String>,
) -> Result<(), String> {
    match answer {
        Ok(Some(did)) if crate::scid::same_log(&did, minted) => Ok(()),
        Ok(Some(did)) => Err(format!(
            "The VTA context `{context_id}` has another DID as its own: {did}. A service needs a \
             context of its own for this. If another service uses that DID, run setup again with \
             a context ID no service uses yet. If it is an earlier DID of this service, an \
             administrator of the VTA can replace it with \
             `pnm contexts update-did {context_id} {minted}`; then set context_id = \
             \"{context_id}\" under [vta] in the config."
        )),
        Ok(None) => Err(format!(
            "The VTA context `{context_id}` has no DID recorded. An administrator of the VTA can \
             record this service's with `pnm contexts update-did {context_id} {minted}`; then set \
             context_id = \"{context_id}\" under [vta] in the config."
        )),
        Err(why) => Err(format!(
            "Could not check that the VTA context `{context_id}` has this service's DID ({why}). \
             If `pnm contexts get {context_id}` shows {minted}, set context_id = \
             \"{context_id}\" under [vta] in the config."
        )),
    }
}

/// Build the `ServerSecrets.vta_credential` value (base64url of a JSON
/// `CredentialBundle`) from the rolled-over admin DID + key, so the
/// runtime path that calls `SessionStore::login` keeps working unchanged.
pub fn build_vta_credential_b64(
    admin_did: &str,
    admin_signing_key_mb: &str,
    vta_did: &str,
    vta_url: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let bundle = CredentialBundle {
        did: admin_did.to_string(),
        private_key_multibase: admin_signing_key_mb.to_string(),
        vta_did: vta_did.to_string(),
        vta_url: vta_url.map(str::to_string),
    };
    let json = serde_json::to_vec(&bundle)?;
    Ok(BASE64.encode(json))
}

/// Drain `VtaEvent`s emitted by the SDK and render each as a single
/// line on stderr. Intentionally minimal — the daemon/server/control
/// wizards are non-TUI, so the operator just sees a checklist scroll
/// past as the round-trip progresses.
pub(super) async fn drain_provision_events_to_stderr(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<vta_sdk::provision_client::VtaEvent>,
) {
    while let Some(event) = rx.recv().await {
        render_event_to_stderr(event);
    }
}

/// Render a single `VtaEvent` as a one-line stderr update. Shared by
/// [`drain_provision_events_to_stderr`] (the `run_provision` path, which
/// drains every event including the terminal ones) and
/// [`online_provision_flight`] (which handles `Connected`/`Failed` itself
/// for control flow and forwards the rest here for UX parity).
pub(super) fn render_event_to_stderr(event: vta_sdk::provision_client::VtaEvent) {
    use vta_sdk::provision_client::{DiagStatus, VtaEvent};

    match event {
        VtaEvent::CheckStart(check) => {
            eprintln!("  [..] {}", check.label());
        }
        VtaEvent::CheckDone(check, status) => match status {
            DiagStatus::Pending | DiagStatus::Running => {}
            DiagStatus::Ok(detail) => eprintln!("  [OK] {}  {detail}", check.label()),
            DiagStatus::Skipped(detail) => eprintln!("  [--] {}  {detail}", check.label()),
            DiagStatus::Failed(detail) => eprintln!("  [!!] {}  {detail}", check.label()),
            // `#[non_exhaustive]` since vta-sdk 0.74: a status this build
            // does not know is shown without a detail.
            _ => eprintln!("  [??] {}", check.label()),
        },
        VtaEvent::Resolved(_)
        | VtaEvent::AttemptCompleted { .. }
        | VtaEvent::PreflightDone { .. } => {
            // These are inputs to interactive UIs (recovery prompts,
            // did-hosting-server pickers) that the non-TUI wizards don't
            // surface. The runner uses 0/1-server auto-pick anyway.
        }
        VtaEvent::Connected { protocol, .. } => {
            eprintln!();
            eprintln!("  Connected via {}", protocol.label());
        }
        VtaEvent::Failed(reason) => {
            eprintln!();
            eprintln!("  ✗ {reason}");
        }
        // `#[non_exhaustive]` since vta-sdk 0.74. Like the UI-only events
        // above, an event this wizard does not know has nothing to show.
        _ => {}
    }
}
