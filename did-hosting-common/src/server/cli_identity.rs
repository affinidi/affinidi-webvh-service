//! CLI for the service's own identity generations — the **offline** operator
//! surface.
//!
//! # Offline, and why that matters
//!
//! These commands open the store directly, and the embedded store takes an
//! exclusive lock, so they cannot run against a live service. That is not merely
//! a limitation to work around: even if the lock allowed it, deleting a record
//! on disk would not reach into a *running* process's secrets resolver — which is
//! where a compromised key actually still lives. Writing to disk while the
//! service kept decrypting with its in-memory copy would be a kill switch that
//! looks like it fired and didn't.
//!
//! So the split is deliberate:
//!
//! - **Live service** → the `identity/retire/0.1` Trust Task, which the control
//!   plane (and so the daemon) serves to an admin: the console's Key Generations
//!   panel, or `send-trust-task`. Runs in-process; the key is gone from the
//!   resolver before the reply is written.
//! - **Stopped service** → these commands. They remove the record and the key
//!   material from disk, so the generation is never loaded again on next boot.
//!
//! A running service also reconciles against the store on each expiry sweep, so
//! if a shared-store deployment does manage to delete a record out of band, the
//! running process drops the key within one sweep interval rather than honouring
//! it forever.

use crate::server::config::{SecretsConfig, StoreConfig};
use crate::server::error::AppError;
use crate::server::identity::{IdentityGeneration, load_generations};
use crate::server::secret_store::create_secret_store;
use crate::server::store::{KS_IDENTITY, Store};

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// Read the persisted generations, current first.
async fn load(store_config: &StoreConfig) -> Result<(Store, Vec<IdentityGeneration>), AppError> {
    let store = Store::open(store_config).await?;
    let ks = store.keyspace(KS_IDENTITY)?;
    let now = crate::server::auth::session::now_epoch();
    let generations = load_generations(&ks, now).await?;
    Ok((store, generations))
}

/// `identity-list` — show which key material this service still honours.
pub async fn run_list_generations(store_config: &StoreConfig) -> CliResult {
    let (_store, generations) = load(store_config).await?;

    if generations.is_empty() {
        eprintln!();
        eprintln!("  No identity generations recorded.");
        eprintln!("  (The service records one the first time it resolves its own DID.)");
        eprintln!();
        return Ok(());
    }

    let now = crate::server::auth::session::now_epoch();
    let current_id = generations.first().map(|g| g.id);

    println!();
    for g in &generations {
        let is_current = Some(g.id) == current_id;
        println!(
            "  Generation {}{}",
            g.id,
            if is_current { "  (current)" } else { "" }
        );
        println!("    key agreement : {}", g.ka_kid);
        println!("    signing       : {}", g.signing_kid);
        if let Some(ref m) = g.mediator_did {
            println!("    mediator      : {m}");
        }
        println!(
            "    transports    : {}",
            match (g.protocols.didcomm, g.protocols.tsp) {
                (true, true) => "DIDComm + TSP",
                (true, false) => "DIDComm",
                (false, true) => "TSP",
                (false, false) => "none",
            }
        );
        match g.expires_at {
            Some(expires) => {
                let remaining = expires.saturating_sub(now);
                println!(
                    "    retired       : still honoured for {}m {}s",
                    remaining / 60,
                    remaining % 60
                );
            }
            None if is_current => {}
            None => println!("    retired       : no expiry recorded"),
        }
        println!();
    }

    if generations.len() > 1 {
        eprintln!(
            "  Superseded generations stay decryptable so peers holding a cached DID document"
        );
        eprintln!("  can still reach this service. To stop honouring one immediately (a key");
        eprintln!("  compromise), use `identity-retire-now --generation <id>`.");
        eprintln!();
    }

    Ok(())
}

/// `identity-retire-now` — stop honouring a superseded generation, offline.
///
/// Removes the generation record and its private key material. On next boot the
/// generation is not loaded, so messages addressed to its key-agreement key no
/// longer decrypt.
///
/// Refuses the **current** generation: dropping the key the service is actively
/// using would leave it unable to decrypt anything at all. Publish a new DID
/// document first — that makes the old generation superseded, and then it can be
/// retired.
pub async fn run_retire_generation(
    store_config: &StoreConfig,
    secrets_config: &SecretsConfig,
    config_path: &std::path::Path,
    generation_id: u64,
) -> CliResult {
    let (store, generations) = load(store_config).await?;

    let Some(target) = generations.iter().find(|g| g.id == generation_id) else {
        return Err(format!(
            "no live identity generation with id {generation_id} \
             (run `identity-list` to see what there is)"
        )
        .into());
    };

    if generations.first().map(|g| g.id) == Some(generation_id) {
        return Err(
            "refusing to retire the current generation — it is the key this service is \
             actively using, and dropping it would leave the service unable to decrypt \
             anything. Publish a new DID document first; that supersedes this generation, \
             and then it can be retired."
                .into(),
        );
    }

    // Key material first. If a later step fails, we have still stopped the key
    // from being loaded — the direction to fail in.
    let secret_store = create_secret_store(secrets_config, config_path)?;
    if let Some(mut secrets) = secret_store.get().await? {
        let before = secrets.retired.len();
        secrets.retired.retain(|r| r.ka_kid != target.ka_kid);
        if secrets.retired.len() != before {
            secret_store.set(&secrets).await?;
        }
    }

    let ks = store.keyspace(KS_IDENTITY)?;
    ks.remove(format!("identity:gen:{generation_id:020}"))
        .await?;
    store.persist().await?;

    eprintln!();
    eprintln!("  Retired identity generation {generation_id}.");
    eprintln!("    key agreement : {}", target.ka_kid);
    eprintln!();
    eprintln!("  Messages still addressed to that key-agreement key will no longer decrypt.");
    eprintln!("  Peers whose cached DID document still names it cannot reach this service");
    eprintln!("  until their cache expires — which is the point, if the key was compromised.");
    eprintln!();
    eprintln!("  If the service is running, restart it (or wait one sweep interval) for the");
    eprintln!("  change to take effect in the live process.");
    eprintln!();

    Ok(())
}

/// `identity-clear-withdrawal` — operate as the DID again after the VTA
/// withdrew its keys and then rotated it to a fresh key set. Offline.
///
/// Refused unless the secret store now holds keys none of which is revoked
/// (the withdrawn keys stay remembered revoked for good) and whose signing
/// and key-agreement keys are the ones the DID's current document lists
/// ([`crate::server::key_pull::clear_withdrawal`]).
pub async fn run_clear_withdrawal(
    store_config: &StoreConfig,
    secrets_config: &SecretsConfig,
    config_path: &std::path::Path,
    server_did: Option<&str>,
) -> CliResult {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let store = Store::open(store_config).await?;
    let secret_store = create_secret_store(secrets_config, config_path)?;
    let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| format!("no DID resolver: {e}"))?;
    // The local log first (a service hosting its own DID), else resolved.
    let (document, _) = crate::server::identity::own_document_versioned(&store, did, &resolver)
        .await
        .ok_or("the DID's current document cannot be read: nothing is cleared")?;
    use crate::server::key_pull::WithdrawalKind;
    let kind =
        crate::server::key_pull::clear_withdrawal(&store, secret_store.as_ref(), did, &document)
            .await?;
    store.persist().await?;
    eprintln!();
    match kind {
        WithdrawalKind::Withdrawn => {
            eprintln!("  Cleared the record that {did}'s keys were withdrawn by its VTA.");
            eprintln!();
            eprintln!("  The withdrawn keys were destroyed and stay remembered as revoked: they");
            eprintln!("  are never usable again.");
        }
        WithdrawalKind::Halted => {
            eprintln!("  Cleared the record that {did} halted on a VTA context never seen to");
            eprintln!("  hold it.");
            eprintln!();
            eprintln!("  Every key the halt refused that the secret store still held (retired");
            eprintln!("  ones included) was destroyed: purged and zeroized. They stay remembered");
            eprintln!("  as refused: they are never usable again.");
        }
    }
    eprintln!("  The service will operate as the DID again on the key set the secret store");
    eprintln!("  holds now, which the DID's current document lists. Start the service.");
    eprintln!();
    Ok(())
}

/// `identity-proof-sets` — list the DIDs known to accept a proof set
/// ([`crate::server::proof_set_peers`]), or forget one. Offline.
pub async fn run_proof_sets(store_config: &StoreConfig, forget: Option<&str>) -> CliResult {
    let store = Store::open(store_config).await?;
    let peers = crate::server::proof_set_peers::ProofSetPeers::open(&store)?;
    let Some(did) = forget else {
        let (known, unreadable) = peers.list().await?;
        if known.is_empty() && unreadable.is_empty() {
            eprintln!("  No DID is known to accept a proof set.");
        }
        for peer in known {
            println!(
                "{}  since {}",
                peer.did,
                affinidi_time::format_rfc3339(peer.learned_at)?
            );
        }
        for name in unreadable {
            eprintln!("  The record of {name} cannot be read; --forget {name} removes it.");
        }
        return Ok(());
    };
    if !peers.forget(did).await? {
        return Err(format!("{did} is not known to accept a proof set").into());
    }
    store.persist().await?;
    eprintln!("  Forgotten: {did}");
    Ok(())
}

/// `identity-lift-suspension` — list the suspended keys, or lift the
/// suspension of `key` ([`crate::server::revocation::lift_suspension`]).
/// Offline.
pub async fn run_lift_suspension(
    store_config: &StoreConfig,
    server_did: Option<&str>,
    key: Option<&str>,
    offline: bool,
) -> CliResult {
    use crate::server::revocation;
    let store = Store::open(store_config).await?;
    let Some(key) = key else {
        let known = revocation::remembered(&store.keyspace(KS_IDENTITY)?).await?;
        let suspended: Vec<&String> = known
            .suspended()
            .iter()
            .filter(|key| known.is_suspended_only(key) && !known.is_uncleared_only(key))
            .collect();
        eprintln!();
        let uncleared = known.uncleared();
        if !uncleared.is_empty() {
            eprintln!("  Suspended until an entry of the DID log publishes them: the DID's own");
            eprintln!("  history revokes a key that cannot be read. --key does not lift these.");
            for key in &uncleared {
                eprintln!("    {key}");
            }
        }
        if suspended.is_empty() && uncleared.is_empty() {
            eprintln!("  No key is suspended.");
        } else if !suspended.is_empty() {
            eprintln!("  Suspended keys (refused at every use until lifted with --key):");
        }
        for key in suspended {
            println!("{key}");
        }
        eprintln!();
        return Ok(());
    };
    let did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let document = revocation::current_document(&store, did, offline).await?;
    revocation::lift_suspension(&store, did, document.as_ref(), key).await?;
    store.persist().await?;
    eprintln!();
    eprintln!("  Lifted the suspension of {key}.");
    eprintln!("  Start the service: it uses the key again if {did}'s document lists it.");
    eprintln!();
    Ok(())
}

/// `identity-confirm-withdrawn` — list the keys the VTA's last release lacked,
/// or confirm that `key` is withdrawn
/// ([`crate::server::key_pull::confirm_withdrawn`]). Offline.
pub async fn run_confirm_withdrawn(
    store_config: &StoreConfig,
    server_did: Option<&str>,
    key: Option<&str>,
) -> CliResult {
    use crate::server::key_pull::{confirm_withdrawn, confirmed_keys, keys_the_release_lacks};
    let did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let store = Store::open(store_config).await?;
    eprintln!();
    if let Some(key) = key {
        let kid = confirm_withdrawn(&store, did, key).await?;
        eprintln!("  Confirmed: {kid} is withdrawn.");
        eprintln!("  Start the service: it destroys the key at its next fetch from the VTA,");
        eprintln!("  unless the VTA gives it again.");
        eprintln!();
        return Ok(());
    }
    let missing = keys_the_release_lacks(&store, did).await?;
    if missing.is_empty() {
        eprintln!("  No missing key is recorded.");
    } else {
        eprintln!("  Kept, though the VTA's last release lacks them (--key confirms that one is");
        eprintln!("  withdrawn):");
    }
    let list = |keys: Vec<crate::server::identity::MethodRef>| {
        for method in keys {
            let public = method.public_multibase.unwrap_or_default();
            println!("{public} {}", method.kid);
        }
    };
    list(missing);
    let (waiting, refused) = confirmed_keys(&store, did).await?;
    if !waiting.is_empty() {
        eprintln!("  Confirmed as withdrawn, destroyed at the next fetch (--undo takes it back):");
        list(waiting);
    }
    if !refused.is_empty() {
        eprintln!(
            "  Confirmed as withdrawn and refused since (--undo has the service take the key"
        );
        eprintln!("  again when the VTA releases it):");
        for (public, kid) in refused {
            println!("{public} {kid}");
        }
    }
    eprintln!();
    Ok(())
}

/// `identity-confirm-withdrawn --undo` — take back that `key` is withdrawn
/// ([`crate::server::key_pull::undo_confirmation`]). Offline.
pub async fn run_undo_withdrawn(
    store_config: &StoreConfig,
    server_did: Option<&str>,
    key: &str,
) -> CliResult {
    use crate::server::{key_pull, revocation};
    let did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let store = Store::open(store_config).await?;
    let document = revocation::readable_document(&store, did).await?;
    let kid = key_pull::undo_confirmation(&store, did, document.as_ref(), key).await?;
    eprintln!();
    eprintln!("  Taken back: {kid} no longer counts as withdrawn.");
    eprintln!("  Start the service: it uses the key when the VTA releases it.");
    eprintln!();
    Ok(())
}

/// `identity-accept-older-log` — accept a local DID log older than the
/// newest version recorded, resetting the mark. Offline.
pub async fn run_accept_older_log(
    store_config: &StoreConfig,
    server_did: Option<&str>,
) -> CliResult {
    let did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let store = Store::open(store_config).await?;
    let (previous, accepted) = crate::server::identity::accept_older_local_log(&store, did).await?;
    eprintln!();
    eprintln!("  Accepted the older local DID log for {did}.");
    eprintln!("    recorded version : {previous}");
    eprintln!("    now              : {accepted}");
    eprintln!();
    eprintln!("  The service will start on this log and sign with the key it lists. Make");
    eprintln!("  sure that key is not one you retired; if it is, publish a new version first.");
    eprintln!();
    Ok(())
}

/// `identity-scid-alias list|remove` — list or remove the did:scid alias
/// (`did:scid:vh:1:<scid>?src=…`) in the service's own DID document, as a new
/// log entry signed by the service's current update key. Offline: the
/// service must be stopped. See [`crate::server::identity_scid_alias`].
pub async fn run_identity_scid_alias(
    store_config: &StoreConfig,
    secrets_config: &SecretsConfig,
    config_path: &std::path::Path,
    server_did: Option<&str>,
    action: &str,
) -> CliResult {
    use crate::scid::ScidAliasStatus;
    use crate::server::identity_scid_alias::set_identity_scid_alias;

    let list = match action {
        "list" => true,
        "remove" => false,
        other => return Err(format!("unknown action `{other}` — use `list` or `remove`").into()),
    };
    let server_did =
        server_did.ok_or("server_did is not set — this service has no identity to change")?;

    let store = Store::open(store_config).await?;
    let secret_store = create_secret_store(secrets_config, config_path)?;
    let report = set_identity_scid_alias(&store, secret_store.as_ref(), server_did, list).await?;

    eprintln!();
    eprintln!("  {}", report.did);
    match report.alias.status {
        ScidAliasStatus::Listed => {
            eprintln!("    now lists its did:scid alias {}", report.alias.did_url)
        }
        _ => eprintln!("    no longer lists a did:scid alias"),
    }
    eprintln!("    did.jsonl now has {} entries", report.version_count);
    eprintln!();
    eprintln!("  The update key is unchanged. Start the service; edges pick the new");
    eprintln!("  entry up on their next sync from the control plane.");
    eprintln!();
    Ok(())
}

/// `identity-import-log` — store a later version of the service's own DID
/// log, offline. See [`crate::server::identity_import_log`].
#[allow(clippy::too_many_arguments)]
pub async fn run_import_log(
    binary: &str,
    store_config: &StoreConfig,
    secrets_config: &SecretsConfig,
    config_path: &std::path::Path,
    server_did: Option<&str>,
    did_log: &std::path::Path,
    did_witness: Option<&std::path::Path>,
    targets: crate::server::identity_import_log::ImportTargets<'_>,
) -> CliResult {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};

    let server_did = server_did.ok_or("server_did is not set — this service has no identity")?;
    let read = |p: &std::path::Path| {
        std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))
    };
    let log = read(did_log)?;
    let witness = did_witness.map(read).transpose()?;

    // A local store is locked while the service runs, so opening it proves
    // the service is stopped. A remote one keeps no lease this could check.
    eprintln!(
        "  WARNING: the service must be stopped. On a remote store (Redis, DynamoDB, \
         Firestore, Cosmos DB) nothing stops a running process from writing over this \
         import: stop every process using the store first."
    );
    let store = Store::open(store_config).await?;
    let secret_store = create_secret_store(secrets_config, config_path)?;
    let imported = match import_own_log(
        &store,
        secret_store.as_ref(),
        server_did,
        &log,
        witness.as_deref(),
        targets,
    )
    .await
    {
        Ok(imported) => imported,
        Err(e @ ImportLogError::KeyNotHeld { .. }) => {
            return Err(format!(
                "{e}.\n\n  Run, with the service stopped:\n    {binary} import-secrets \
                 --vta-bundle <bundle> --force\n  with the bundle `vta/contexts/secrets` gives \
                 for {server_did} (or `{binary} import-sealed --bundle <armor> --expect-digest \
                 <digest> --seed <seed> --force` with the one `pnm keys bundle` seals), then \
                 run this again."
            )
            .into());
        }
        Err(e) => return Err(e.into()),
    };

    eprintln!();
    eprintln!("  Imported the DID log for {}.", imported.did);
    eprintln!(
        "    version        : {} (was {})",
        imported.version, imported.previous_version
    );
    eprintln!("    signs with     : {}", imported.signing_kid);
    eprintln!("    decrypts with  : {}", imported.ka_kid);
    if imported.key_roles {
        eprintln!("    key assurance  : level 2 or 3 (keys separated by role)");
    }
    if imported.revoked_dropped > 0 {
        eprintln!(
            "    revoked        : {} retired key(s) the log marks revoked were dropped",
            imported.revoked_dropped
        );
    }
    eprintln!();
    eprintln!("  Start the service: it reads the new document at boot.");
    if imported.sync_queued {
        eprintln!("  At that start it queues the new version to every registered server and");
        eprintln!("  watcher, which serve it once their sync is applied.");
    } else {
        eprintln!("  This server serves the new version itself. If the DID is also hosted by");
        eprintln!("  a control plane, import the log there too, so it is not rolled back by");
        eprintln!("  the next sync (this store now refuses the older version).");
    }
    eprintln!();
    Ok(())
}
