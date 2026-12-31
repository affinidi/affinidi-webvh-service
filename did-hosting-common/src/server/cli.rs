//! Subcommands every service binary shares, as `clap` subcommand groups.
//!
//! `did-hosting-server`, `did-hosting-control` and `did-hosting-daemon` each
//! `#[command(flatten)]` the groups that apply to them into their own
//! `Command` enum, and dispatch to the group's `run`. A subcommand defined
//! here is therefore defined once, with one implementation: adding one to a
//! group adds it to every binary that flattens the group, the daemon
//! included. The daemon's `Cli` has a test that its subcommands cover the
//! standalone binaries' (CLAUDE.md, daemon parity).
//!
//! Groups whose implementation lives in a service crate are defined there:
//! the DID-store commands in `did_hosting_server::cli`, the ACL and
//! statistics commands in `did_hosting_control::cli`.
//!
//! A command reads the binary's configuration through [`ServiceConfig`],
//! which each binary's config type implements, and loads it only when it
//! needs it — `vta-request` and `vta-open` work without a config file.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use super::config::{
    AuthConfig, FeaturesConfig, HostingConfig, IdentityConfig, SecretsConfig, ServerConfig,
    StoreConfig,
};

/// What a CLI command returns.
pub type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The service binary a command runs in: named in the output, and choosing
/// the defaults that differ between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `did-hosting-server`, the edge.
    Server,
    /// `did-hosting-control`, the control plane.
    Control,
    /// `did-hosting-daemon`, both in one process.
    Daemon,
    /// `webvh-witness`, the standalone witness.
    Witness,
    /// `webvh-watcher`, the standalone watcher.
    Watcher,
}

impl Service {
    /// The binary's name, as an operator types it.
    pub fn binary(self) -> &'static str {
        match self {
            Self::Server => "did-hosting-server",
            Self::Control => "did-hosting-control",
            Self::Daemon => "did-hosting-daemon",
            Self::Witness => "webvh-witness",
            Self::Watcher => "webvh-watcher",
        }
    }

    /// The prefix of the files `vta-open` writes (`<prefix>-did.json`, …).
    pub fn artifact_prefix(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Control => "control",
            Self::Daemon => "daemon",
            Self::Witness => "witness",
            Self::Watcher => "watcher",
        }
    }

    /// Who "this service" is, in a sentence.
    fn noun(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Control => "control plane",
            Self::Daemon => "daemon",
            Self::Witness => "witness",
            Self::Watcher => "watcher",
        }
    }

    /// The step `vta-open` tells the operator to take next: every binary but
    /// the standalone control plane has `import-secrets`.
    fn open_next_step(self) -> super::vta_setup::OfflineOpenNextStep<'static> {
        use super::vta_setup::OfflineOpenNextStep;
        match self {
            Self::Control => OfflineOpenNextStep::Setup {
                binary: self.binary(),
            },
            Self::Server | Self::Daemon | Self::Witness | Self::Watcher => {
                OfflineOpenNextStep::ImportSecrets {
                    binary: self.binary(),
                }
            }
        }
    }
}

/// What the commands on the service's own keys ([`KeysCommand`],
/// [`ClearWithdrawalArgs`]) read from a binary's configuration: every
/// service has it, the witness and the watcher included.
pub trait KeysConfig {
    /// The file the configuration was loaded from.
    fn config_path(&self) -> &Path;
    /// The service's store (`[store]`).
    fn store(&self) -> &StoreConfig;
    /// Where its secrets live (`[secrets]`).
    fn secrets(&self) -> &SecretsConfig;
    /// The service's own DID, once provisioned.
    fn server_did(&self) -> Option<&str>;
    /// The mediator its DID advertises.
    fn mediator_did(&self) -> Option<&str>;
    /// `[identity]`.
    fn identity(&self) -> &IdentityConfig;
}

/// What the other shared commands read from a binary's configuration.
pub trait ServiceConfig: KeysConfig {
    /// The public URL it serves.
    fn public_url(&self) -> Option<&str>;
    /// `[features]`.
    fn features(&self) -> &FeaturesConfig;
    /// `[hosting]`.
    fn hosting(&self) -> &HostingConfig;
    /// `[server]`: the bind address.
    fn server(&self) -> &ServerConfig;
    /// `[auth]`.
    fn auth(&self) -> &AuthConfig;
    /// The embedded witness's store (`[witness_store]`), for a binary that
    /// embeds one (the daemon).
    fn witness_store(&self) -> Option<&StoreConfig> {
        None
    }
}

/// Load a binary's configuration on demand.
pub type Loader<'a, C> = Box<dyn FnOnce() -> Result<C, Box<dyn std::error::Error>> + 'a>;

/// Print `error` prefixed by `label` and exit 1, or return.
pub fn exit_on_error<T, E: std::fmt::Display>(label: &str, result: Result<T, E>) {
    if let Err(e) = result {
        eprintln!("{label}: {e}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// The service's own identity
// ---------------------------------------------------------------------------

/// The service's own DID identity: its generations, key rotation and did:scid
/// alias. Offline: the service must be stopped.
#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// List the service's own identity generations (key material still honoured).
    IdentityList,
    /// Rotate the service's own key-agreement key.
    ///
    /// Publishes a new DID log entry installing a fresh key-agreement key on a
    /// NEW verification-method fragment, and keeps the outgoing key honoured for
    /// the grace period so peers holding a cached DID document can still reach
    /// this service.
    ///
    /// The fresh fragment is not cosmetic: a kid identifies exactly one key, so
    /// reusing `#key-1` would make any grace period impossible.
    ///
    /// The service must be STOPPED (the store is exclusively locked).
    IdentityRotateKeys {
        /// Which keys to rotate: "ka" (default), "signing", or "both".
        ///
        /// "ka"      — the encryption key. This is what the grace period covers.
        /// "signing" — the DID's updateKeys: the authority to publish updates.
        ///             Revoked IMMEDIATELY; there is no grace period for it, and
        ///             for a compromised key that is exactly what you want.
        #[arg(long, default_value = "ka")]
        keys: String,
        /// X25519 key-agreement key to install (multibase). Generated if omitted.
        #[arg(long)]
        ka_key: Option<String>,
        /// Ed25519 signing key to install (multibase). Generated if omitted.
        #[arg(long)]
        signing_key: Option<String>,
        /// How long to keep honouring the outgoing key-agreement key ("1h", "0").
        /// Defaults to `[identity] rotation_grace_period`.
        #[arg(long)]
        grace: Option<String>,
    },
    /// List or remove the did:scid alias of the service's own DID.
    ///
    /// Publishes a new DID log entry whose `alsoKnownAs` lists (`list`) or no
    /// longer lists (`remove`) `did:scid:vh:1:<scid>?src=<location>` — the
    /// listing that makes the DID's did:webvh and did:scid forms one subject
    /// (VTI-KEY-164). `list` replaces an alias listed for an older location.
    /// Refused when nothing would change. Signed with the current update key,
    /// which does not rotate.
    ///
    /// The service must be STOPPED (the store is exclusively locked).
    IdentityScidAlias {
        /// "list" or "remove".
        #[arg(value_parser = ["list", "remove"])]
        action: String,
    },
    /// Accept a local copy of the service's own DID log that is older than
    /// the newest version this service has seen.
    ///
    /// The service refuses to start on such a log (restored from an older
    /// backup, a replaced data directory, or tampering): it may list a key
    /// since retired. Run this only when the older log is intended. It resets
    /// the recorded version to the log's, and logs a security alert.
    ///
    /// The service must be STOPPED (the store is exclusively locked).
    IdentityAcceptOlderLog,
    /// Store a later version of the service's own DID log that someone else
    /// signed — the VTA's answer to a raise to key assurance level 2
    /// (`selfPublish`).
    ///
    /// The file must be a valid did:webvh log for this service's DID that
    /// extends the log this store holds (every earlier entry identical), at
    /// a version newer than any this service has seen. The secret store must
    /// already hold the keys the new document names (`import-secrets
    /// --vta-bundle … --force` first): publishing a document naming an
    /// operational key it does not hold would suspend signing. Written where
    /// `bootstrap-did` published the first version. A control plane (or
    /// daemon) queues it to its servers when it next starts; a server serves
    /// it itself. See docs/identity-rotation-runbook.md.
    ///
    /// The service must be STOPPED: a local store is locked while it runs; on
    /// a remote store (Redis, DynamoDB, Firestore, Cosmos DB) stop every
    /// process using it first.
    IdentityImportLog {
        /// The signed DID log (`did.jsonl`), every entry from the first.
        #[arg(long)]
        did_log: PathBuf,
        /// Its witness proofs (`did-witness.json`), when the log names
        /// witnesses.
        #[arg(long)]
        did_witness: Option<PathBuf>,
    },
    IdentityClearWithdrawal(ClearWithdrawalArgs),
    IdentityLiftSuspension(LiftSuspensionArgs),
    IdentityConfirmWithdrawn(ConfirmWithdrawnArgs),
    /// List the DIDs known to accept a Trust Task signed with a proof set, or
    /// forget one.
    ///
    /// A service whose DID lists an ML-DSA key signs its requests to a
    /// `hybrid` peer with both keys once that peer has sent it a proof set
    /// itself. Forget a DID whose service was moved back to a release from
    /// before proof sets, which refuses them; it is learned again from the
    /// next set it sends.
    ///
    /// The service must be STOPPED (the store is exclusively locked).
    IdentityProofSets {
        /// The DID to forget. Any DID of the same log will do.
        #[arg(long, value_name = "DID")]
        forget: Option<String>,
    },
    /// Stop honouring a superseded identity generation immediately.
    ///
    /// The offline kill switch, for a compromised key. Messages still addressed
    /// to that generation's key-agreement key will no longer decrypt.
    ///
    /// The service must be stopped (the store is exclusively locked). For a
    /// LIVE service use the control plane's `identity/retire/0.1` Trust Task
    /// (`send-trust-task`, see docs/sending-trust-tasks.md) or the UI button,
    /// which drops the key from the running process immediately.
    IdentityRetireNow {
        /// Generation id to retire (see `identity-list`).
        #[arg(long)]
        generation: u64,
    },
}

/// List the keys the VTA's last release lacked, or confirm that one is withdrawn.
///
/// The service keeps a key that the VTA's release does not carry for as long as
/// the DID document lists it, and asks the VTA again. If the release is right as
/// it is, because the key was given to another service or removed, confirm that
/// here. The service then destroys the key at its next fetch, for good. Do it
/// only when the VTA's administrator has confirmed it: messages encrypted to
/// that key can no longer be read. If it is the only signing or key-agreement
/// key, the service stops signing or receiving until the VTA gives another.
///
/// The service also refuses this key from then on. If the VTA releases it again
/// later, the service installs nothing from that release until you take the
/// confirmation back with `--undo`.
///
/// The service must be STOPPED: a local (fjall) store is locked while it
/// runs; on a remote store (Redis, DynamoDB, Firestore, Cosmos DB) stop
/// every process using it first.
#[derive(Debug, clap::Args)]
pub struct ConfirmWithdrawnArgs {
    /// The public key (`publicKeyMultibase`) that is withdrawn.
    #[arg(long, value_name = "MULTIKEY")]
    pub key: Option<String>,
    /// Take the confirmation of this public key back: the service uses the key
    /// again when the VTA releases it. A key that was destroyed does not come
    /// back before that.
    #[arg(long, value_name = "MULTIKEY", conflicts_with = "key")]
    pub undo: Option<String>,
    /// Take it back even when the DID's current document cannot be read, with a
    /// warning. If that document marks the key revoked, the service refuses it
    /// again.
    #[arg(long, requires = "undo")]
    pub offline: bool,
}

impl ConfirmWithdrawnArgs {
    /// Run against the service's own store. Local only: it opens the store
    /// directly, and no transport reaches it.
    pub async fn run(&self, store: &StoreConfig, server_did: Option<&str>) -> CliResult {
        // Its security alert must reach a log: subcommands do not set
        // tracing up otherwise.
        super::config::init_tracing(&super::config::LogConfig::default());
        if let Some(key) = &self.undo {
            return super::cli_identity::run_undo_withdrawn(store, server_did, key, self.offline)
                .await;
        }
        super::cli_identity::run_confirm_withdrawn(store, server_did, self.key.as_deref()).await
    }
}

/// List the service's suspended keys, or lift one's suspension.
///
/// A key is suspended when a DID document this service cannot verify (a
/// did:web document has no history and no signature) marks it revoked: every
/// use of it is refused, and it is kept, until you decide. Without `--key`,
/// lists the suspended keys and changes nothing.
///
/// Lift one only after finding that the report was false and correcting the
/// document. Refused while the DID's current document still marks the key
/// revoked, or cannot be read, and for a key revoked on verified evidence.
/// If the report was true, import a new key set instead.
///
/// The service must be STOPPED: a local (fjall) store is locked while it
/// runs; on a remote store (Redis, DynamoDB, Firestore, Cosmos DB) stop
/// every process using it first. The key is used again from the next start.
#[derive(Debug, clap::Args)]
pub struct LiftSuspensionArgs {
    /// The suspended public key (`publicKeyMultibase`) to lift.
    #[arg(long, value_name = "MULTIKEY")]
    pub key: Option<String>,
    /// Lift even when the DID's current document cannot be read (no hosted
    /// log, no resolution), with a warning. If it still marks the key
    /// revoked, the service suspends it again when it reads it.
    #[arg(long, requires = "key")]
    pub offline: bool,
}

impl LiftSuspensionArgs {
    /// Run against the service's own store. Local only: it opens the store
    /// directly, and no transport reaches it.
    pub async fn run(&self, store: &StoreConfig, server_did: Option<&str>) -> CliResult {
        // Its security alert must reach a log: subcommands do not set
        // tracing up otherwise.
        super::config::init_tracing(&super::config::LogConfig::default());
        super::cli_identity::run_lift_suspension(
            store,
            server_did,
            self.key.as_deref(),
            self.offline,
        )
        .await
    }
}

/// Operate as the service's DID again after its VTA withdrew the keys
/// (`vta/contexts/secrets:failedPrecondition`) and then rotated the DID
/// to a fresh key set.
///
/// Import the new key set first (`import-secrets --vta-bundle` or
/// `import-sealed`) and publish the rotated document. Refused for a
/// deactivated DID, and unless the secret store holds no revoked key —
/// the withdrawn keys stay revoked for good — every key it holds is one
/// the current document lists, and its signing and key-agreement keys
/// are the ones that document gives. The runtime key pull never clears
/// it.
///
/// It also recovers from a halt (a context never seen to hold the DID
/// refused its keys): every key the halt refused that the secret store
/// still holds, retired ones included, is destroyed before the record is
/// cleared; a halted key as the new current set is refused, and if the
/// destruction fails nothing is cleared.
///
/// The service must be STOPPED: a local (fjall) store is locked while it
/// runs; on a remote store (Redis, DynamoDB, Firestore, Cosmos DB) stop
/// every process using it first, or a running one keeps operating as
/// withdrawn and may write the record again.
#[derive(Debug, clap::Args)]
pub struct ClearWithdrawalArgs {}

impl ClearWithdrawalArgs {
    /// Run against the service's own store and secret store. Local only: it
    /// opens them directly, and no transport reaches it.
    pub async fn run<C: KeysConfig>(&self, config: &C) -> CliResult {
        // Its security alert must reach a log: subcommands do not set
        // tracing up otherwise.
        super::config::init_tracing(&super::config::LogConfig::default());
        super::cli_identity::run_clear_withdrawal(
            config.store(),
            config.secrets(),
            config.config_path(),
            config.server_did(),
        )
        .await
    }
}

impl IdentityCommand {
    /// Run the command as `service`, against the configuration `load`
    /// returns.
    pub async fn run<C: ServiceConfig>(self, service: Service, load: Loader<'_, C>) -> CliResult {
        self.run_with(service, load, None).await
    }

    /// [`Self::run`], with the store's high-water marks for
    /// `identity-import-log` (a server's or a daemon's; a control plane keeps
    /// none).
    pub async fn run_with<C: ServiceConfig>(
        self,
        service: Service,
        load: Loader<'_, C>,
        history: Option<&dyn super::identity_import_log::OwnLogHistory>,
    ) -> CliResult {
        use super::cli_identity;
        let config = load()?;
        match self {
            Self::IdentityImportLog {
                did_log,
                did_witness,
            } => {
                let targets = super::identity_import_log::ImportTargets {
                    history,
                    // The control plane (alone or in a daemon) tells the
                    // servers; a standalone server serves its own DID.
                    queue_sync: matches!(service, Service::Control | Service::Daemon),
                };
                cli_identity::run_import_log(
                    service.binary(),
                    config.store(),
                    config.secrets(),
                    config.config_path(),
                    config.server_did(),
                    &did_log,
                    did_witness.as_deref(),
                    targets,
                )
                .await
            }
            Self::IdentityList => cli_identity::run_list_generations(config.store()).await,
            Self::IdentityAcceptOlderLog => {
                // Its security alert must reach a log: subcommands do not set
                // tracing up otherwise. The reset is also recorded on the
                // generation, and the next boot reports it.
                super::config::init_tracing(&super::config::LogConfig::default());
                cli_identity::run_accept_older_log(config.store(), config.server_did()).await
            }
            Self::IdentityClearWithdrawal(args) => args.run(&config).await,
            Self::IdentityLiftSuspension(args) => {
                args.run(config.store(), config.server_did()).await
            }
            Self::IdentityConfirmWithdrawn(args) => {
                args.run(config.store(), config.server_did()).await
            }
            Self::IdentityProofSets { forget } => {
                cli_identity::run_proof_sets(config.store(), forget.as_deref()).await
            }
            Self::IdentityRetireNow { generation } => {
                cli_identity::run_retire_generation(
                    config.store(),
                    config.secrets(),
                    config.config_path(),
                    generation,
                )
                .await
            }
            Self::IdentityScidAlias { action } => {
                cli_identity::run_identity_scid_alias(
                    config.store(),
                    config.secrets(),
                    config.config_path(),
                    config.server_did(),
                    &action,
                )
                .await
            }
            Self::IdentityRotateKeys {
                keys,
                ka_key,
                signing_key,
                grace,
            } => rotate_keys(&config, &keys, ka_key, signing_key, grace).await,
        }
    }
}

/// How long a superseded key is kept when a command is given no period. A
/// service that follows its DID document has no `mediator_did` in its config,
/// so whether it has a mediator is read from what it recorded; not known, it
/// is taken to have one, which keeps a key longer.
fn default_grace_secs(
    config: &impl KeysConfig,
    generations: Option<&[super::identity::IdentityGeneration]>,
) -> u64 {
    let current = generations.and_then(|g| g.first());
    let mediator =
        config.mediator_did().is_some() || current.is_none_or(|g| g.mediator_did.is_some());
    config.identity().rotation_grace_secs(mediator)
}

/// `identity-rotate-keys` — rotate the service's own keys, offline.
///
/// Writes the new DID log entry, the new key material (carrying the outgoing key
/// into the retired set in the same write), and the generation records. The
/// service comes back up already holding both key-agreement keys.
async fn rotate_keys<C: ServiceConfig>(
    config: &C,
    keys: &str,
    ka_key: Option<String>,
    signing_key: Option<String>,
    grace: Option<String>,
) -> CliResult {
    use super::identity_rotate::{RotateKeys, rotate_keys};
    use super::secret_store::create_secret_store;
    use super::store::Store;

    let server_did = config
        .server_did()
        .ok_or("server_did is not set — this service has no identity to rotate")?;

    let which = RotateKeys::parse(keys)?;
    let given = match grace.as_deref() {
        Some(s) => Some(
            super::pending_purge::parse_grace_string(s)
                .and_then(|secs| super::hold::check_hold(secs).map(|()| secs))
                .map_err(|e| format!("invalid --grace: {e}"))?,
        ),
        None => None,
    };

    let store = Store::open(config.store()).await?;
    let grace_secs = match given {
        Some(secs) => secs,
        None => {
            let now = super::auth::session::now_epoch();
            let generations = super::key_import::live_generations(&store, now).await;
            default_grace_secs(config, generations.as_deref())
        }
    };
    let secret_store = create_secret_store(config.secrets(), config.config_path())?;

    let report = rotate_keys(
        &store,
        secret_store.as_ref(),
        server_did,
        which,
        ka_key.as_deref(),
        signing_key.as_deref(),
        grace_secs,
    )
    .await?;

    eprintln!();
    eprintln!("  Rotated keys for {}", report.did);

    if report.which != RotateKeys::Signing {
        eprintln!("    key agreement (new) : {}", report.new_ka_kid);
        if grace_secs > 0 {
            eprintln!(
                "    key agreement (old) : {}  — honoured for {}m",
                report.retired_ka_kid,
                grace_secs / 60
            );
        } else {
            eprintln!(
                "    key agreement (old) : {}  — RETIRED IMMEDIATELY, no grace period",
                report.retired_ka_kid
            );
        }
    }

    if report.which != RotateKeys::KeyAgreement {
        eprintln!("    signing       (new) : {}", report.new_signing_kid);
        eprintln!("    signing       (old) : {}", report.retired_signing_kid);
        eprintln!();
        eprintln!("  The old signing key's authority to publish DID updates is REVOKED as of");
        eprintln!("  this log entry — it can no longer sign an update the chain will accept.");
        eprintln!("  There is no grace period for a signing key and there cannot be: peers");
        eprintln!("  holding a cached DID document will reject signatures made with the new");
        eprintln!("  key until they re-resolve.");
    }

    eprintln!();
    eprintln!(
        "    generation {} -> {}",
        report.retired_generation, report.new_generation
    );
    eprintln!("    did.jsonl now has {} entries", report.version_count);
    eprintln!();
    if grace_secs > 0 && report.which != RotateKeys::Signing {
        eprintln!("  Start the service. It will honour BOTH key-agreement keys, so peers");
        eprintln!("  holding a cached DID document can still reach it until the old one expires.");
    } else {
        eprintln!("  Start the service.");
    }
    eprintln!();

    Ok(())
}

// ---------------------------------------------------------------------------
// TSP relationships
// ---------------------------------------------------------------------------

/// The service's TSP relationships. Offline: the service must be stopped.
#[derive(Debug, Subcommand)]
pub enum TspCommand {
    /// List this service's established TSP relationships (offline; stop the
    /// service first).
    ///
    /// Each endpoint keeps its own half of every relationship; the mediator holds
    /// none, so resetting a peer pairing means clearing both ends.
    TspRelationshipList,
    /// Reset our half of a TSP relationship to `None`, so the next send to the
    /// peer re-invites (offline). Keeps the cached peer capability.
    TspRelationshipReset {
        /// The peer's DID (its TSP VID).
        #[arg(long)]
        peer: String,
        /// This service's VID for the pair. Needed only for a half-formed
        /// relationship, which `tsp-relationship-list` cannot show.
        #[arg(long)]
        our: Option<String>,
    },
    /// Delete TSP relationship records outright (offline).
    TspRelationshipDelete {
        /// The peer's DID (its TSP VID).
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        peer: Option<String>,
        /// This service's VID for the pair. Needed only for a half-formed
        /// relationship, which `tsp-relationship-list` cannot show.
        #[arg(long, requires = "peer", conflicts_with = "all")]
        our: Option<String>,
        /// Delete every record, established or half-formed.
        #[arg(long)]
        all: bool,
        /// Confirm `--all`. Without it, only reports what would be deleted.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

impl TspCommand {
    /// Run the command against the configuration `load` returns.
    pub async fn run<C: ServiceConfig>(self, load: Loader<'_, C>) -> CliResult {
        use super::cli_tsp::{Target, run_delete, run_list, run_reset};
        let config = load()?;
        match self {
            Self::TspRelationshipList => run_list(config.store()).await,
            Self::TspRelationshipReset { peer, our } => {
                run_reset(config.store(), Target::Peer { peer, our }).await
            }
            Self::TspRelationshipDelete {
                peer,
                our,
                all,
                yes,
            } => {
                let target = match peer {
                    Some(peer) if !all => Target::Peer { peer, our },
                    _ => Target::All,
                };
                run_delete(config.store(), target, yes).await
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The service's keys
// ---------------------------------------------------------------------------

/// Moving the service's keys in and out of its secret store.
#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Import secrets from a VTA secrets bundle or individual keys
    ImportSecrets {
        /// Base64url-encoded VTA secrets bundle (from `vta create-did-webvh`)
        #[arg(long, group = "source")]
        vta_bundle: Option<String>,
        /// Ed25519 signing key (multibase-encoded)
        #[arg(long, group = "source")]
        signing_key: Option<String>,
        /// X25519 key agreement key (multibase-encoded, required with --signing-key)
        #[arg(long)]
        ka_key: Option<String>,
        /// Ed25519 JWT signing key (multibase-encoded). Without it, a bundle
        /// for the held identity keeps the held JWT key, and anything else
        /// gets a fresh one
        #[arg(long, conflicts_with = "rotate_jwt_key")]
        jwt_key: Option<String>,
        /// Replace the held JWT signing key with a fresh one (signs every
        /// console session out)
        #[arg(long)]
        rotate_jwt_key: bool,
        /// VTA credential bundle (base64url-encoded). Without it, a bundle
        /// for the held identity keeps the held credential
        #[arg(long)]
        vta_credential: Option<String>,
        /// The bundle is for another DID than `server_did`: the service is
        /// taking a new identity (set `server_did` to it first)
        #[arg(long)]
        new_identity: bool,
        /// Overwrite existing (readable) secrets without prompting
        #[arg(long)]
        force: bool,
        /// Replace held secrets that cannot be read (nothing they hold is
        /// kept); without it an unreadable secret store refuses the import
        #[arg(long)]
        discard_unreadable: bool,
        /// Import even when the identity's current DID document cannot be
        /// read (no hosted log, no resolution): only the revocations this
        /// service remembers are checked, with a warning
        #[arg(long)]
        offline: bool,
    },
    /// Export this service's DID + signing/KA keys as an HPKE-sealed
    /// migration bundle.
    ///
    /// Reads the receiver's `bootstrap-request.json` (same shape that
    /// `vta-request` or `setup-offline-prepare` produces), loads the
    /// existing identity from the configured secret store, wraps the keys
    /// as a `DidSecrets` payload, and seals to the receiver's ephemeral
    /// X25519 pubkey. Prints a SHA-256 digest that the receiver MUST verify
    /// out-of-band before opening. The receiver opens it with
    /// `import-sealed`.
    ExportSealed {
        /// Path to the receiver's bootstrap-request.json.
        #[arg(long)]
        request: PathBuf,
        /// Path for the ASCII-armored sealed output.
        #[arg(long, default_value = "sealed-export.txt")]
        out: PathBuf,
        /// Optional file to write the SHA-256 digest to. Always
        /// printed to stderr regardless.
        #[arg(long)]
        digest_out: Option<PathBuf>,
        /// Export even when the service's current DID document cannot be
        /// read (no hosted log, no resolution): only the revocations it
        /// remembers are checked, with a warning.
        #[arg(long)]
        offline: bool,
    },
    /// Open a sealed `DidSecrets` migration bundle and import the
    /// contained keys as this service's identity. Inverse of
    /// `export-sealed` on the sending side.
    ImportSealed {
        /// Path to the ASCII-armored sealed bundle.
        #[arg(long)]
        bundle: PathBuf,
        /// Expected SHA-256 digest of the armored ciphertext (from
        /// the operator, out-of-band).
        #[arg(long)]
        expect_digest: String,
        /// Path to the ephemeral seed the receiver saved when
        /// generating the bootstrap-request.json.
        #[arg(long, default_value = "bootstrap-seed.bin")]
        seed: PathBuf,
        /// Optional Ed25519 public key of the producer (multibase-
        /// encoded): the key `export-sealed` prints as the producer's
        /// signing key (its kid is named there too). When supplied, the
        /// bundle's `DidSigned` assertion is verified against it; omit to
        /// fall back to digest-only trust.
        #[arg(long)]
        producer_pubkey: Option<String>,
        /// Ed25519 JWT signing key (multibase-encoded). Without it, a bundle
        /// for the held identity keeps the held JWT key, and anything else
        /// gets a fresh one.
        #[arg(long, conflicts_with = "rotate_jwt_key")]
        jwt_key: Option<String>,
        /// Replace the held JWT signing key with a fresh one (signs every
        /// console session out).
        #[arg(long)]
        rotate_jwt_key: bool,
        /// The bundle is for another DID than `server_did`: the service is
        /// taking a new identity (set `server_did` to it first).
        #[arg(long)]
        new_identity: bool,
        /// Overwrite existing (readable) secrets without prompting.
        #[arg(long)]
        force: bool,
        /// Replace held secrets that cannot be read (nothing they hold is
        /// kept); without it an unreadable secret store refuses the import.
        #[arg(long)]
        discard_unreadable: bool,
        /// Import even when the identity's current DID document cannot be
        /// read (no hosted log, no resolution): only the revocations this
        /// service remembers are checked, with a warning.
        #[arg(long)]
        offline: bool,
    },
}

impl KeysCommand {
    /// Run the command against the configuration `load` returns.
    pub async fn run<C: KeysConfig>(self, service: Service, load: Loader<'_, C>) -> CliResult {
        let config = load()?;
        match self {
            Self::ImportSecrets {
                vta_bundle,
                signing_key,
                ka_key,
                jwt_key,
                rotate_jwt_key,
                vta_credential,
                new_identity,
                force,
                discard_unreadable,
                offline,
            } => {
                let flags = super::key_import::ImportFlags {
                    jwt_key,
                    rotate_jwt_key,
                    vta_credential,
                    new_identity,
                    discard_unreadable,
                    offline,
                };
                import_secrets(&config, vta_bundle, signing_key, ka_key, flags, force).await
            }
            Self::ExportSealed {
                request,
                out,
                digest_out,
                offline,
            } => {
                export_sealed(
                    &config,
                    service,
                    &request,
                    &out,
                    digest_out.as_deref(),
                    offline,
                )
                .await
            }
            Self::ImportSealed {
                bundle,
                expect_digest,
                seed,
                producer_pubkey,
                jwt_key,
                rotate_jwt_key,
                new_identity,
                force,
                discard_unreadable,
                offline,
            } => {
                let flags = super::key_import::ImportFlags {
                    jwt_key,
                    rotate_jwt_key,
                    vta_credential: None,
                    new_identity,
                    discard_unreadable,
                    offline,
                };
                import_sealed(
                    &config,
                    &bundle,
                    &expect_digest,
                    &seed,
                    producer_pubkey.as_deref(),
                    flags,
                    force,
                )
                .await
            }
        }
    }
}

/// Install a VTA secrets bundle through the one install path
/// ([`super::key_import::install_bundle`]): the identity's current DID
/// document (from this service's hosted log, else resolved), then the
/// store's revocations and hosted log, the plan, and the write — the same
/// path the runtime pull takes. Says what it stored.
async fn install_bundle_cli<C: KeysConfig>(
    config: &C,
    secret_store: &dyn super::secret_store::SecretStore,
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    existing: Option<&super::secret_store::ServerSecrets>,
    flags: &super::key_import::ImportFlags,
) -> CliResult {
    let did = bundle.did.as_str();
    let document = current_document(config, did, flags.offline).await?;
    if document.is_none() {
        eprintln!(
            "  Could not resolve {did} — taking the bundle's lead keys; the service checks \
             them against its DID document at start"
        );
    }
    let store = super::store::Store::open(config.store())
        .await
        .map_err(|e| format!("the store cannot be opened: {e}"))?;
    let now = super::auth::session::now_epoch();
    let generations = super::key_import::live_generations(&store, now).await;
    let target = super::key_import::InstallTarget {
        document: document.as_ref(),
        server_did: config.server_did(),
        now,
        retain_secs: default_grace_secs(config, generations.as_deref()),
    };
    let plan =
        super::key_import::install_bundle(&store, secret_store, bundle, target, existing, flags)
            .await?;
    report_import_plan(&plan);
    hint_clear_withdrawal(&store, did).await;
    Ok(())
}

/// Everything this service knows revoked for the identity `did` whose keys
/// are imported or exported
/// ([`super::revocation::RevokedSet::load_for_import`]): what it remembers,
/// what `document` (`did`'s current DID document, when read) states, what
/// every entry of `did`'s hosted log states, and, when the configured
/// `server_did` names another DID, what that one's states too. A hosted log
/// that does not validate is an error, as is a remembered set that cannot
/// be read. Without a `did` (no `server_did`, a pair import), only the
/// remembered set.
async fn read_revoked_seen<C: KeysConfig>(
    config: &C,
    did: Option<&str>,
    document: Option<&serde_json::Value>,
    offline: bool,
) -> Result<super::revocation::RevokedSet, String> {
    use super::revocation::RevokedSet;
    let store = super::store::Store::open(config.store())
        .await
        .map_err(|e| format!("the store cannot be opened: {e}"))?;
    match did {
        Some(did) => {
            RevokedSet::load_for_import(&store, did, document, config.server_did(), offline).await
        }
        None => RevokedSet::load_for(&store, None, None).await,
    }
    .map_err(|e| e.to_string())
}

/// The secrets held now. Unreadable ones refuse the import, unless
/// `--discard-unreadable` says to replace them anyway (then nothing they
/// held is carried over). `--force` alone only overwrites readable secrets.
async fn read_existing_secrets(
    secret_store: &dyn super::secret_store::SecretStore,
    discard_unreadable: bool,
) -> Result<Option<super::secret_store::ServerSecrets>, Box<dyn std::error::Error>> {
    match secret_store.get().await {
        Ok(existing) => Ok(existing),
        Err(e) if discard_unreadable => {
            eprintln!(
                "  WARNING: the held secrets cannot be read ({e}); --discard-unreadable replaces \
                 them, and nothing they hold (retired keys, JWT key, VTA credential) is kept."
            );
            Ok(None)
        }
        Err(e) => Err(format!(
            "the held secrets cannot be read: {e}. Nothing was written. If they are lost for \
             good, run again with --discard-unreadable to replace them"
        )
        .into()),
    }
}

/// After an offline import into a store that records the identity's keys
/// as withdrawn: name the command that clears the record (never cleared
/// here).
async fn hint_clear_withdrawal(store: &super::store::Store, did: &str) {
    if super::key_pull::withdrawal_recorded(store, did)
        .await
        .unwrap_or(true)
    {
        eprintln!(
            "  This service's keys are recorded as withdrawn by its VTA, so it will not operate \
             as {did} yet. Once the rotated document is published, run \
             `identity-clear-withdrawal`."
        );
        eprintln!();
    }
}

/// Say what an import stored.
fn report_import_plan(plan: &super::key_import::ImportPlan) {
    for note in &plan.notes {
        eprintln!("  {note}");
    }
    for key in plan.secrets.operating_keys.iter() {
        eprintln!("    {:?} {:?}  {}", key.role, key.key_type, key.kid);
    }
}

async fn import_secrets<C: KeysConfig>(
    config: &C,
    vta_bundle: Option<String>,
    signing_key: Option<String>,
    ka_key: Option<String>,
    flags: super::key_import::ImportFlags,
    force: bool,
) -> CliResult {
    use super::key_import::{live_generations, plan_pair_import};
    use super::secret_store::{create_secret_store, is_plaintext_backend};
    use vta_sdk::did_secrets::DidSecretsBundle;

    let secret_store = create_secret_store(config.secrets(), config.config_path())?;
    let existing = read_existing_secrets(secret_store.as_ref(), flags.discard_unreadable).await?;

    if !force && existing.is_some() {
        return Err("secrets already exist — use --force to overwrite".into());
    }

    if let Some(ref bundle_str) = vta_bundle {
        // vta-sdk 0.5 dropped DidSecretsBundle::decode — operators still
        // paste a base64url blob, so deserialize inline:
        // base64url → JSON → bundle.
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
        let bundle_json = zeroize::Zeroizing::new(
            BASE64
                .decode(bundle_str.as_bytes())
                .map_err(|e| format!("failed to decode VTA secrets bundle base64: {e}"))?,
        );
        let bundle: DidSecretsBundle = serde_json::from_slice(&bundle_json)
            .map_err(|e| format!("failed to decode VTA secrets bundle: {e}"))?;
        eprintln!("  VTA bundle decoded for DID: {}", bundle.did);
        eprintln!("  Found {} secret(s)", bundle.secrets.len());
        install_bundle_cli(
            config,
            secret_store.as_ref(),
            &bundle,
            existing.as_ref(),
            &flags,
        )
        .await?;
    } else if let Some(signing) = signing_key {
        let ka = ka_key.ok_or("--ka-key is required when using --signing-key")?;
        let document = match config.server_did() {
            Some(did) => current_document(config, did, flags.offline).await?,
            None => None,
        };
        let revoked = read_revoked_seen(
            config,
            config.server_did(),
            document.as_ref(),
            flags.offline,
        )
        .await
        .map_err(|e| {
            format!(
                "the revoked keys this service has seen cannot be read ({e}). Nothing \
                     was written: an import could otherwise store a key revoked before"
            )
        })?;
        let now = super::auth::session::now_epoch();
        // Read as the revocations above were; unread, the entries carried
        // over get the whole grace period.
        let generations = match super::store::Store::open(config.store()).await {
            Ok(store) => live_generations(&store, now).await,
            Err(_) => None,
        };
        let plan = plan_pair_import(
            signing,
            ka,
            existing.as_ref(),
            &flags,
            &revoked,
            generations.as_deref(),
            now,
            default_grace_secs(config, generations.as_deref()),
        )?;
        secret_store.set(&plan.secrets).await?;
        report_import_plan(&plan);
        if let Some(did) = config.server_did()
            && let Ok(store) = super::store::Store::open(config.store()).await
        {
            hint_clear_withdrawal(&store, did).await;
        }
    } else {
        return Err("provide either --vta-bundle or --signing-key + --ka-key".into());
    }

    eprintln!();
    eprintln!("  Secrets imported successfully!");
    eprintln!();
    if is_plaintext_backend(config.secrets()) {
        eprintln!("  WARNING: secrets stored in plaintext — not for production use.");
        eprintln!();
    }

    Ok(())
}

async fn export_sealed<C: KeysConfig>(
    config: &C,
    service: Service,
    request: &Path,
    out: &Path,
    digest_out: Option<&Path>,
    offline: bool,
) -> CliResult {
    use super::secret_store::create_secret_store;
    use super::vta_setup::{ExportAssertionMode, export_sealed_did_secrets};

    let producer_did = config
        .server_did()
        .ok_or("server_did not set in config — run setup first")?
        .to_string();

    // Load the existing signing + KA keys from the configured secret store.
    let secret_store = create_secret_store(config.secrets(), config.config_path())?;
    let secrets = secret_store
        .get()
        .await?
        .ok_or("no secrets found — run setup or import-secrets first")?;

    // The kids the service's current DID document gives its keys: from its
    // own hosted log when this store holds it, else resolved. Without a
    // document, the conventional `#key-0` / `#key-1` of a webvh identity
    // minted here, said out loud.
    let document = current_document(config, &producer_did, offline).await?;
    let kids = document
        .as_ref()
        .and_then(|d| super::identity::kids_from_document(&producer_did, d));
    let (signing_kid, ka_kid) = match kids {
        Some(k) => (k.signing_kid, k.ka_kid),
        None => {
            eprintln!(
                "  Could not read {producer_did}'s DID document — naming its keys #key-0 / #key-1"
            );
            (
                format!("{producer_did}#key-0"),
                format!("{producer_did}#key-1"),
            )
        }
    };
    // A revoked key is never exported, nor signs the producer assertion.
    let revoked = read_revoked_seen(config, Some(&producer_did), document.as_ref(), offline)
        .await
        .map_err(|e| {
            format!(
                "the revoked keys this service has seen cannot be read ({e}); nothing was \
                 exported"
            )
        })?;
    let signing_key = secrets.signing_key_for(&signing_kid).to_string();
    super::revocation::refuse_private_if_revoked("signing key", &signing_key, &revoked)?;
    let bundle = exportable_bundle(&producer_did, &secrets, &signing_kid, &ka_kid, &revoked)?;

    let info = export_sealed_did_secrets(
        request,
        out,
        &producer_did,
        bundle,
        ExportAssertionMode::DidSigned {
            signing_key_multibase: signing_key.clone(),
            verification_method: signing_kid.clone(),
        },
        &revoked,
    )
    .await?;

    if let Some(digest_path) = digest_out {
        if let Some(parent) = digest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(digest_path, format!("{}\n", info.digest))?;
    }

    // The Ed25519 public-key multibase, for the operator to share with the
    // receiver (for DidSigned verification).
    let producer_pub =
        affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(&signing_key, None)?
            .get_public_keymultibase()?;

    eprintln!();
    eprintln!("  Sealed export ready.");
    eprintln!();
    eprintln!("  Out:            {}", info.out_path.display());
    eprintln!("  Recipient DID:  {}", info.recipient_did);
    eprintln!("  Bundle id:      {}", info.bundle_id_hex);
    eprintln!();
    eprintln!("  SHA-256 digest (send OOB to receiver):");
    eprintln!("    {}", info.digest);
    if let Some(p) = digest_out {
        eprintln!("  Digest also written to {}", p.display());
    }
    eprintln!();
    eprintln!("  Producer assertion mode: DidSigned. The bundle is signed by");
    eprintln!(
        "  this {}'s Ed25519 key {signing_kid}. Receivers who pin the",
        service.noun()
    );
    eprintln!("  producer pubkey via --producer-pubkey get cryptographic");
    eprintln!("  verification; without it the OOB digest stays the only anchor.");
    eprintln!();
    eprintln!("  Producer pubkey (share with receiver — matches {signing_kid}):");
    eprintln!("    {producer_pub}");
    eprintln!();
    eprintln!("  Next steps on the receiver:");
    eprintln!(
        "    {} import-sealed --bundle {} \\\n      --expect-digest {} \\\n      --producer-pubkey {producer_pub}",
        service.binary(),
        info.out_path.display(),
        info.digest
    );
    eprintln!();

    Ok(())
}

/// The service's keys as a [`vta_sdk::did_secrets::DidSecretsBundle`] for
/// `export-sealed`: the signing and key-agreement keys under the kids its
/// DID document gives them, then every other key it holds
/// ([`super::secret_store::ServerSecrets::operating_keys`], post-quantum ones
/// included) under its own kid. The signing key leads, as a VTA-built bundle
/// does, so an importer without the document picks it.
///
/// A key in `revoked` is never exported: a revoked signing or key-agreement
/// key refuses the export, a revoked other key is left out.
pub fn exportable_bundle(
    did: &str,
    secrets: &super::secret_store::ServerSecrets,
    signing_kid: &str,
    ka_kid: &str,
    revoked: &super::revocation::RevokedSet,
) -> Result<vta_sdk::did_secrets::DidSecretsBundle, super::error::AppError> {
    use super::revocation::refuse_private_if_revoked;
    refuse_private_if_revoked("signing key", secrets.signing_key_for(signing_kid), revoked)?;
    refuse_private_if_revoked(
        "key-agreement key",
        secrets.key_agreement_key_for(ka_kid),
        revoked,
    )?;
    use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
    use vta_sdk::keys::KeyType;
    let mut entries = vec![
        SecretEntry {
            key_id: signing_kid.to_string(),
            key_type: KeyType::Ed25519,
            private_key_multibase: secrets.signing_key_for(signing_kid).to_string(),
        },
        SecretEntry {
            key_id: ka_kid.to_string(),
            key_type: KeyType::X25519,
            private_key_multibase: secrets.key_agreement_key_for(ka_kid).to_string(),
        },
    ];
    for key in &secrets.operating_keys {
        if entries.iter().any(|e| e.key_id == key.kid)
            || key.to_secret().is_ok_and(|s| revoked.contains_secret(&s))
        {
            continue;
        }
        entries.push(SecretEntry {
            key_id: key.kid.clone(),
            key_type: key.key_type.clone(),
            private_key_multibase: key.private.clone(),
        });
    }
    Ok(DidSecretsBundle {
        did: did.to_string(),
        secrets: entries,
    })
}

async fn import_sealed<C: KeysConfig>(
    config: &C,
    bundle: &Path,
    expect_digest: &str,
    seed: &Path,
    producer_pubkey: Option<&str>,
    flags: super::key_import::ImportFlags,
    force: bool,
) -> CliResult {
    use super::secret_store::create_secret_store;
    use super::vta_setup::open_sealed_did_secrets;

    let secret_store = create_secret_store(config.secrets(), config.config_path())?;
    let existing = read_existing_secrets(secret_store.as_ref(), flags.discard_unreadable).await?;

    if !force && existing.is_some() {
        return Err("secrets already exist — use --force to overwrite".into());
    }

    // The optional producer pubkey (multibase-encoded Ed25519 public) for
    // DidSigned verification. None falls back to digest-only trust (accepts
    // any assertion variant, unverified).
    let expected_pubkey_bytes = producer_pubkey
        .map(decode_ed25519_pubkey_multibase)
        .transpose()?;

    let armor =
        std::fs::read_to_string(bundle).map_err(|e| format!("read {}: {e}", bundle.display()))?;
    let result =
        open_sealed_did_secrets(&armor, expect_digest, seed, expected_pubkey_bytes.as_ref())?;

    // By role and kid against the identity's DID document, through the same
    // install path `import-secrets --vta-bundle` and the runtime pull take.
    install_bundle_cli(
        config,
        secret_store.as_ref(),
        &result.bundle,
        existing.as_ref(),
        &flags,
    )
    .await?;

    eprintln!();
    eprintln!("  Sealed bundle opened and imported.");
    eprintln!();
    eprintln!("  DID:            {}", result.did);
    if result.assertion_verified {
        eprintln!(
            "  Producer DID:   {} (DidSigned — signature verified)",
            result.producer_did
        );
    } else {
        eprintln!(
            "  Producer DID:   {} (informational — no producer pubkey supplied)",
            result.producer_did
        );
    }
    eprintln!();
    eprintln!(
        "  Note: update server_did in config.toml to {} if not already set.",
        result.did
    );
    eprintln!();

    Ok(())
}

/// Decode a multibase-encoded Ed25519 public key into the raw 32-byte
/// array. Accepts both the bare-key form (32 bytes after multibase
/// decode) and the multicodec-prefixed form (34 bytes, leading
/// 0xED 0x01).
pub fn decode_ed25519_pubkey_multibase(mb: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let (_, raw) =
        multibase::decode(mb).map_err(|e| format!("invalid producer pubkey multibase: {e}"))?;
    let pk_bytes: &[u8] = if raw.len() == 34 && raw[0] == 0xed && raw[1] == 0x01 {
        &raw[2..]
    } else {
        &raw[..]
    };
    pk_bytes
        .try_into()
        .map_err(|_| "producer pubkey is not a 32-byte Ed25519 key".into())
}

// ---------------------------------------------------------------------------
// Air-gapped VTA provisioning
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The configuration file
// ---------------------------------------------------------------------------

/// The configuration file itself.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Comment retired settings out of the config file.
    ///
    /// Every setting this version no longer reads and can safely drop is
    /// commented out in place, under a dated line naming the version and the
    /// reason; the rest of the file is kept byte for byte, the file is
    /// replaced atomically with its permissions, and the original is kept
    /// beside it as `<file>.bak-<date>` (not when a removed line held a
    /// secret). A service does the same at startup when it can write the
    /// file. Settings that cannot be dropped safely are listed with the fix,
    /// and the command exits non-zero. Works offline, without loading the
    /// configuration.
    ConfigMigrate {
        /// Show what would change without writing.
        #[arg(long)]
        dry_run: bool,
    },
}

impl ConfigCommand {
    /// Run against the config file at `path`, with the binary's `registry`.
    pub fn run(
        self,
        service: Service,
        path: &Path,
        registry: super::config::retired::Registry,
    ) -> CliResult {
        use super::config::retired::{Stamp, migrate_file, today};
        let Self::ConfigMigrate { dry_run } = self;
        let date = today();
        let stamp = Stamp {
            date: &date,
            service: service.binary(),
            version: env!("CARGO_PKG_VERSION"),
        };
        let m = migrate_file(path, registry, &stamp, dry_run)?;
        let file = path.display();
        for (s, line) in &m.commented {
            let verb = if dry_run {
                "would comment out"
            } else {
                "commented out"
            };
            println!("{file}:{line}: {verb} {} ({})", s.display(), s.reason);
        }
        if let Some(w) = &m.written {
            match &w.backup {
                Some(b) => println!(
                    "wrote {}; the original is at {}",
                    w.path.display(),
                    b.display()
                ),
                None => println!(
                    "wrote {}; no copy of the original kept (a removed line held a secret)",
                    w.path.display()
                ),
            }
        }
        for (s, line, why) in &m.left {
            let at = line.map(|l| format!(":{l}")).unwrap_or_default();
            println!("{file}{at}: left {} ({why}): {}", s.display(), s.guidance);
        }
        for s in &m.refused {
            println!(
                "{file}: {} must be changed by hand: {}",
                s.display(),
                s.guidance
            );
        }
        if m.commented.is_empty() && m.left.is_empty() && m.refused.is_empty() {
            println!("{file}: no retired settings");
        }
        if !m.refused.is_empty() {
            return Err(format!(
                "{file} still holds {} setting(s) this version refuses",
                m.refused.len()
            )
            .into());
        }
        Ok(())
    }
}

/// The primitives of air-gapped VTA provisioning. Neither reads the
/// service's configuration.
#[derive(Debug, Subcommand)]
pub enum VtaCommand {
    /// Write an offline VTA bootstrap request (for air-gapped VTAs).
    ///
    /// Generates an ephemeral Ed25519 keypair and writes a JSON request
    /// the operator ferries to the VTA admin. Keep the companion seed
    /// file safe — it's needed to open the sealed response.
    VtaRequest {
        /// Path for the bootstrap-request.json file.
        #[arg(long, default_value = "bootstrap-request.json")]
        out: PathBuf,
        /// Path for the ephemeral seed (keep this secret; chmod 0600 on Unix).
        #[arg(long, default_value = "bootstrap-seed.bin")]
        seed: PathBuf,
        /// Operator-visible label identifying this request. Defaults to the
        /// binary's name.
        #[arg(long)]
        label: Option<String>,
        /// Public URL where this service serves its DID (e.g.
        /// `https://server1.example.com`). It names where the VTA publishes
        /// the DID's log and, through its path, the DID path. With
        /// `--mediator-did` the DID advertises only its messaging transports
        /// (`TSPTransport` / `DIDCommMessaging`), not this URL; only an
        /// HTTP-only DID (no mediator) carries a `WebVHHosting` service here.
        #[arg(long, visible_alias = "did-hosting-url")]
        public_url: String,
        /// VTA context the integration will live in. Embedded as
        /// `contextHint` in the request so the VTA admin can run
        /// `vta bootstrap provision-integration` without `--context`.
        #[arg(long, default_value = "did-hosting")]
        context: String,
        /// DIDComm mediator DID to advertise on this service's DID. When set,
        /// the rendered DID exposes a `TSPTransport` and/or `DIDCommMessaging`
        /// service at this mediator (per `--transport`), so peers can reach
        /// the service over messaging without out-of-band config — matching
        /// the interactive setup. Omit for an HTTP-only DID.
        #[arg(long)]
        mediator_did: Option<String>,
        /// Which messaging transport(s) to advertise at `--mediator-did`:
        /// `both`, `tsp`, or `didcomm`. Ignored when no mediator is given.
        #[arg(long, default_value = "both")]
        transport: String,
    },
    /// Open a sealed VTA bootstrap response (primitive — prefer
    /// `setup-offline-complete` for a full wizard-driven finish).
    ///
    /// Reads the armored bundle the operator ferried back, verifies the
    /// out-of-band digest, opens the HPKE sealed payload with the
    /// ephemeral seed, and emits the DID document + signed DID log, and the
    /// minted keys for `import-secrets` (or `setup`).
    VtaOpen {
        /// Path to the ASCII-armored sealed bundle.
        #[arg(long)]
        bundle: PathBuf,
        /// Expected SHA-256 digest of the armored ciphertext (from the
        /// operator, out-of-band).
        #[arg(long)]
        expect_digest: String,
        /// Path to the ephemeral seed saved by `vta-request`.
        #[arg(long, default_value = "bootstrap-seed.bin")]
        seed: PathBuf,
        /// Where to write the rendered DID document as JSON. Defaults to
        /// `<service>-did.json` (`server`, `control` or `daemon`).
        #[arg(long)]
        did_doc_out: Option<PathBuf>,
        /// Where to write the signed DID log (JSONL). Omitted when the
        /// template didn't emit a WebvhLog output. Defaults to
        /// `<service>-did.jsonl`.
        #[arg(long)]
        did_log_out: Option<PathBuf>,
        /// Where to save the minted private signing + KA key pair plus
        /// VTA trust material (authorization VC, pinned VTA DID) as JSON.
        /// Defaults to `<service>-secrets.json`.
        #[arg(long)]
        secrets_out: Option<PathBuf>,
    },
}

impl VtaCommand {
    /// Run the command as `service`.
    pub async fn run(self, service: Service) -> CliResult {
        use super::vta_setup::{
            WebvhDidShape, build_webvh_provision_ask, run_offline_open_cli, run_offline_request_cli,
        };
        match self {
            Self::VtaRequest {
                out,
                seed,
                label,
                public_url,
                context,
                mediator_did,
                transport,
            } => {
                // `public_url` may carry the DID path; split it back out so
                // the shared builder folds it identically to the wizard. The
                // DID advertises its messaging transport(s) when
                // `--mediator-did` is given, and stays HTTP-only otherwise.
                let transport = super::config::TransportSelection::parse(&transport)?;
                let (origin, did_path) =
                    super::setup_recipe::split_origin_and_did_path(&public_url);
                let shape = WebvhDidShape::Hosted {
                    origin: &origin,
                    did_path: &did_path,
                    mediator_did: mediator_did.as_deref(),
                    transport,
                    remote: None,
                };
                let label = label.unwrap_or_else(|| service.binary().to_string());
                let ask = build_webvh_provision_ask(&context, &shape, Some(&label));
                run_offline_request_cli(&out, &seed, service.binary(), &ask).await
            }
            Self::VtaOpen {
                bundle,
                expect_digest,
                seed,
                did_doc_out,
                did_log_out,
                secrets_out,
            } => {
                let prefix = service.artifact_prefix();
                let or = |p: Option<PathBuf>, suffix: &str| {
                    p.unwrap_or_else(|| PathBuf::from(format!("{prefix}-{suffix}")))
                };
                run_offline_open_cli(
                    &bundle,
                    &expect_digest,
                    &seed,
                    &or(did_doc_out, "did.json"),
                    &or(did_log_out, "did.jsonl"),
                    &or(secrets_out, "secrets.json"),
                    service.open_next_step(),
                )
            }
        }
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;

/// [`resolve_bundle_document`] for a door that checks revocations against
/// it. `None` only when this store hosts `did`'s log (which
/// [`super::revocation::RevokedSet::load_for`] then reads, and refuses if it
/// does not validate) or when `offline` accepts the remembered revocations
/// alone ([`super::revocation::require_resolved`]); otherwise a document that
/// cannot be read refuses.
async fn current_document<C: KeysConfig>(
    config: &C,
    did: &str,
    offline: bool,
) -> Result<Option<serde_json::Value>, String> {
    let why = match resolve_bundle_document(config, did).await {
        Ok(document) => return Ok(Some(document)),
        Err(why) => why,
    };
    let store = super::store::Store::open(config.store())
        .await
        .map_err(|e| format!("the store cannot be opened: {e}"))?;
    if !super::revocation::hosts_log(&store, did)
        .await
        .map_err(|e| e.to_string())?
    {
        super::revocation::require_resolved(did, &why, offline).map_err(|e| e.to_string())?;
    }
    Ok(None)
}

/// The current DID document of `did`: from this service's own hosted log
/// when it hosts `did` (so the role-based pick works offline, and first), else
/// resolved within a few seconds. The error says why the network resolve
/// failed.
async fn resolve_bundle_document<C: KeysConfig>(
    config: &C,
    did: &str,
) -> Result<serde_json::Value, String> {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| format!("no DID resolver: {e}"))?;
    // The store is locked while the service runs; then only the network is
    // asked, and the service checks the imported key against its log at start.
    if let Ok(store) = super::store::Store::open(config.store()).await
        && let Ok(Some(document)) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::identity::own_document(&store, did, &client),
        )
        .await
    {
        return Ok(document);
    }
    let resolved = tokio::time::timeout(std::time::Duration::from_secs(10), client.resolve(did))
        .await
        .map_err(|_| "it did not resolve within 10 s".to_string())?
        .map_err(|e| format!("it did not resolve: {e}"))?;
    serde_json::to_value(&resolved.doc).map_err(|e| format!("its DID document: {e}"))
}
