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
//! - A function is its signature and its brace-matched body, and each is
//!   its own door: an exemption names a signature fragment and a count, so
//!   a new function of the same name is decided on its own.
//! - It is a door when it names one of [`TOUCHES`], or opens a secret store
//!   and reads its blob ([`touches`]); it is routed when it makes a call
//!   into the module that consults what is known revoked ([`routed`]): a
//!   `revocation::…(` or `RevokedSet::…(` call to an item in
//!   [`CONSULTING`] (one that loads a set, or refuses or purges by one), an
//!   `enforce_revocations…(` call, a `refuse_*if_revoked(` call, or a
//!   `RevokedSet` query (`.contains_secret(`, `.contains_private(`). A bare
//!   name, a `use`, a type in a signature, an empty set or a helper that
//!   consults no set (`hosts_log`, `require_resolved`, `canonical`) does not
//!   count.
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
    "pq_signing_keys(",
    // A bundle's key, and an operating key's private half.
    "private_key_multibase",
    ".private",
];

/// Whether a function (its [`compact`]ed text) reads a held key: it names
/// one of [`TOUCHES`], or opens a secret store and reads its blob whatever
/// it calls the handle (`create_secret_store(..)` then a bare `.get()`).
fn touches(text: &str) -> bool {
    TOUCHES.iter().any(|t| has_token(text, t))
        || (has_token(text, "create_secret_store(") && text.contains(".get()"))
}

/// The module's own source: the owner of revocation, not a door.
const OWNER: &str = "did-hosting-common/src/server/revocation.rs";

/// An exempt door: `(path::function, signature fragment, how many functions
/// of that name and fragment it covers, why it need not route)`. The
/// fragment and the count are what keep an exemption from covering a new
/// function that happens to share the name: it is a new door, decided on
/// its own.
type Exemption = (&'static str, &'static str, usize, &'static str);

/// Doors that need not route, and why. Every reason is about what the
/// function does with key material, and is checked by
/// [`every_exemption_is_still_an_unrouted_door`] to still apply to exactly
/// the functions it counts.
const EXEMPT: &[Exemption] = &[
    // -- the secret store itself: plumbing, never a use of a key -------------
    (
        "did-hosting-common/src/server/secret_store/mod.rs::get",
        "fn get(&self)->BoxFuture<'_,Result<Option<ServerSecrets>",
        2,
        "the trait's read and an in-module backend's: returned to a caller listed here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::set",
        "fn set(&self,secrets:&ServerSecrets)",
        2,
        "the trait's write and an in-module backend's",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::fmt",
        "fn fmt(&self,f:&mut std::fmt::Formatter<'_>)",
        2,
        "redacting Debug (the blob, an operating key): prints no key",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::signing_key_for",
        "fn signing_key_for(&self,kid:&str)->&str",
        1,
        "a lookup; every caller that uses the key it returns is a door here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::key_agreement_key_for",
        "fn key_agreement_key_for(&self,kid:&str)->&str",
        1,
        "a lookup; every caller that uses the key it returns is a door here",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::to_secret",
        "fn to_secret(&self)->Result<",
        1,
        "an operating key's decoder; every caller that loads what it returns is a door here \
         (secrets_for and extra_ka_keys filter by the RevokedSet)",
    ),
    (
        "did-hosting-common/src/server/secret_store/mod.rs::create_secret_store",
        "fn create_secret_store(secrets:&SecretsConfig",
        1,
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-common/src/server/key_pull_loop.rs::open_secret_store",
        "fn open_secret_store(&self)->Result<Box<dyn SecretStore>,AppError>",
        1,
        "constructs the backend the key pull installs into; reads no key",
    ),
    (
        "did-hosting-common/src/server/key_pull_loop.rs::secret_store_of",
        "fn secret_store_of<H:KeyPullHost>(host:&H)",
        1,
        "opens the backend through open_secret_store and logs a failure; reads no key",
    ),
    (
        "did-hosting-common/src/server/key_pull_loop.rs::context",
        "fn context<'a,H:KeyPullHost>(host:&'a H",
        1,
        "hands the opened backend on to the key pull; reads no key",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::held_keys",
        "fn held_keys(change:&OpenChange",
        1,
        "looks up the held keys of a key change; answer proves none that is in the \
         RevokedSet it loads",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::done",
        "fn done(&self,ctx:&PullContext<'_>,change:&OpenChange",
        1,
        "compares ids: which keys the identity runs on, and which are still beside them",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::known_keys",
        "fn known_keys(identity:&ServiceIdentity,held:Option<&ServerSecrets>",
        1,
        "reads the public halves, to name the keys to destroy; gives no private key out",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::keys_under",
        "fn keys_under(identity:&ServiceIdentity,held:Option<&ServerSecrets>,kid:&str",
        1,
        "the public halves known_keys gives, those under one id",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::unnamed_keys",
        "fn unnamed_keys(identity:&ServiceIdentity,held:&ServerSecrets",
        1,
        "names the public halves under no known id, which hold back an answer",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::follow",
        "fn follow(&self,ctx:&PullContext<'_>,now:u64)",
        1,
        "asks whether the new keys are held and loaded, and hands them to answer, which \
         loads the RevokedSet before it uses one",
    ),
    (
        "did-hosting-control/src/identity_rotation.rs::open_secret_store",
        "fn open_secret_store(&self)->Result<Box<dyn SecretStore>,AppError>",
        1,
        "constructs the backend the key pull installs into; reads no key",
    ),
    (
        "did-hosting-server/src/identity_rotation.rs::open_secret_store",
        "fn open_secret_store(&self)->Result<Box<dyn SecretStore>,AppError>",
        1,
        "constructs the backend the key pull installs into; reads no key",
    ),
    (
        "webvh-watcher/src/identity_rotation.rs::open_secret_store",
        "fn open_secret_store(&self)->Result<Box<dyn SecretStore>,AppError>",
        1,
        "constructs the backend the key pull installs into; reads no key",
    ),
    (
        "webvh-witness/src/identity_rotation.rs::open_secret_store",
        "fn open_secret_store(&self)->Result<Box<dyn SecretStore>,AppError>",
        1,
        "constructs the backend the key pull installs into; reads no key",
    ),
    (
        "did-hosting-control/src/secret_store/mod.rs::create_secret_store",
        "fn create_secret_store(config:&AppConfig)",
        1,
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-server/src/secret_store/mod.rs::create_secret_store",
        "fn create_secret_store(config:&AppConfig)",
        1,
        "constructs a backend; reads no key",
    ),
    (
        "webvh-watcher/src/secret_store.rs::create_secret_store",
        "fn create_secret_store(config:&AppConfig)",
        1,
        "constructs a backend; reads no key",
    ),
    (
        "webvh-witness/src/secret_store/mod.rs::create_secret_store",
        "fn create_secret_store(config:&AppConfig)",
        1,
        "constructs a backend; reads no key",
    ),
    (
        "did-hosting-common/src/server/vta_setup/export.rs::fmt",
        "fn fmt(&self,f:&mut std::fmt::Formatter<'_>)",
        1,
        "redacting Debug: prints no key",
    ),
    (
        "did-hosting-common/src/server/health.rs::check_secrets",
        "fn check_secrets(report:&mut HealthReport",
        1,
        "the `health` CLI: reads the blob for report_held_keys",
    ),
    (
        "did-hosting-common/src/server/health.rs::report_held_keys",
        "fn report_held_keys(report:&mut HealthReport",
        1,
        "reports which key fields are empty; uses no key",
    ),
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::inspect_existing",
        "fn inspect_existing(secrets_config:&SecretsConfig",
        1,
        "setup's reprovision scan: whether a blob exists; uses no key",
    ),
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::check_before_completing",
        "fn check_before_completing(secrets_config:&SecretsConfig",
        1,
        "offline setup: whether the stored key is the bundle's; uses no key",
    ),
    (
        "did-hosting-common/src/server/cli_trust_task.rs::load_signer",
        "fn load_signer(path:&Path,resolver:&DIDCacheClient",
        1,
        "signs with the operator's own key read from the --key file, never a key of \
         the service's DID",
    ),
    // -- boot: the blob goes to load_identity, which loads no revoked key ------
    (
        "did-hosting-daemon/src/main.rs::load_secrets",
        "fn load_secrets(config:&DaemonConfig)->ServerSecrets",
        1,
        "reads the blob at boot for load_identity (secrets_for refuses revoked keys) and \
         build_control",
    ),
    (
        "did-hosting-daemon/src/main.rs::build_control",
        "fn build_control(config:&DaemonConfig,secrets:&ServerSecrets",
        1,
        "hands the blob to the control plane's AppState::build, which reads only the JWT key",
    ),
    (
        "did-hosting-control/src/server.rs::build",
        "fn build(config:AppConfig,store:Store,secrets:Option<&ServerSecrets>",
        1,
        "reads only the JWT key (init_jwt_keys); the identity comes from load_identity",
    ),
    (
        "did-hosting-control/src/main.rs::run_control",
        "fn run_control(config_path:Option<PathBuf>)",
        1,
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "did-hosting-server/src/main.rs::run_server",
        "fn run_server(config_path:Option<PathBuf>)",
        1,
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "webvh-witness/src/main.rs::run_server",
        "fn run_server(config_path:Option<PathBuf>)",
        1,
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "webvh-watcher/src/main.rs::run_watcher",
        "fn run_watcher(config_path:Option<PathBuf>)",
        1,
        "reads the blob at boot for server::run, whose load_identity refuses revoked keys \
         and whose enforce_revocations_at_boot purges them",
    ),
    (
        "did-hosting-server/src/server.rs::auto_bootstrap_dids",
        "fn auto_bootstrap_dids(bin:&str",
        1,
        "takes the blob and uses none of it",
    ),
    (
        "did-hosting-common/src/server/init.rs::init_jwt_keys",
        "fn init_jwt_keys(secrets:&ServerSecrets)",
        1,
        "the JWT key is the service's session key, never a DID key the log can revoke",
    ),
    // -- identity: helpers that delete, or name kids --------------------------
    (
        "did-hosting-common/src/server/identity.rs::retired_entry",
        "fn retired_entry<'a>(generation:&IdentityGeneration",
        1,
        "a lookup for secrets_for and extra_ka_keys, which filter by RevokedSet",
    ),
    (
        "did-hosting-common/src/server/identity.rs::extra_kids_for",
        "fn extra_kids_for(generation:&IdentityGeneration,secrets:&ServerSecrets,revoked:&RevokedSet",
        1,
        "names the kids extra_ka_keys returns, filtered by the RevokedSet it is given",
    ),
    (
        "did-hosting-common/src/server/identity.rs::pq_signing_kids_for",
        "fn pq_signing_kids_for(generation:&IdentityGeneration,secrets:&ServerSecrets,revoked:&RevokedSet",
        1,
        "names the kids pq_signing_keys returns, filtered by the RevokedSet it is given",
    ),
    (
        "did-hosting-common/src/server/identity.rs::reload_service_identity",
        "fn reload_service_identity(identity:&ServiceIdentity",
        1,
        "hands the secret store to reload_service_identity_locked, which loads the \
         RevokedSet, and then names TSP keys from the live set it filtered",
    ),
    (
        "did-hosting-common/src/server/identity.rs::reload_against",
        "fn reload_against(identity:&ServiceIdentity",
        1,
        "hands the secret store to reload_against_document, which enforces revocations \
         first, then checks coverage against the live set it filtered",
    ),
    (
        "did-hosting-common/src/server/identity.rs::establish_generation",
        "fn establish_generation(identity:&ServiceIdentity",
        1,
        "loads keys only through secrets_for and extra_ka_keys, which filter by the \
         RevokedSet reload_screened gives it",
    ),
    (
        "did-hosting-common/src/server/identity.rs::prune_retired",
        "fn prune_retired(identity:&ServiceIdentity",
        1,
        "only deletes expired retired material",
    ),
    (
        "did-hosting-common/src/server/identity.rs::retire_generation_now",
        "fn retire_generation_now(identity:&ServiceIdentity",
        1,
        "the kill switch: only deletes a generation's keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::expire_generation",
        "fn expire_generation(identity:&ServiceIdentity",
        1,
        "only deletes a generation's keys",
    ),
    (
        "did-hosting-common/src/server/cli_identity.rs::run_retire_generation",
        "fn run_retire_generation(store_config:&StoreConfig",
        1,
        "the kill switch's CLI: only deletes retired keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::operating_keys_from_bundle",
        "fn operating_keys_from_bundle(bundle:&vta_sdk::did_secrets::DidSecretsBundle",
        1,
        "decodes a bundle; plan_bundle_import refuses its revoked keys",
    ),
    (
        "did-hosting-common/src/server/identity.rs::identity_keys_from_bundle",
        "fn identity_keys_from_bundle(bundle:&vta_sdk::did_secrets::DidSecretsBundle",
        1,
        "picks a bundle's identity keys for plan_bundle_import, which refuses its revoked \
         keys, and for open_sealed_did_secrets, whose callers import through it",
    ),
    (
        "did-hosting-common/src/server/identity.rs::operating_keys_from_role_keys",
        "fn operating_keys_from_role_keys(material:",
        1,
        "setup: decodes keys the VTA just minted for a new identity",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::held_public",
        "fn held_public(secrets:&ServerSecrets,kid:&str)",
        1,
        "derives public keys for a comparison",
    ),
    (
        "did-hosting-common/src/server/identity_import_log.rs::check_no_vta_keys",
        "fn check_no_vta_keys(did:&str",
        1,
        "compares public keys only",
    ),
    // -- imports: helpers of plan_bundle_import / plan_pair_import ------------
    (
        "did-hosting-common/src/server/cli.rs::read_existing_secrets",
        "fn read_existing_secrets(secret_store:&dyn",
        1,
        "reads what an import replaces; plan_*_import purges it",
    ),
    (
        "did-hosting-common/src/server/cli.rs::report_import_plan",
        "fn report_import_plan(plan:&super::key_import::ImportPlan)",
        1,
        "prints the kids of a plan plan_*_import has refused revoked keys of and purged",
    ),
    (
        "did-hosting-common/src/server/cli.rs::install_bundle_cli",
        "fn install_bundle_cli<C:KeysConfig>(config:&C",
        1,
        "hands a bundle and the held secrets to install_bundle, which loads the RevokedSet",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::holds_every_key",
        "fn holds_every_key(held:&ServerSecrets",
        1,
        "compares a bundle's keys with the held ones; stores and uses neither",
    ),
    // -- the runtime key pull: helpers of install_bundle and withdraw ---------
    (
        "did-hosting-common/src/server/key_pull.rs::keys_not_in_document",
        "fn keys_not_in_document(held:&super::secret_store::ServerSecrets",
        1,
        "derives held keys' public halves to compare with the DID document, a further \
         refusal after clear_withdrawal's revocation check; uses no key",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::connect",
        "fn connect(credential:&CredentialBundle",
        1,
        "authenticates to the VTA with the VTA credential, which is no key of the identity",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::read_credential",
        "fn read_credential(secret_store:&dyn SecretStore",
        1,
        "reads only the VTA credential, which is no key of the identity",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::non_classical_keys",
        "fn non_classical_keys(bundle:&FetchedBundle)",
        1,
        "decodes a fetched bundle's key codecs to refuse it; install_bundle refuses its \
         revoked keys",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::take_bundle",
        "fn take_bundle(payload:&mut Value)",
        1,
        "moves a fetched bundle's keys out of the reply; install_bundle refuses its revoked \
         keys",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::from",
        "fn from(fetched:&FetchedBundle)",
        1,
        "converts a fetched bundle for install_bundle, which refuses its revoked keys",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::drop",
        "fn drop(&mut self)",
        1,
        "zeroizes a fetched bundle's keys; uses none",
    ),
    (
        "did-hosting-common/src/server/identity.rs::live_public_keys",
        "fn live_public_keys(identity:&ServiceIdentity)",
        1,
        "derives public keys, for the tombstone a withdrawal writes",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::install",
        "fn install(ctx:&PullContext<'_>",
        1,
        "reads what an install replaces and hands it to install_bundle, which loads the \
         RevokedSet; plan_bundle_import refuses and purges revoked keys",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::install_bundle",
        "fn install_bundle(store:&Store",
        1,
        "delegates to plan_install, whose plan_bundle_import loads the RevokedSet \
         and refuses and purges revoked keys",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::staged_still_held",
        "fn staged_still_held(identity:&ServiceIdentity",
        1,
        "leaves out every key in the RevokedSet install_release loads; plan_install refuses \
         and purges revoked keys again",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::released_entries",
        "fn released_entries(release:&ContextSecretsRelease)",
        1,
        "reads a 2.0 release's keys out and derives their public halves; install_release \
         refuses the release whole if any is in the loaded RevokedSet before any is used",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::held_active_keys",
        "fn held_active_keys(held:&ServerSecrets",
        1,
        "derives the public halves of held active keys, for install_release to withdraw \
         the ones a release omits (remembered revoked, then purged); uses no key",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::omitted_keys",
        "fn omitted_keys(held:&ServerSecrets",
        1,
        "names the held keys a release omits, given the RevokedSet install_release loaded, \
         for it to withdraw or suspend; uses no key",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::keys_held",
        "fn keys_held(identity:&ServiceIdentity,held:&ServerSecrets",
        1,
        "lists the held keys for the test whether a release is incomplete; what is kept \
         of them, keep_held stores after a purge",
    ),
    (
        "did-hosting-common/src/server/key_change.rs::signing_keys_but",
        "fn signing_keys_but(ctx:&PullContext<'_>,new:&[String]",
        1,
        "notes the public keys that a switch replaces; uses no key",
    ),
    (
        "did-hosting-common/src/server/key_pull.rs::hold_retiring",
        "fn hold_retiring(secrets:&mut ServerSecrets",
        1,
        "files retiring keys install_release has already checked against the loaded \
         RevokedSet; every loader filters the retired set by it again",
    ),
    (
        "did-hosting-common/src/server/identity.rs::store_holds_unloaded_keys",
        "fn store_holds_unloaded_keys(identity:&ServiceIdentity",
        1,
        "compares what secrets_for and held_over_secrets would load, both filtered by the \
         RevokedSet it is given, with the live set; loads nothing",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::holds_identity",
        "fn holds_identity(did:&str",
        1,
        "compares public keys only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::refuse_update_keys",
        "fn refuse_update_keys(bundle:",
        1,
        "compares public keys only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::refuse_retired_kid_reuse",
        "fn refuse_retired_kid_reuse(retired:&[RetiredKeys]",
        1,
        "compares kids only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::non_identity_secrets",
        "fn non_identity_secrets(held:Option<&ServerSecrets>",
        1,
        "the JWT key and VTA credential only",
    ),
    (
        "did-hosting-common/src/server/key_import.rs::staged_raise_pair",
        "fn staged_raise_pair(did:&str",
        1,
        "selects from a bundle plan_bundle_import has refused revoked keys of",
    ),
    // -- setup and uninstall: fresh keys, or deleting them --------------------
    (
        "did-hosting-common/src/server/setup_recipe/reprovision.rs::run_uninstall_unchecked",
        "fn run_uninstall_unchecked(secrets_config:&SecretsConfig",
        1,
        "deletes the secrets",
    ),
    (
        "did-hosting-common/src/server/vta_setup/cli.rs::run_offline_open_cli",
        "fn run_offline_open_cli(bundle:&Path",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/offline.rs::open_offline_bootstrap_response",
        "fn open_offline_bootstrap_response(bundle_armor:&str",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/offline.rs::key_roles_result",
        "fn key_roles_result(payload:",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/online.rs::reply_to_outcome",
        "fn reply_to_outcome(reply:",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/online.rs::online_provision_setup",
        "fn online_provision_setup(inputs:OnlineProvisionInputs",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/online.rs::online_provision_flight",
        "fn online_provision_flight(vta_did:String",
        1,
        "setup: the ephemeral setup key, and keys the VTA just minted",
    ),
    (
        "did-hosting-common/src/server/vta_setup/online.rs::build_vta_credential_b64",
        "fn build_vta_credential_b64(admin_did:&str",
        1,
        "setup: the admin credential's own key, never a key of the service's DID",
    ),
    (
        "did-hosting-control/src/setup.rs::run_setup",
        "fn run_setup(preloaded_setup_key_file:",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-control/src/setup.rs::write_config_and_secrets",
        "fn write_config_and_secrets(config:&AppConfig",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-control/src/setup.rs::run_setup_offline_complete",
        "fn run_setup_offline_complete(bundle_path:PathBuf",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-control/src/setup_recipe.rs::apply_recipe",
        "fn apply_recipe(mut recipe:SetupRecipe",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_wizard",
        "fn run_wizard(config_path:Option<PathBuf>",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_self_managed_setup",
        "fn run_self_managed_setup(config_path:",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::run_setup_offline_complete",
        "fn run_setup_offline_complete(bundle_path:PathBuf",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-daemon/src/setup.rs::finalize_daemon_setup",
        "fn finalize_daemon_setup(config:&DaemonConfig",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-daemon/src/setup.rs::connect_setup_client",
        "fn connect_setup_client(resolved:&ResolvedVta",
        1,
        "setup: the ephemeral setup key, never a key of the service's DID",
    ),
    (
        "did-hosting-daemon/src/setup_recipe.rs::apply_recipe",
        "fn apply_recipe(mut recipe:SetupRecipe",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-server/src/setup.rs::run_wizard",
        "fn run_wizard(config_path:Option<PathBuf>",
        1,
        "setup: fresh keys",
    ),
    (
        "did-hosting-server/src/setup.rs::run_setup_offline_complete",
        "fn run_setup_offline_complete(bundle_path:PathBuf",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "did-hosting-server/src/setup_recipe.rs::apply_recipe",
        "fn apply_recipe(mut recipe:SetupRecipe",
        1,
        "setup: fresh keys",
    ),
    (
        "webvh-watcher/src/setup.rs::apply_recipe",
        "fn apply_recipe(mut recipe:SetupRecipe",
        1,
        "setup: fresh keys",
    ),
    (
        "webvh-witness/src/setup.rs::run_wizard",
        "fn run_wizard(config_path:Option<PathBuf>",
        1,
        "setup: fresh keys",
    ),
    (
        "webvh-witness/src/setup.rs::run_setup_offline_complete",
        "fn run_setup_offline_complete(bundle_path:PathBuf",
        1,
        "setup: keys the VTA just minted",
    ),
    (
        "webvh-witness/src/setup_recipe.rs::apply_recipe",
        "fn apply_recipe(mut recipe:SetupRecipe",
        1,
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
                // Past the escaped character, so `'\''` ends at its own
                // closing quote, not the escaped one.
                let mut j = i + 3;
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

/// The module's items whose call consults what is known revoked: they load a
/// set that includes the remembered rows or the store's hosted log, or
/// refuse or purge by one. Everything else in the module consults no set —
/// `default`, `canonical`, `hosts_log`, `current_document`,
/// `require_resolved`, `remember`, `lift_suspension`, `alert`, … — and a call to it routes
/// nothing. Nor do `from_keys`, `in_document`, `in_log` and
/// `revoked_keys_in_log`: they build a set, or list keys, from whatever keys
/// or document the caller hands them, so a door could pass them nothing.
const CONSULTING: &[&str] = &[
    "load",
    "load_for",
    "load_current",
    "load_for_import",
    "remembered",
    "stated",
    "purge",
    "refuse_if_revoked",
    "refuse_secret_if_revoked",
    "refuse_private_if_revoked",
];

/// Whether `text` (whitespace removed) calls into the revocation module in a
/// way that consults what is known revoked ([`CONSULTING`]).
/// `RevokedSet::default()` does not: an empty set refuses nothing.
fn routed(text: &str) -> bool {
    // A `revocation::<path>(` call, or a `RevokedSet::<item>(` call.
    for prefix in ["revocation::", "RevokedSet::"] {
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
            if !rest[path.len()..].starts_with('(') {
                continue;
            }
            let item = path.rsplit("::").next().unwrap_or_default();
            if CONSULTING.contains(&item) {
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

/// A function that touches a held key.
#[derive(Debug)]
struct Door {
    /// `path::function`.
    door: String,
    /// Its signature, [`compact`]ed: what tells same-named functions of one
    /// file apart.
    signature: String,
    routed: bool,
}

/// The exemptions that cover `door`: same `path::function`, and a signature
/// holding the exemption's fragment.
fn covering<'a>(door: &Door) -> Vec<&'a Exemption> {
    EXEMPT
        .iter()
        .filter(|e| e.0 == door.door && door.signature.contains(e.1))
        .collect()
}

/// Every function that touches a held key, one entry per function.
fn doors() -> Vec<Door> {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();
    let mut found: Vec<Door> = Vec::new();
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
            if !touches(&text) {
                continue;
            }
            let signature = text.split('{').next().unwrap_or_default().to_string();
            found.push(Door {
                door: format!("{rel}::{name}"),
                signature,
                routed: routed(&text),
            });
        }
    }
    found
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
fn empty(s: &ServerSecrets) { let r = revocation::RevokedSet::default(); }
fn quote(s: &ServerSecrets) { let q = ('\'','{'); }
fn helper(s: &ServerSecrets) { revocation::hosts_log(store, did); revocation::canonical(k); }
fn chosen(s: &ServerSecrets) { let r = RevokedSet::from_keys(keys); RevokedSet::in_document(did, d); }
fn loaded(s: &ServerSecrets) { let r = RevokedSet::load_for(store, None, None); }
"##;
    let code = without_test_items(&strip(source));
    let found: Vec<(String, bool)> = functions(&code)
        .into_iter()
        .filter(|(_, text)| touches(text))
        .map(|(name, text)| (name, routed(&text)))
        .collect();
    assert_eq!(
        found,
        vec![
            ("lifetime".to_string(), false),
            ("after".to_string(), true),
            ("named_only".to_string(), false),
            ("empty".to_string(), false),
            ("quote".to_string(), false),
            ("helper".to_string(), false),
            ("chosen".to_string(), false),
            ("loaded".to_string(), true),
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
            .any(|d| d.door.ends_with("::rotate_keys") && d.routed),
        "the census sees the doors it is meant to: {doors:?}"
    );
    let unrouted: Vec<String> = doors
        .iter()
        .filter(|d| !d.routed && covering(d).is_empty())
        .map(|d| format!("{}  [{}]", d.door, d.signature))
        .collect();
    assert!(
        unrouted.is_empty(),
        "these functions read the service's held keys without calling into \
         `did_hosting_common::server::revocation` (refuse_if_revoked, purge, a loaded \
         RevokedSet): route them, or add them to EXEMPT with a signature fragment, a \
         count and the reason they need not:\n  {}",
        unrouted.join("\n  ")
    );
}

#[test]
fn every_exemption_is_still_an_unrouted_door() {
    let doors = doors();
    let mut seen = BTreeSet::new();
    for exemption @ (door, fragment, count, why) in EXEMPT {
        assert!(!why.is_empty() && !fragment.is_empty());
        assert!(
            seen.insert((door, fragment)),
            "EXEMPT lists `{door}` [{fragment}] twice"
        );
        let matched: Vec<&Door> = doors
            .iter()
            .filter(|d| covering(d).contains(&exemption))
            .collect();
        assert!(
            !matched.is_empty(),
            "EXEMPT lists `{door}` [{fragment}], which no longer reads a held key: remove it"
        );
        assert!(
            matched.iter().all(|d| !d.routed),
            "EXEMPT lists `{door}` [{fragment}], which now routes through revocation: remove it"
        );
        assert_eq!(
            matched.len(),
            *count,
            "EXEMPT covers {count} function(s) as `{door}` [{fragment}], and {} match: a new \
             function of that name is a new door, decided on its own",
            matched.len()
        );
    }
}

/// Every door above routes through one of [`CONSULTING`], so each of those is
/// held to refusing a suspended key, and to destroying none: a new one fails
/// here until it says how.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn every_consulting_call_refuses_a_suspended_key() {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use did_hosting_common::server::config::StoreConfig;
    use did_hosting_common::server::revocation::{self, RevokedSet};
    use did_hosting_common::server::secret_store::ServerSecrets;
    use did_hosting_common::server::store::{KS_IDENTITY, Store};

    let did = "did:web:svc.invalid";
    let key = Secret::generate_ed25519(None, None);
    let public = key.get_public_keymultibase().unwrap();
    let private = key.get_private_keymultibase().unwrap();
    let document = serde_json::json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
            "publicKeyMultibase": public, "revoked": "2026-12-26T00:00:00Z",
        }],
    });
    let stated = RevokedSet::in_document(Some(did), Some(&document));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&StoreConfig {
        data_dir: dir.path().to_path_buf(),
        ..StoreConfig::default()
    })
    .await
    .unwrap();
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    revocation::remember(&ks, &stated).await.unwrap();

    for item in CONSULTING {
        // The loaders read it from the store alone, the document having
        // dropped it.
        let set = match *item {
            "load" => RevokedSet::load(&store, Some(did), None, None).await,
            "load_for" => RevokedSet::load_for(&store, Some(did), None).await,
            "load_current" => RevokedSet::load_current(&store, did, true).await,
            "load_for_import" => {
                RevokedSet::load_for_import(&store, did, None, Some(did), true).await
            }
            "remembered" => revocation::remembered(&ks).await,
            "stated" => RevokedSet::stated(Some(did), Some(&document), None),
            "purge" => {
                let mut held: ServerSecrets = serde_json::from_value(serde_json::json!({
                    "signing_key": private, "key_agreement_key": "", "jwt_signing_key": "",
                }))
                .unwrap();
                assert!(!revocation::purge(&mut held, &stated).changed());
                assert_eq!(held.signing_key, private, "kept");
                continue;
            }
            "refuse_if_revoked" => {
                assert!(revocation::refuse_if_revoked("key", &public, &stated).is_err());
                continue;
            }
            "refuse_secret_if_revoked" => {
                assert!(revocation::refuse_secret_if_revoked("key", &key, &stated).is_err());
                continue;
            }
            "refuse_private_if_revoked" => {
                assert!(revocation::refuse_private_if_revoked("key", &private, &stated).is_err());
                continue;
            }
            other => panic!("`{other}` consults the revoked set: say how it refuses here"),
        }
        .unwrap();
        assert!(set.is_suspended_only(&public), "{item}: {set:?}");
        assert!(
            set.contains_secret(&key) && set.contains_private(&private),
            "{item}"
        );
        assert!(set.destroyable().is_empty(), "{item} destroys nothing");
    }
}

/// `revocation::history_is_validated` counts a resolved document as evidence
/// for deleting a key because this process verified its history. That holds
/// while the service resolves with its own in-process resolver. The resolver
/// SDK also has a network mode, which asks a remote cache server (its feature
/// is on in this workspace, through vta-sdk), and vta-sdk builds such a
/// client from `PNM_RESOLVER_URL` for its own use: no code here may select
/// either, replace a method's resolver, or put a document into a cache that
/// could then pass for a resolved one.
///
/// Before allowing one, make `history_is_validated` depend on where the
/// document came from.
#[test]
fn did_documents_come_only_from_the_in_process_resolver() {
    const REMOTE_OR_REPLACED: [&str; 7] = [
        "with_network_mode(",
        "vta_sdk::resolver",
        "shared_did_resolver(",
        "build_did_cache_config(",
        "build_verifier_did_cache_config(",
        "set_resolver(",
        "add_did_document(",
    ];
    // A resolver of its own, holding the one document a signature is checked
    // against; no identity's keys are read from it.
    const ALLOWED: [(&str, &str); 1] = [(
        "did-hosting-control/src/self_certify.rs",
        "add_did_document(",
    )];
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let (mut found, mut resolvers) = (Vec::new(), 0);
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&file).unwrap();
        let text = compact(&without_test_items(&strip(&source)));
        resolvers += text.matches("DIDCacheClient::new(").count();
        found.extend(
            REMOTE_OR_REPLACED
                .iter()
                .filter(|call| text.contains(*call) && !ALLOWED.contains(&(rel.as_str(), call)))
                .map(|call| format!("{rel}: {call}")),
        );
    }
    assert!(
        resolvers >= 5,
        "the census sees the resolvers built: {resolvers}"
    );
    assert!(
        found.is_empty(),
        "a DID document could come from somewhere this process did not verify:\n  {}",
        found.join("\n  ")
    );
}
