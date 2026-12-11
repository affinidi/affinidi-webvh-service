//! A self-managed daemon adds the wallet sign-in services its own DID lacks.
//!
//! [`crate::sign_in_readiness`] finds a server DID that does not list
//! `SignInPortal` or `TrustTaskHTTPS` (one minted before setup added them, or
//! from an older template). For a **self-managed** daemon nobody else can fix
//! that: it generated its own keys and is the only holder of its DID's update
//! key. So, unless `[identity] auto_publish_sign_in_services = false`, it
//! publishes a new log version itself that adds exactly the missing entries.
//!
//! The rules, each enforced here or by the publish path it goes through:
//!
//! - **Self-managed only.** A VTA-provisioned DID is the VTA's: it keeps the
//!   log, rotates the update key on every version it publishes, and would
//!   refuse to build on an entry it did not sign. The daemon holds a copy of
//!   the signing key there too, but that is no licence to publish.
//! - **Only the service's own slot**, as setup imported it (owner
//!   [`OWN_DID_OWNER`], holding `server_did`), and only while the daemon's
//!   current signing key is among the log's `updateKeys` with no pre-rotation
//!   commitment and no witnesses (an unwitnessed entry would not be served).
//! - **Additive.** [`crate::sign_in_readiness::with_missing_required`] appends
//!   the missing entries, built by the same helpers and from the same
//!   `public_url` as setup, and changes nothing else: parameters, keys and
//!   every other service are carried over as they are. A wrong entry is left
//!   for the operator, and the warning about it stays.
//! - **One writer.** The publish is the control plane's own register path
//!   ([`crate::did_ops::register_did_atomic_on_base`]): under the slot's path
//!   lock it refuses unless the stored log is still exactly the one the entry
//!   was appended to, so a second instance that built on the same version
//!   loses with `Conflict` and its next check finds nothing missing. The
//!   append-only check is not enough on its own: two writers appending the
//!   same document within the same second produce byte-identical entries
//!   (Ed25519 is deterministic, `versionTime` is in seconds), which pass as an
//!   extension. It also queues the edge sync and runs the own-identity hook,
//!   as for any publish of this DID.

use crate::auth::AuthClaims;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use did_hosting_common::did_ops::{DidRecord, content_log_key, did_key};
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::config::IdentityMode;
use did_hosting_common::server::error::AppError;
use did_hosting_common::server::identity::mnemonic_from_did;
use did_hosting_common::server::own_did_entry::{
    OwnEntryRefusal, append_own_document_entry, own_log_head,
};
use tracing::info;

use crate::did_ops::register_did_atomic_on_base;
use crate::server::AppState;
use crate::sign_in_readiness::{SignInService, with_missing_required};

/// The owner setup records for the service's own DID (`import_own_did`).
pub const OWN_DID_OWNER: &str = "system";

/// What one run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `[identity] auto_publish_sign_in_services = false`.
    Disabled,
    /// The DID is VTA-provisioned: the VTA publishes it.
    NotSelfManaged,
    /// The stored document lacks nothing this may add.
    NothingToAdd,
    /// A new version was published, adding `added`.
    Published {
        version_count: u64,
        added: Vec<SignInService>,
    },
}

/// Add the missing sign-in services to the server's own DID, if this
/// deployment may: self-managed, switched on, with a server DID, public URL
/// and signing identity. An `Err` says why it could not, for the log.
pub async fn run_once(state: &AppState) -> Result<Outcome, AppError> {
    let config = &state.config;
    if config.identity.mode != IdentityMode::SelfManaged {
        return Ok(Outcome::NotSelfManaged);
    }
    if !config.identity.auto_publish_sign_in_services {
        return Ok(Outcome::Disabled);
    }
    let (Some(server_did), Some(public_url)) =
        (config.server_did.as_deref(), config.public_url.as_deref())
    else {
        return Ok(Outcome::NothingToAdd);
    };
    let identity = state
        .identity
        .as_deref()
        .ok_or_else(|| AppError::Config("the service identity is not loaded".into()))?;
    let signer =
        did_hosting_common::server::trust_tasks::identity_signing_secret(identity, server_did)
            .map_err(|e| AppError::Config(e.to_string()))?;
    publish_missing(state, server_did, public_url, &signer).await
}

/// The claims the publish runs under: the service itself, the owner of its
/// own slot. `Admin`, as setup's import is: the root slot (`.well-known`,
/// where a bare-host daemon's DID lives) takes no other role.
fn own_did_claims() -> AuthClaims {
    AuthClaims {
        did: OWN_DID_OWNER.to_string(),
        role: Role::Admin,
        session_id: String::new(),
        session_pubkey_b58btc: None,
        amr: vec!["sign-in-services".to_string()],
        acr: "aal1".to_string(),
    }
}

/// Publish a version of `server_did` that adds the required sign-in services
/// its stored document is missing, signed by `signer`. Gating on the
/// deployment is [`run_once`]'s; this checks the slot and the log.
pub(crate) async fn publish_missing(
    state: &AppState,
    server_did: &str,
    public_url: &str,
    signer: &Secret,
) -> Result<Outcome, AppError> {
    let mnemonic = mnemonic_from_did(server_did).ok_or_else(|| {
        AppError::Config(format!(
            "{server_did} is not a did:webvh DID this service hosts"
        ))
    })?;
    let record: DidRecord = state
        .dids_ks
        .get(did_key(&mnemonic))
        .await?
        .ok_or_else(|| AppError::Config(format!("no DID is stored at '{mnemonic}'")))?;
    if record.owner != OWN_DID_OWNER || record.did_id.as_deref() != Some(server_did) {
        return Err(AppError::Config(format!(
            "the slot '{mnemonic}' is not this service's own DID as setup stored it"
        )));
    }
    if record.disabled {
        return Err(AppError::Config(format!(
            "the slot '{mnemonic}' is disabled"
        )));
    }
    let content = state
        .dids_ks
        .get_raw(content_log_key(&mnemonic))
        .await?
        .ok_or_else(|| AppError::Config(format!("no DID log is stored at '{mnemonic}'")))?;
    let content = String::from_utf8(content)
        .map_err(|e| AppError::Config(format!("the DID log is not UTF-8: {e}")))?;

    let head = own_log_head(&content, signer)?;
    if head.witnessed {
        return Err(AppError::Config(OwnEntryRefusal::Witnessed.to_string()));
    }
    let Some((new_doc, added)) = with_missing_required(&head.document, server_did, public_url)
    else {
        return Ok(Outcome::NothingToAdd);
    };

    let (new_log, _) = append_own_document_entry(&content, signer, &new_doc).await?;
    // On the base it was built from: a second instance that read the same
    // version and published first leaves this one refused, not counted twice.
    let published =
        register_did_atomic_on_base(&own_did_claims(), state, &mnemonic, &new_log, &content)
            .await?;

    let names: Vec<&str> = added.iter().map(|s| s.type_name()).collect();
    let entries: Vec<String> = new_doc["service"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            s.get("type")
                .and_then(|t| t.as_str())
                .is_some_and(|t| names.contains(&t))
        })
        .map(|s| s.to_string())
        .collect();
    info!(
        did = %server_did,
        version = published.version_count,
        added = ?names,
        "wallet sign-in: published a new version of the server DID adding the missing \
         services; nothing else in the document changed. Added: {}",
        entries.join(", ")
    );
    Ok(Outcome::Published {
        version_count: published.version_count,
        added,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use did_hosting_common::did::{
        DidDocumentOptions, build_did_document, create_log_entry, encode_host,
    };
    use did_hosting_common::did_ops::owner_key;
    use did_hosting_common::server::auth::session::now_epoch;
    use did_hosting_common::server::config::{IdentityConfig, StoreConfig};
    use did_hosting_common::server::store::Store;
    use serde_json::{Value, json};

    use super::*;
    use crate::config::AppConfig;

    const MED: &str = "did:webvh:QmMED:med.example";

    struct Fixture {
        state: AppState,
        signer: Secret,
        did: String,
        public_url: String,
        _dir: tempfile::TempDir,
    }

    /// A daemon whose own root DID was minted like the one in the field
    /// report: TSP and DIDComm services, nothing for sign-in.
    async fn fixture(public_url: &str, identity: IdentityConfig) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store_config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let store = Store::open(&store_config).await.unwrap();

        let signer = Secret::generate_ed25519(None, None);
        let pk = signer.get_public_keymultibase().unwrap();
        let doc = build_did_document(
            &encode_host(public_url).unwrap(),
            ".well-known",
            &pk,
            &DidDocumentOptions {
                mediator_endpoint: Some(MED),
                tsp_endpoint: Some(MED),
                ..Default::default()
            },
        );
        let (_scid, log) = create_log_entry(&doc, &signer).await.unwrap();
        let did = did_hosting_common::did_ops::extract_did_id(&log).unwrap();

        let config = AppConfig {
            server_did: Some(did.clone()),
            public_url: Some(public_url.to_string()),
            did_hosting_url: Some(public_url.to_string()),
            store: store_config,
            identity,
            ..test_config()
        };
        let state = crate::test_support::bare_state(config, store, None).await;

        let mnemonic = ".well-known";
        let now = now_epoch();
        let record = DidRecord {
            owner: OWN_DID_OWNER.into(),
            mnemonic: mnemonic.into(),
            created_at: now,
            updated_at: now,
            version_count: 1,
            did_id: Some(did.clone()),
            content_size: log.len() as u64,
            disabled: false,
            disabled_by_admin: false,
            deleted_at: None,
            method: "webvh".into(),
            domain: did_hosting_common::server::domain::extract_did_host(&did).unwrap(),
            services: None,
            agent_names: Vec::new(),
        };
        let mut batch = state.store.batch();
        batch
            .insert(&state.dids_ks, did_key(mnemonic), &record)
            .unwrap();
        batch.insert_raw(&state.dids_ks, content_log_key(mnemonic), log.into_bytes());
        batch.insert_raw(
            &state.dids_ks,
            owner_key(OWN_DID_OWNER, mnemonic),
            mnemonic.as_bytes().to_vec(),
        );
        batch.commit().await.unwrap();

        Fixture {
            state,
            signer,
            did,
            public_url: public_url.to_string(),
            _dir: dir,
        }
    }

    fn test_config() -> AppConfig {
        AppConfig {
            features: Default::default(),
            server_did: None,
            mediator_did: None,
            public_url: None,
            did_hosting_url: None,
            server: Default::default(),
            log: Default::default(),
            store: StoreConfig::default(),
            fjall: Default::default(),
            auth: Default::default(),
            secrets: Default::default(),
            vta: Default::default(),
            registry: Default::default(),
            trust_tasks: Default::default(),
            hosting: Default::default(),
            identity: Default::default(),
            replay: Default::default(),
            geoip: Default::default(),
            stats_flush: Default::default(),
            stats: Default::default(),
            config_path: PathBuf::new(),
        }
    }

    fn self_managed() -> IdentityConfig {
        IdentityConfig {
            mode: IdentityMode::SelfManaged,
            ..Default::default()
        }
    }

    async fn stored_log(f: &Fixture) -> String {
        String::from_utf8(
            f.state
                .dids_ks
                .get_raw(content_log_key(".well-known"))
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    fn entries(log: &str) -> Vec<Value> {
        log.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn adds_only_the_missing_services_and_keeps_everything_else() {
        let f = fixture("https://dids.example.com", self_managed()).await;
        let before = stored_log(&f).await;

        let outcome = publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            Outcome::Published {
                version_count: 2,
                added: vec![SignInService::SignInPortal, SignInService::TrustTaskHttps],
            }
        );

        let after = stored_log(&f).await;
        assert!(
            after.starts_with(before.trim_end()),
            "v1 kept byte for byte"
        );
        let log = entries(&after);
        assert_eq!(log.len(), 2);
        let (old, new) = (&log[0]["state"], &log[1]["state"]);
        // Every key but `service` is identical; the old services lead, in
        // order, and exactly the two sign-in entries follow.
        let strip = |d: &Value| {
            let mut d = d.clone();
            d.as_object_mut().unwrap().remove("service");
            d
        };
        assert_eq!(strip(old), strip(new));
        let old_services = old["service"].as_array().unwrap();
        let new_services = new["service"].as_array().unwrap();
        assert_eq!(&new_services[..old_services.len()], old_services.as_slice());
        assert_eq!(
            new_services[old_services.len()..].to_vec(),
            vec![
                json!({"id": format!("{}#sign-in-portal", f.did), "type": "SignInPortal",
                       "serviceEndpoint": "https://dids.example.com/login"}),
                json!({"id": format!("{}#trust-tasks", f.did), "type": "TrustTaskHTTPS",
                       "serviceEndpoint": "https://dids.example.com/api"}),
            ]
        );
        // Parameters carried over: no new update key, nothing else.
        assert_eq!(log[1]["parameters"], json!({}));

        let record: DidRecord = f
            .state
            .dids_ks
            .get(did_key(".well-known"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.version_count, 2);
        assert_eq!(record.owner, OWN_DID_OWNER);

        // Idempotent: run again, nothing to add, nothing written.
        let again = publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
            .await
            .unwrap();
        assert_eq!(again, Outcome::NothingToAdd);
        assert_eq!(stored_log(&f).await, after);
    }

    #[tokio::test]
    async fn a_stale_base_loses_to_a_version_already_published() {
        // Two instances read v1 and build the same entry; one publishes. Built
        // within the same second the two entries are byte-identical (Ed25519
        // is deterministic, versionTime is in seconds), so the append-only
        // check alone would accept the second as a republish and count a
        // version that adds nothing. The base check refuses it.
        let f = fixture("https://dids.example.com", self_managed()).await;
        let v1 = stored_log(&f).await;
        let head = own_log_head(&v1, &f.signer).unwrap();
        let (doc, _) = with_missing_required(&head.document, &f.did, &f.public_url).unwrap();
        let (first, _) = append_own_document_entry(&v1, &f.signer, &doc)
            .await
            .unwrap();
        let (second, _) = append_own_document_entry(&v1, &f.signer, &doc)
            .await
            .unwrap();
        register_did_atomic_on_base(&own_did_claims(), &f.state, ".well-known", &first, &v1)
            .await
            .expect("the first publishes");
        let err =
            register_did_atomic_on_base(&own_did_claims(), &f.state, ".well-known", &second, &v1)
                .await
                .expect_err("a stale base is refused");
        assert!(matches!(err, AppError::Conflict(_)), "{err}");
        assert_eq!(entries(&stored_log(&f).await).len(), 2);
        let record: DidRecord = f
            .state
            .dids_ks
            .get(did_key(".well-known"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.version_count, 2, "no phantom version");

        // And the whole run, racing an already-published version: nothing to
        // add, nothing written.
        assert_eq!(
            publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
                .await
                .unwrap(),
            Outcome::NothingToAdd
        );
    }

    #[tokio::test]
    async fn nothing_is_published_when_nothing_is_missing() {
        let f = fixture("https://dids.example.com", self_managed()).await;
        publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
            .await
            .unwrap();
        let log = stored_log(&f).await;
        assert_eq!(
            publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
                .await
                .unwrap(),
            Outcome::NothingToAdd
        );
        assert_eq!(stored_log(&f).await, log);
    }

    #[tokio::test]
    async fn a_non_https_public_url_gets_no_portal() {
        let f = fixture("http://localhost:8534", self_managed()).await;
        let outcome = publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            Outcome::Published {
                version_count: 2,
                added: vec![SignInService::TrustTaskHttps],
            }
        );
        let log = stored_log(&f).await;
        let last = entries(&log).pop().unwrap();
        let types: Vec<&str> = last["state"]["service"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["type"].as_str())
            .collect();
        assert!(!types.contains(&"SignInPortal"), "{types:?}");
        assert!(types.contains(&"TrustTaskHTTPS"), "{types:?}");
    }

    #[tokio::test]
    async fn disabled_by_config_publishes_nothing() {
        let f = fixture(
            "https://dids.example.com",
            IdentityConfig {
                mode: IdentityMode::SelfManaged,
                auto_publish_sign_in_services: false,
                ..Default::default()
            },
        )
        .await;
        let before = stored_log(&f).await;
        assert_eq!(run_once(&f.state).await.unwrap(), Outcome::Disabled);
        assert_eq!(stored_log(&f).await, before);
    }

    #[tokio::test]
    async fn a_vta_provisioned_did_is_never_published_here() {
        // Default mode is `vta`. The daemon may hold the signing key (a VTA
        // shares it), but the VTA keeps the log: nothing is written.
        let f = fixture("https://dids.example.com", IdentityConfig::default()).await;
        let before = stored_log(&f).await;
        assert_eq!(run_once(&f.state).await.unwrap(), Outcome::NotSelfManaged);
        assert_eq!(stored_log(&f).await, before);
    }

    #[tokio::test]
    async fn a_key_that_is_not_the_update_key_publishes_nothing() {
        let f = fixture("https://dids.example.com", self_managed()).await;
        let before = stored_log(&f).await;
        let stranger = Secret::generate_ed25519(None, None);
        let err = publish_missing(&f.state, &f.did, &f.public_url, &stranger)
            .await
            .expect_err("not the update key");
        assert!(err.to_string().contains("updateKeys"), "{err}");
        assert_eq!(stored_log(&f).await, before);
    }

    #[tokio::test]
    async fn a_slot_not_owned_by_the_service_is_left_alone() {
        let f = fixture("https://dids.example.com", self_managed()).await;
        let mut record: DidRecord = f
            .state
            .dids_ks
            .get(did_key(".well-known"))
            .await
            .unwrap()
            .unwrap();
        record.owner = "did:example:someone".into();
        f.state
            .dids_ks
            .insert(did_key(".well-known"), &record)
            .await
            .unwrap();
        let before = stored_log(&f).await;
        assert!(
            publish_missing(&f.state, &f.did, &f.public_url, &f.signer)
                .await
                .is_err()
        );
        assert_eq!(stored_log(&f).await, before);
    }
}
