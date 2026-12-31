//! Backend mapping, the no-keychain refusal, and the plaintext gate.
//!
//! Round-trips use the plaintext backend with `confirm_plaintext`, because CI
//! has no keyring. The keyring round-trip at the bottom runs only where a
//! credential store exists (CI's `keyring-required` job).

use super::*;
use crate::server::setup_recipe::{
    AdminSection, DaemonSection, DeploymentSection, IdentitySection, OutputSection,
    ReprovisionSection, SecretsBackend, SecretsSection, ServerSection, ServiceKind, SetupRecipe,
    VtaMode, VtaSection, WatcherSection,
};

fn recipe_with(secrets: SecretsSection) -> SetupRecipe {
    SetupRecipe {
        deployment: DeploymentSection {
            service: ServiceKind::Server,
            vta_mode: VtaMode::Online,
        },
        output: OutputSection {
            config_path: "config.toml".into(),
        },
        server: ServerSection::default(),
        identity: IdentitySection::default(),
        vta: VtaSection::default(),
        secrets,
        admin: AdminSection::default(),
        reprovision: ReprovisionSection::default(),
        watcher: WatcherSection::default(),
        daemon: DaemonSection::default(),
    }
}

fn sample() -> ServerSecrets {
    ServerSecrets {
        signing_key: "z6Mksigning_test".into(),
        key_agreement_key: "z6LSagreement_test".into(),
        jwt_signing_key: "z6Mkjwt_test".into(),
        vta_credential: Some("test-vta-blob".into()),
        retired: Vec::new(),
        operating_keys: Default::default(),
    }
}

fn plaintext_config() -> SecretsConfig {
    SecretsConfig {
        backend: Some(SecretBackend::Plaintext),
        confirm_plaintext: true,
        ..SecretsConfig::default()
    }
}

// `Box<dyn SecretStore>` is not `Debug`, so `expect_err` won't compile.
fn store_err(secrets: &SecretsConfig, config_path: &Path) -> AppError {
    match create_secret_store(secrets, config_path) {
        Ok(_) => panic!("expected an error, got a store"),
        Err(e) => e,
    }
}

// ---- config mapping, one test per backend ----

#[test]
fn keyring_maps_service_name() {
    let secrets = SecretsConfig {
        keyring_service: "webvh-a".into(),
        ..SecretsConfig::default()
    };
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(
        vti.backend,
        Some(SecretBackend::Keyring),
        "keyring is the default"
    );
    assert_eq!(vti.keyring_service, "webvh-a");
    assert!(!vti.allow_plaintext);
}

#[test]
fn aws_maps_name_and_region() {
    let secrets = SecretsConfig {
        aws_secret_name: Some("webvh/prod".into()),
        aws_region: Some("ap-southeast-1".into()),
        ..SecretsConfig::default()
    };
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Aws));
    assert_eq!(vti.aws_secret_name.as_deref(), Some("webvh/prod"));
    assert_eq!(vti.aws_region.as_deref(), Some("ap-southeast-1"));
}

#[test]
fn gcp_maps_project_and_name_and_requires_project() {
    let mut secrets = SecretsConfig {
        gcp_secret_name: Some("webvh".into()),
        ..SecretsConfig::default()
    };
    assert!(
        matches!(to_vti_config(&secrets), Err(AppError::Config(m)) if m.contains("gcp_project"))
    );
    secrets.gcp_project = Some("proj-1".into());
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Gcp));
    assert_eq!(vti.gcp_project.as_deref(), Some("proj-1"));
    assert_eq!(vti.gcp_secret_name.as_deref(), Some("webvh"));
}

#[test]
fn azure_maps_url_and_name_and_requires_url() {
    let mut secrets = SecretsConfig {
        azure_secret_name: Some("webvh".into()),
        ..SecretsConfig::default()
    };
    assert!(
        matches!(to_vti_config(&secrets), Err(AppError::Config(m)) if m.contains("azure_vault_url"))
    );
    secrets.azure_vault_url = Some("https://v.vault.azure.net/".into());
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Azure));
    assert_eq!(
        vti.azure_vault_url.as_deref(),
        Some("https://v.vault.azure.net/")
    );
    // Our secret name, never vti-secrets' `vta-master-seed` default.
    assert_eq!(vti.azure_secret_name.as_deref(), Some("webvh"));
}

#[test]
fn vault_maps_every_field() {
    let secrets = SecretsConfig {
        vault_addr: Some("https://vault:8200".into()),
        vault_secret_path: Some("webvh/server".into()),
        vault_kv_mount: "kv".into(),
        vault_secret_key: "envelope".into(),
        vault_namespace: Some("ns".into()),
        vault_auth_method: "approle".into(),
        vault_k8s_role: Some("role".into()),
        vault_k8s_mount: "k8s".into(),
        vault_k8s_jwt_path: "/jwt".into(),
        vault_token: Some("tok".into()),
        vault_approle_role_id: Some("rid".into()),
        vault_approle_secret_id: Some("sid".into()),
        vault_approle_mount: "ar".into(),
        vault_skip_verify: true,
        ..SecretsConfig::default()
    };
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Vault));
    assert_eq!(vti.vault_addr.as_deref(), Some("https://vault:8200"));
    assert_eq!(vti.vault_secret_path.as_deref(), Some("webvh/server"));
    assert_eq!(vti.vault_kv_mount, "kv");
    assert_eq!(vti.vault_secret_key, "envelope");
    assert_eq!(vti.vault_namespace.as_deref(), Some("ns"));
    assert_eq!(vti.vault_auth_method, "approle");
    assert_eq!(vti.vault_k8s_role.as_deref(), Some("role"));
    assert_eq!(vti.vault_k8s_mount, "k8s");
    assert_eq!(vti.vault_k8s_jwt_path, "/jwt");
    assert_eq!(vti.vault_token.as_deref(), Some("tok"));
    assert_eq!(vti.vault_approle_role_id.as_deref(), Some("rid"));
    assert_eq!(vti.vault_approle_secret_id.as_deref(), Some("sid"));
    assert_eq!(vti.vault_approle_mount, "ar");
    assert!(vti.vault_skip_verify);
}

#[test]
fn vault_requires_a_secret_path() {
    let secrets = SecretsConfig {
        vault_addr: Some("https://vault:8200".into()),
        ..SecretsConfig::default()
    };
    assert!(
        matches!(to_vti_config(&secrets), Err(AppError::Config(m)) if m.contains("vault_secret_path"))
    );
}

#[test]
fn kubernetes_maps_name_namespace_and_key() {
    let secrets = SecretsConfig {
        k8s_secret_name: Some("webvh-secrets".into()),
        k8s_namespace: Some("did".into()),
        k8s_secret_key: "envelope".into(),
        ..SecretsConfig::default()
    };
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Kubernetes));
    assert_eq!(vti.k8s_secret_name.as_deref(), Some("webvh-secrets"));
    assert_eq!(vti.k8s_namespace.as_deref(), Some("did"));
    assert_eq!(vti.k8s_secret_key, "envelope");
}

#[test]
fn plaintext_maps_to_allow_plaintext_only_when_confirmed() {
    let vti = to_vti_config(&plaintext_config()).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Plaintext));
    assert!(vti.allow_plaintext);
}

#[test]
fn config_seed_is_refused() {
    let secrets = SecretsConfig {
        backend: Some(SecretBackend::ConfigSeed),
        ..SecretsConfig::default()
    };
    assert!(
        matches!(to_vti_config(&secrets), Err(AppError::Config(m)) if m.contains("config_seed"))
    );
}

#[test]
fn an_explicit_backend_beats_a_stray_selector_field() {
    let secrets = SecretsConfig {
        backend: Some(SecretBackend::Keyring),
        aws_secret_name: Some("left-over".into()),
        ..SecretsConfig::default()
    };
    let vti = to_vti_config(&secrets).unwrap();
    assert_eq!(vti.backend, Some(SecretBackend::Keyring));
    assert!(
        vti.aws_secret_name.is_none(),
        "only the selected backend's fields are copied"
    );
}

#[test]
fn implicit_resolution_follows_the_documented_order() {
    let mut s = SecretsConfig {
        k8s_secret_name: Some("k".into()),
        ..SecretsConfig::default()
    };
    assert_eq!(resolve_backend(&s), SecretBackend::Kubernetes);
    s.vault_addr = Some("v".into());
    assert_eq!(resolve_backend(&s), SecretBackend::Vault);
    s.azure_secret_name = Some("a".into());
    assert_eq!(resolve_backend(&s), SecretBackend::Azure);
    s.gcp_secret_name = Some("g".into());
    assert_eq!(resolve_backend(&s), SecretBackend::Gcp);
    s.aws_secret_name = Some("w".into());
    assert_eq!(resolve_backend(&s), SecretBackend::Aws);
    assert!(!is_plaintext_backend(&SecretsConfig::default()));
}

#[test]
fn every_recipe_backend_maps_onto_its_vti_backend() {
    let cases = [
        (SecretsBackend::Keyring, SecretBackend::Keyring),
        (SecretsBackend::Aws, SecretBackend::Aws),
        (SecretsBackend::Gcp, SecretBackend::Gcp),
        (SecretsBackend::Azure, SecretBackend::Azure),
        (SecretsBackend::Vault, SecretBackend::Vault),
        (SecretsBackend::K8s, SecretBackend::Kubernetes),
        (SecretsBackend::Plaintext, SecretBackend::Plaintext),
    ];
    for (recipe_backend, want) in cases {
        let recipe = recipe_with(SecretsSection {
            backend: Some(recipe_backend),
            gcp_project: Some("proj".into()),
            azure_vault_url: Some("https://v.vault.azure.net/".into()),
            vault_addr: Some("https://vault:8200".into()),
            confirm_plaintext: true,
            ..SecretsSection::default()
        });
        let cfg = crate::server::setup_recipe::resolve_secrets_config(&recipe, "webvh", "webvh");
        assert_eq!(cfg.backend, Some(want), "{recipe_backend:?}");
        let vti = to_vti_config(&cfg).unwrap_or_else(|e| panic!("{recipe_backend:?}: {e}"));
        assert_eq!(vti.backend, Some(want), "{recipe_backend:?}");
    }
}

// ---- a host with no keychain ----

#[test]
fn a_host_without_a_keychain_is_refused_with_the_secure_backends() {
    let err = keyring_gate(|| Err("no D-Bus session bus".into())).unwrap_err();
    let msg = err.to_string();
    for needle in [
        "no D-Bus session bus",
        "vault",
        "k8s",
        "aws",
        "gcp",
        "azure",
        "keyring",
        "Secret Service",
        "will not fall back",
        "confirm_plaintext",
    ] {
        assert!(
            msg.contains(needle),
            "refusal should mention {needle:?}:\n{msg}"
        );
    }
    assert!(keyring_gate(|| Ok(())).is_ok());
}

/// A binary built without `keyring` has no secure default: an unconfigured
/// `[secrets]` is refused, not quietly put in a plaintext file.
#[cfg(not(feature = "keyring"))]
#[test]
fn no_keyring_build_refuses_an_unconfigured_store() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let err = store_err(&SecretsConfig::default(), &config_path);
    assert!(err.to_string().contains("no secure secret store"), "{err}");
    assert!(!plaintext_path(&config_path).exists());
}

// ---- plaintext stays behind confirm_plaintext ----

#[test]
fn plaintext_without_confirmation_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let secrets = SecretsConfig {
        backend: Some(SecretBackend::Plaintext),
        ..SecretsConfig::default()
    };
    let err = store_err(&secrets, &config_path);
    assert!(
        matches!(&err, AppError::Config(m) if m.contains("confirm_plaintext")),
        "{err}"
    );
    // `confirm_plaintext` alone is not a request for plaintext.
    let confirmed_only = SecretsConfig {
        confirm_plaintext: true,
        ..SecretsConfig::default()
    };
    assert!(!is_plaintext_backend(&confirmed_only));
}

#[tokio::test]
async fn plaintext_round_trips_the_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("server.toml");
    let store = create_secret_store(&plaintext_config(), &config_path).unwrap();

    assert!(store.get().await.unwrap().is_none());
    assert!(store.get_bootstrap_seed().await.unwrap().is_none());

    // Phase 1 writes only the seed; the keys arrive later in the same entry.
    store
        .set_bootstrap_seed(&[7u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap();
    store.set(&sample()).await.unwrap();

    // A fresh store (a new process) sees both.
    let again = create_secret_store(&plaintext_config(), &config_path).unwrap();
    let got = again.get().await.unwrap().expect("secrets present");
    assert_eq!(got.signing_key, "z6Mksigning_test");
    assert_eq!(got.vta_credential.as_deref(), Some("test-vta-blob"));
    assert_eq!(
        again.get_bootstrap_seed().await.unwrap().map(|s| s.seed),
        Some([7u8; 32])
    );

    // Clearing the seed keeps the keys.
    again.clear_bootstrap_seed().await.unwrap();
    assert!(again.get_bootstrap_seed().await.unwrap().is_none());
    assert!(again.get().await.unwrap().is_some());

    let path = plaintext_path(&config_path);
    assert_eq!(path, dir.path().join("server.secrets.plaintext"));
    assert!(path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "plaintext secrets must be owner-only");
    }
}

/// The suite a request asked for is stored with its seed and cleared with
/// it, so phase 2 opens under what phase 1 asked for.
#[tokio::test]
async fn the_bootstrap_seed_keeps_the_suite_its_request_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("server.toml");
    let store = create_secret_store(&plaintext_config(), &config_path).unwrap();

    for suite in [SealedSuite::V2XWing, SealedSuite::V1X25519] {
        store.set_bootstrap_seed(&[5u8; 32], suite).await.unwrap();
        let again = create_secret_store(&plaintext_config(), &config_path).unwrap();
        let got = again.get_bootstrap_seed().await.unwrap().expect("seed");
        assert_eq!(got.seed, [5u8; 32]);
        assert_eq!(got.suite, Some(suite));
    }

    store.clear_bootstrap_seed().await.unwrap();
    assert!(store.get_bootstrap_seed().await.unwrap().is_none());
    let env = store_envelope(&config_path);
    assert!(!env.contains("bootstrap_seed"), "{env}");
}

/// A seed an older build stored has no suite beside it: it reads back with
/// none, for phase 2 to treat as unrecorded. A version this build does not
/// know is refused, never guessed.
#[tokio::test]
async fn a_seed_without_a_recorded_suite_reads_as_unrecorded() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("n.toml");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let seed = StoredSecrets::encode_seed(&[4u8; 32]);

    std::fs::write(
        plaintext_path(&config),
        hex(format!(r#"{{"bootstrap_seed":"{seed}"}}"#).as_bytes()),
    )
    .unwrap();
    let store = create_secret_store(&plaintext_config(), &config).unwrap();
    let got = store.get_bootstrap_seed().await.unwrap().expect("seed");
    assert_eq!(got.seed, [4u8; 32]);
    assert_eq!(got.suite, None);

    std::fs::write(
        plaintext_path(&config),
        hex(format!(r#"{{"bootstrap_seed":"{seed}","bootstrap_seed_version":9}}"#).as_bytes()),
    )
    .unwrap();
    let store = create_secret_store(&plaintext_config(), &config).unwrap();
    let err = store.get_bootstrap_seed().await.unwrap_err();
    assert!(err.to_string().contains("version 9"), "{err}");
}

/// The plaintext envelope at `config`, decoded from its hex.
fn store_envelope(config: &Path) -> String {
    let stored = std::fs::read_to_string(plaintext_path(config)).unwrap();
    let stored = stored.trim();
    String::from_utf8(
        (0..stored.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&stored[i..i + 2], 16).unwrap())
            .collect(),
    )
    .unwrap()
}

#[test]
fn stored_secrets_debug_redacts_the_seed() {
    let env = StoredSecrets {
        secrets: Some(sample()),
        bootstrap_seed: Some(StoredSecrets::encode_seed(&[9u8; 32])),
        bootstrap_seed_version: None,
        other: Default::default(),
    };
    let dbg = format!("{env:?}");
    assert!(!dbg.contains("z6Mksigning_test"), "{dbg}");
    assert!(
        !dbg.contains(&StoredSecrets::encode_seed(&[9u8; 32])),
        "{dbg}"
    );
}

// ---- keyring (CI's keyring-required job) ----

/// Round-trip through the OS credential store. Skipped where there is none,
/// unless `KEYRING_TEST_REQUIRED=1` (CI on macOS, and Linux under
/// gnome-keyring), where a skip is a failure.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn keyring_round_trip_when_backend_available() {
    let required = std::env::var("KEYRING_TEST_REQUIRED").ok().as_deref() == Some("1");
    let secrets = SecretsConfig {
        keyring_service: format!("affinidi-webvh-test-{}", uuid::Uuid::new_v4()),
        ..SecretsConfig::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let store = match create_secret_store(&secrets, &dir.path().join("config.toml")) {
        Ok(s) => s,
        Err(e) => {
            assert!(
                !required,
                "KEYRING_TEST_REQUIRED=1 but backend unavailable: {e}"
            );
            eprintln!("skipping keyring test — backend unavailable: {e}");
            return;
        }
    };
    if let Err(e) = store.set(&sample()).await {
        assert!(
            !required,
            "KEYRING_TEST_REQUIRED=1 but backend refused write: {e}"
        );
        eprintln!("skipping keyring test — backend refused write: {e}");
        return;
    }
    let loaded = store.get().await.unwrap().expect("secrets present");
    assert_eq!(loaded.jwt_signing_key, "z6Mkjwt_test");
    store
        .set_bootstrap_seed(&[7u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap();
    assert_eq!(
        store.get_bootstrap_seed().await.unwrap().map(|s| s.seed),
        Some([7u8; 32])
    );
    store.clear_bootstrap_seed().await.unwrap();

    // The witness key-encryption key: its own account under the same
    // service, untouched by the envelope's writes.
    let kek_store = create_witness_kek_store(&secrets, &dir.path().join("config.toml")).unwrap();
    let kek = affinidi_secrets_resolver::secrets::Secret::generate_x25519(None, None).unwrap();
    let kek_result = kek_store.set(&kek).await;
    let kek_read = kek_store.get().await;
    store.set(&sample()).await.unwrap();
    let kek_after = kek_store.get().await;

    // Leave the operator's keyring tidy, whatever the assertions below say.
    let entry = keyring_core::Entry::new(&secrets.keyring_service, KEYRING_USER).unwrap();
    let _ = entry.delete_credential();
    let kek_entry =
        keyring_core::Entry::new(&secrets.keyring_service, witness_kek::KEYRING_USER).unwrap();
    let _ = kek_entry.delete_credential();

    kek_result.expect("set the witness key-encryption key");
    for read in [kek_read, kek_after] {
        let read = read.expect("read it").expect("held");
        assert_eq!(read.get_public_bytes(), kek.get_public_bytes());
    }
}

#[test]
fn the_plaintext_warning_is_logged_once_per_file() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.secrets.plaintext");
    let b = dir.path().join("b.secrets.plaintext");
    assert!(first_plaintext_open(&a));
    assert!(!first_plaintext_open(&a));
    assert!(first_plaintext_open(&b));
}

/// A member written by a newer release survives this release's writes of the
/// envelope (a rotation, an expiry sweep, the bootstrap seed).
#[tokio::test]
async fn members_this_release_does_not_know_survive_its_writes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("n.toml");
    // The plaintext backend stores the envelope hex-encoded.
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    std::fs::write(
        plaintext_path(&config),
        hex(br#"{"bootstrap_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","from_a_newer_release":{"k":"secret-value"}}"#),
    )
    .unwrap();
    let store = create_secret_store(&plaintext_config(), &config).unwrap();
    store.set(&sample()).await.unwrap();
    store.clear_bootstrap_seed().await.unwrap();
    store
        .set_bootstrap_seed(&[1u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap();

    let stored = std::fs::read_to_string(plaintext_path(&config)).unwrap();
    let stored = stored.trim();
    let raw = String::from_utf8(
        (0..stored.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&stored[i..i + 2], 16).unwrap())
            .collect(),
    )
    .unwrap();
    let env: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(env["from_a_newer_release"]["k"], "secret-value", "{raw}");
    assert!(env["secrets"].is_object(), "{raw}");

    let parsed = StoredSecrets::from_bytes(raw.as_bytes()).unwrap();
    let dbg = format!("{parsed:?}");
    assert!(dbg.contains("from_a_newer_release"), "{dbg}");
    assert!(!dbg.contains("secret-value"), "{dbg}");
}

/// A backend that pauses inside every read and write, so concurrent
/// read-modify-writes interleave if nothing orders them.
#[derive(Default)]
struct SlowBackend {
    bytes: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    hang_reads: bool,
}

type VtiFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, vti_common::error::AppError>> + Send + 'a>>;

impl SeedStore for SlowBackend {
    fn get(&self) -> VtiFuture<'_, Option<Vec<u8>>> {
        Box::pin(async move {
            if self.hang_reads {
                std::future::pending::<()>().await;
            }
            let bytes = self.bytes.lock().unwrap().clone();
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(bytes)
        })
    }

    fn set(&self, secret: &[u8]) -> VtiFuture<'_, ()> {
        let secret = secret.to_vec();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            *self.bytes.lock().unwrap() = Some(secret);
            Ok(())
        })
    }
}

/// A backend that accepts every write and keeps none. Counts them.
#[derive(Default)]
struct ForgetfulBackend(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl SeedStore for ForgetfulBackend {
    fn get(&self) -> VtiFuture<'_, Option<Vec<u8>>> {
        Box::pin(async { Ok(None) })
    }

    fn set(&self, _: &[u8]) -> VtiFuture<'_, ()> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

/// A backend whose first read after a write still answers with the version
/// before it.
#[derive(Default)]
struct LateBackend(std::sync::Mutex<LateEntry>);

#[derive(Default)]
struct LateEntry {
    stored: Option<Vec<u8>>,
    before: Option<Vec<u8>>,
    /// The next read answers with `before`.
    late: bool,
}

impl SeedStore for LateBackend {
    fn get(&self) -> VtiFuture<'_, Option<Vec<u8>>> {
        let mut entry = self.0.lock().unwrap();
        let bytes = if std::mem::take(&mut entry.late) {
            entry.before.take()
        } else {
            entry.stored.clone()
        };
        Box::pin(async { Ok(bytes) })
    }

    fn set(&self, secret: &[u8]) -> VtiFuture<'_, ()> {
        let mut entry = self.0.lock().unwrap();
        entry.before = entry.stored.replace(secret.to_vec());
        entry.late = true;
        Box::pin(async { Ok(()) })
    }
}

/// The write check waits for a store that shows a write a moment later.
#[tokio::test(start_paused = true)]
async fn the_write_check_waits_for_a_late_store() {
    let store = EnvelopeStore::new(
        Box::<LateBackend>::default(),
        format!("test entry {}", uuid::Uuid::new_v4()),
    );
    store.check_writable().await.unwrap();
}

/// The write check leaves the envelope as it was, with what a newer release
/// stored in it, and finds a backend that does not keep what it is given.
#[tokio::test(start_paused = true)]
async fn the_write_check_changes_nothing() {
    let before = br#"{"bootstrap_seed":"c2VlZA==","from_a_newer_release":"kept"}"#.to_vec();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(before.clone())));
    let store = EnvelopeStore::new(
        Box::new(SlowBackend {
            bytes: shared.clone(),
            hang_reads: false,
        }),
        format!("test entry {}", uuid::Uuid::new_v4()),
    );
    store.check_writable().await.unwrap();
    let value = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).unwrap();
    assert_eq!(
        value(shared.lock().unwrap().as_ref().unwrap()),
        value(&before)
    );

    // What it holds instead stays: the only write was the mark.
    let writes = std::sync::Arc::default();
    let store = EnvelopeStore::new(
        Box::new(ForgetfulBackend(std::sync::Arc::clone(&writes))),
        format!("test entry {}", uuid::Uuid::new_v4()),
    );
    let e = store.check_writable().await.unwrap_err().to_string();
    assert!(e.contains("did not give back"), "{e}");
    assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Writes of the keys and of the bootstrap seed, racing in one process, both
/// land: neither overwrites the other with the envelope it read first. Two
/// stores over the same entry share its write slot, as the stores the
/// service rebuilds do.
#[tokio::test]
async fn concurrent_envelope_writes_do_not_lose_each_other() {
    let shared = std::sync::Arc::new(std::sync::Mutex::new(None));
    let location = format!("test entry {}", uuid::Uuid::new_v4());
    let backend = || SlowBackend {
        bytes: shared.clone(),
        hang_reads: false,
    };
    let a = EnvelopeStore::new(Box::new(backend()), location.clone());
    let b = EnvelopeStore::new(Box::new(backend()), location.clone());
    let keys = sample();
    let (set, seed) = tokio::join!(
        a.set(&keys),
        b.set_bootstrap_seed(&[9u8; 32], SealedSuite::V2XWing)
    );
    set.unwrap();
    seed.unwrap();
    assert_eq!(
        a.get().await.unwrap().map(|s| s.signing_key.clone()),
        Some(keys.signing_key.clone())
    );
    assert_eq!(
        a.get_bootstrap_seed().await.unwrap().map(|s| s.seed),
        Some([9u8; 32])
    );

    let (cleared, set) = tokio::join!(b.clear_bootstrap_seed(), a.set(&keys));
    cleared.unwrap();
    set.unwrap();
    assert!(b.get_bootstrap_seed().await.unwrap().is_none());
    assert!(b.get().await.unwrap().is_some());
}

/// A backend read that never returns fails the update after the I/O bound,
/// releasing the entry's slot for the next one, and writes nothing.
#[tokio::test]
async fn a_wedged_backend_fails_the_update_and_frees_the_slot() {
    let location = format!("test entry {}", uuid::Uuid::new_v4());
    let shared = std::sync::Arc::new(std::sync::Mutex::new(None));
    let mut wedged = EnvelopeStore::new(
        Box::new(SlowBackend {
            bytes: shared.clone(),
            hang_reads: true,
        }),
        location.clone(),
    );
    wedged.io_timeout = Duration::from_millis(50);
    let err = wedged.set(&sample()).await.unwrap_err();
    assert!(
        matches!(err, AppError::SecretStore(ref m) if m.contains("timed out")),
        "{err:?}"
    );
    assert!(shared.lock().unwrap().is_none(), "nothing was written");

    let next = EnvelopeStore::new(
        Box::new(SlowBackend {
            bytes: shared.clone(),
            hang_reads: false,
        }),
        location,
    );
    next.set_bootstrap_seed(&[3u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap();
    assert_eq!(
        next.get_bootstrap_seed().await.unwrap().map(|s| s.seed),
        Some([3u8; 32])
    );
}

/// A waiter gives up once the update wait passes rather than queueing
/// indefinitely behind a slow update of the same entry.
#[tokio::test]
async fn a_waiter_gives_up_after_the_update_wait() {
    let location = format!("test entry {}", uuid::Uuid::new_v4());
    let slot = envelope_write_slot(&location);
    let held = slot.lock().await;
    let mut store = EnvelopeStore::new(Box::new(SlowBackend::default()), location);
    store.wait = Duration::from_millis(50);
    let err = store
        .set_bootstrap_seed(&[1u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::SecretStore(ref m) if m.contains("waiting")),
        "{err:?}"
    );
    drop(held);
    store
        .set_bootstrap_seed(&[1u8; 32], SealedSuite::V2XWing)
        .await
        .unwrap();
}

#[test]
fn the_envelope_location_names_its_entry() {
    let p = Path::new("/etc/svc/config.toml");
    assert_eq!(
        envelope_location(&plaintext_config(), p),
        format!("file {}", plaintext_path(p).display())
    );
    let aws = SecretsConfig {
        aws_secret_name: Some("svc-secrets".into()),
        ..SecretsConfig::default()
    };
    assert_eq!(envelope_location(&aws, p), "AWS secret \"svc-secrets\"");
    assert_ne!(
        envelope_location(&aws, p),
        witness_kek_location(&aws, p),
        "the key-encryption key's entry is separate"
    );
}

/// The derived wipe reaches every key the envelope holds, retired ones and
/// the bootstrap seed included; it is what runs when one is dropped.
#[test]
fn zeroize_clears_every_key() {
    use zeroize::Zeroize;
    let mut keys = sample();
    keys.retired.push(RetiredKeys {
        ka_kid: "did:example:a#key-2".into(),
        key_agreement_key: "z6LSretired".into(),
        signing_kid: "did:example:a#key-1".into(),
        signing_key: "z6Mkretired".into(),
        operating_keys: Default::default(),
        expires_at: None,
    });
    let mut env = StoredSecrets {
        secrets: Some(keys),
        bootstrap_seed: Some("seed".into()),
        bootstrap_seed_version: None,
        other: Default::default(),
    };
    env.zeroize();
    assert!(env.bootstrap_seed.is_none());
    assert!(env.secrets.is_none());

    let mut keys = sample();
    keys.vta_credential = Some("credential".into());
    keys.zeroize();
    assert!(keys.signing_key.is_empty());
    assert!(keys.key_agreement_key.is_empty());
    assert!(keys.jwt_signing_key.is_empty());
    assert!(keys.vta_credential.is_none());
}
