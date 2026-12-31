//! Re-run safety scan for non-interactive setup.
//!
//! Mirrors the mediator-setup wizard's `inspect_existing` / `refuse_overwrite`
//! pattern. Before any headless setup path overwrites a live deployment,
//! we probe the configured secret backend for an existing `ServerSecrets`
//! entry. If one exists we refuse (exit 4) unless `--force-reprovision`
//! is set.
//!
//! Why scan secrets instead of just checking for `config.toml`? Because
//! the config file is recoverable from `config.toml.bak` (the interactive
//! wizard already does that); the *credentials* are not. Silently
//! rotating them invalidates issued JWTs and breaks active VTA sessions.

use std::path::Path;

use crate::server::config::SecretsConfig;
use crate::server::error::AppError;
use crate::server::secret_store::{OperatingKey, ServerSecrets, create_secret_store};

/// Outcome of probing a configured secret backend.
#[derive(Debug)]
pub struct ProvisionedScan {
    /// `true` when [`ServerSecrets`] were found — a live deployment.
    pub has_secrets: bool,
    /// `true` when the secret backend held a bootstrap seed (an offline
    /// phase 1 is mid-flight). Distinct from a fully provisioned install.
    pub has_bootstrap_seed: bool,
    /// `true` when a config file already exists at the recipe's
    /// `output.config_path`. Cheap local check; the wizard backs it up
    /// before overwriting.
    pub config_file_exists: bool,
}

impl ProvisionedScan {
    /// Treat as "provisioned" only when real credentials exist. A
    /// half-finished phase 1 (seed only) is not blocking — operators
    /// re-running phase 1 expect to overwrite their own state.
    pub fn is_provisioned(&self) -> bool {
        self.has_secrets
    }
}

/// Read the configured backend, without writing. An error when it cannot be
/// read: then setup cannot tell whether a service's keys are in it, nor store
/// new ones there.
pub async fn inspect_existing(
    secrets_config: &SecretsConfig,
    config_path: &Path,
) -> Result<ProvisionedScan, AppError> {
    let store = create_secret_store(secrets_config, config_path)?;
    Ok(ProvisionedScan {
        // `uninstall` leaves an entry with empty keys where it cannot delete.
        has_secrets: store
            .get()
            .await?
            .is_some_and(|secrets| !secrets.signing_key.is_empty()),
        has_bootstrap_seed: matches!(store.get_bootstrap_seed().await, Ok(Some(_))),
        config_file_exists: config_path.exists(),
    })
}

/// What setup checks before it has keys made, by the VTA or by itself: that it
/// can write the config, and that the secret store can be read, holds no
/// service's keys yet (unless `replace`), and takes and gives back an entry.
/// Keys that cannot be stored afterwards are lost.
pub async fn check_before_provisioning(
    secrets_config: &SecretsConfig,
    config_path: &Path,
    replace: bool,
) -> Result<(), AppError> {
    let stopped = |what: String| {
        AppError::Config(format!("{what}. Setup stopped before any keys were made."))
    };
    check_config_writable(config_path).map_err(|e| {
        stopped(format!(
            "the config cannot be written to {}: {e}",
            config_path.display()
        ))
    })?;
    let scan = inspect_existing(secrets_config, config_path)
        .await
        .map_err(|e| stopped(format!("the secret store cannot be read: {e}")))?;
    if scan.is_provisioned() && !replace {
        return Err(refuse_overwrite(config_path, &scan));
    }
    let store = create_secret_store(secrets_config, config_path)?;
    eprintln!("  Checking that the secret store keeps an entry (up to about 30 seconds)...");
    store.check_writable().await.map_err(|e| {
        stopped(format!(
            "the secret store cannot keep the keys: {e}. The entry may still hold a test mark, \
                 which does no harm"
        ))
    })
}

/// What the second step of an offline setup checks before it writes anything:
/// the store holds no other service's keys, unless the first step was told that
/// they may be replaced (`replace`). They can have been stored since that step.
/// The bundle's own keys, `signing_key` and `operating_keys`, are there when the
/// step is repeated after it failed part-way; anything beyond them was stored by
/// a service that has run since.
pub async fn check_before_completing(
    secrets_config: &SecretsConfig,
    config_path: &Path,
    signing_key: &str,
    operating_keys: &[OperatingKey],
    replace: bool,
) -> Result<(), AppError> {
    let stored = create_secret_store(secrets_config, config_path)?
        .get()
        .await?;
    let of_the_bundle = |stored: &ServerSecrets| {
        stored.signing_key == signing_key
            && stored.retired.is_empty()
            && stored.operating_keys.unreadable_count() == 0
            && stored
                .operating_keys
                .iter()
                .all(|held| operating_keys.iter().any(|key| key.kid == held.kid))
    };
    match stored {
        Some(stored) if !replace && !stored.signing_key.is_empty() && !of_the_bundle(&stored) => {
            Err(AppError::Config(
                "refusing to overwrite the keys of a service: the secret store holds other keys \
                 under this name. Nothing was written. Prepare the offline setup again, with \
                 another name for the secret store entry, or stop that service and add \
                 --force-reprovision to setup-offline-prepare"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

/// Whether setup will be able to write `config_path`. Creates its directory,
/// and leaves an existing file as it is.
fn check_config_writable(config_path: &Path) -> std::io::Result<()> {
    if config_path.exists() {
        return std::fs::OpenOptions::new()
            .write(true)
            .open(config_path)
            .map(drop);
    }
    let dir = match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(dir)?;
    let probe = dir.join(format!(".setup-check-{}", uuid::Uuid::new_v4()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    std::fs::remove_file(probe)
}

/// Write a file setup makes (the config, or an offline setup's state). It may
/// hold a secret store's credential, so a new one is readable by its owner
/// only. An existing one keeps its rights.
pub fn write_setup_file(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;

    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Refuse to overwrite. Prints a stable-formatted message to stderr so
/// CI scripts can grep for it, and returns an error suitable for
/// bubbling up to the binary's exit-code mapper.
pub fn refuse_overwrite(config_path: &Path, scan: &ProvisionedScan) -> AppError {
    eprintln!();
    eprintln!("  ┌─ REFUSING TO OVERWRITE PROVISIONED INSTALL ────────────");
    eprintln!("  │ Existing setup detected:");
    if scan.config_file_exists {
        eprintln!("  │   - config file: {}", config_path.display());
    }
    if scan.has_secrets {
        eprintln!("  │   - the secret store holds a service's keys under this name");
    }
    if scan.has_bootstrap_seed {
        eprintln!("  │   - secret store contains a pending bootstrap seed");
    }
    eprintln!("  │");
    eprintln!("  │ Replacing them:");
    eprintln!("  │   - stops the service that uses them, and its keys are lost,");
    eprintln!("  │   - invalidates any JWT this service has issued,");
    eprintln!("  │   - breaks the active VTA session,");
    eprintln!("  │   - requires every authenticated client to re-auth.");
    eprintln!("  │");
    eprintln!("  │ Options:");
    eprintln!("  │   - run setup again and give the secret store entry another name");
    eprintln!("  │     (for the OS keyring: another service name), or");
    eprintln!("  │   - stop that service and re-run with --force-reprovision to replace them");
    eprintln!("  │     (with a recipe, config.toml is backed up to config.toml.bak), or");
    eprintln!("  │   - run `uninstall` first to teardown the existing deployment.");
    eprintln!("  └────────────────────────────────────────────────────────");
    eprintln!();
    AppError::Config(format!(
        "refusing to overwrite provisioned install at {}",
        config_path.display()
    ))
}

/// The exit code of an interactive setup that failed with `error`.
pub fn wizard_exit_code(error: &impl std::fmt::Display) -> i32 {
    if error.to_string().contains("refusing to overwrite") {
        super::EXIT_REPROVISION_REFUSED
    } else {
        1
    }
}

/// Back up `config.toml` to `config.toml.bak` before overwriting. The
/// interactive wizard does the same — keep the file-level recovery path
/// identical so operators can roll back from the same `.bak` extension
/// regardless of which entry point ran.
pub fn back_up_config(config_path: &Path) -> std::io::Result<()> {
    if !config_path.exists() {
        return Ok(());
    }
    let bak = config_path.with_extension(
        config_path
            .extension()
            .map(|e| format!("{}.bak", e.to_string_lossy()))
            .unwrap_or_else(|| "bak".to_string()),
    );
    std::fs::copy(config_path, &bak)?;
    eprintln!(
        "  Existing {} backed up to {} before re-provisioning.",
        config_path.display(),
        bak.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Uninstall
// ---------------------------------------------------------------------------

/// Delete every webvh-managed entry from the configured secret store
/// and remove the local config + companion files. Mirrors the
/// mediator-setup wizard's `run_uninstall`.
///
/// Returns the list of removed entries (for caller-side reporting) on
/// success. The caller is responsible for the interactive `DELETE`
/// confirmation in non-`yes` mode; this helper assumes confirmation has
/// already been obtained.
pub async fn run_uninstall_unchecked(
    secrets_config: &SecretsConfig,
    config_path: &Path,
    companion_files: &[&Path],
) -> Result<UninstallReport, AppError> {
    let mut report = UninstallReport::default();

    let store = create_secret_store(secrets_config, config_path)?;

    // Drop ServerSecrets — overwrite with an empty struct so the backend's
    // `set` path runs and any backend-specific cleanup happens. Some
    // backends (plaintext-in-config) treat empty as "remove this".
    //
    // Bootstrap seed clears via the trait method (no separate "delete"
    // primitive, but `clear_bootstrap_seed` does the right thing).
    if let Ok(Some(_)) = store.get().await {
        // Best-effort: write an empty ServerSecrets to force the backend
        // to either remove the entry or zero it out. For backends that
        // don't support empty (e.g. AWS where the entry must be deleted
        // outside-the-API), we surface the warning but continue.
        let blank = ServerSecrets {
            signing_key: String::new(),
            key_agreement_key: String::new(),
            jwt_signing_key: String::new(),
            vta_credential: None,
            retired: Vec::new(),
            operating_keys: Default::default(),
        };
        if let Err(e) = store.set(&blank).await {
            eprintln!("  Warning: could not clear ServerSecrets ({e})");
            report.secrets_cleared = false;
        } else {
            report.secrets_cleared = true;
        }
    }

    if let Err(e) = store.clear_bootstrap_seed().await {
        eprintln!("  Warning: could not clear bootstrap seed ({e})");
    } else {
        report.seed_cleared = true;
    }

    // Local files
    if config_path.exists() {
        match std::fs::remove_file(config_path) {
            Ok(()) => report.files_removed.push(config_path.to_path_buf()),
            Err(e) => eprintln!("  Warning: could not remove {}: {e}", config_path.display()),
        }
    }
    // `config.toml.bak` too — leaving it behind is misleading after teardown.
    let bak = config_path.with_extension(
        config_path
            .extension()
            .map(|e| format!("{}.bak", e.to_string_lossy()))
            .unwrap_or_else(|| "bak".to_string()),
    );
    if bak.exists()
        && let Ok(()) = std::fs::remove_file(&bak)
    {
        report.files_removed.push(bak);
    }

    for path in companion_files {
        if path.exists()
            && let Ok(()) = std::fs::remove_file(path)
        {
            report.files_removed.push(path.to_path_buf());
        }
    }

    Ok(report)
}

#[derive(Debug, Default)]
pub struct UninstallReport {
    pub secrets_cleared: bool,
    pub seed_cleared: bool,
    pub files_removed: Vec<std::path::PathBuf>,
}

/// Prompt the operator to type `DELETE` to confirm uninstall. Returns
/// `true` when confirmed. The CI path passes `--yes` and skips this.
#[cfg(feature = "setup-wizard")]
pub fn prompt_uninstall_confirmation(config_path: &Path) -> Result<bool, AppError> {
    use dialoguer::Input;

    eprintln!();
    eprintln!("  ┌─ UNINSTALL ───────────────────────────────────────────");
    eprintln!("  │ This will:");
    eprintln!("  │   - delete ServerSecrets from the configured backend,");
    eprintln!("  │   - clear any pending bootstrap seed,");
    eprintln!(
        "  │   - remove {} (and .bak if present).",
        config_path.display()
    );
    eprintln!("  │");
    eprintln!("  │ DIDs in the local store, ACL entries, and the data");
    eprintln!("  │ directory are NOT removed — delete those manually if");
    eprintln!("  │ you want a clean slate.");
    eprintln!("  └────────────────────────────────────────────────────────");
    eprintln!();

    let typed: String = Input::new()
        .with_prompt("Type DELETE to confirm")
        .default(String::new())
        .allow_empty(true)
        .interact_text()
        .map_err(|e| AppError::Config(format!("input error: {e}")))?;
    Ok(typed.trim() == "DELETE")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::secret_store::OperatingKeyRole;
    use std::path::PathBuf;

    #[test]
    fn provisioned_scan_only_flags_when_secrets_present() {
        let s = ProvisionedScan {
            has_secrets: false,
            has_bootstrap_seed: true,
            config_file_exists: true,
        };
        assert!(!s.is_provisioned());
        let s = ProvisionedScan {
            has_secrets: true,
            has_bootstrap_seed: false,
            config_file_exists: false,
        };
        assert!(s.is_provisioned());
    }

    /// Every file beside a config, with its text.
    #[cfg(unix)]
    fn files(dir: &Path) -> Vec<(String, String)> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read_to_string(path).unwrap())
            })
            .collect();
        files.sort();
        files
    }

    fn file_store() -> SecretsConfig {
        toml::from_str("backend = \"plaintext\"\nconfirm_plaintext = true\n").unwrap()
    }

    fn keys() -> ServerSecrets {
        ServerSecrets {
            signing_key: "z-signing".into(),
            key_agreement_key: "z-agreement".into(),
            jwt_signing_key: "z-jwt".into(),
            vta_credential: None,
            retired: Vec::new(),
            operating_keys: Default::default(),
        }
    }

    /// A new config directory is made, and the check leaves no keys behind.
    #[tokio::test]
    async fn a_new_setup_passes_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join("config.toml");
        for _ in 0..2 {
            check_before_provisioning(&file_store(), &path, false)
                .await
                .unwrap();
        }
        assert!(!path.exists());
        let scan = inspect_existing(&file_store(), &path).await.unwrap();
        assert!(!scan.is_provisioned());
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    /// A service's keys are replaced only when asked for, and the check itself
    /// keeps them.
    #[tokio::test]
    async fn the_check_keeps_the_keys_of_a_service() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = create_secret_store(&file_store(), &path).unwrap();
        store.set(&keys()).await.unwrap();
        let refused = check_before_provisioning(&file_store(), &path, false)
            .await
            .unwrap_err();
        assert_eq!(
            wizard_exit_code(&refused),
            crate::server::setup_recipe::EXIT_REPROVISION_REFUSED
        );
        check_before_provisioning(&file_store(), &path, true)
            .await
            .unwrap();
        let kept = store.get().await.unwrap().unwrap();
        assert_eq!(kept.signing_key, "z-signing");
    }

    /// An offline setup is completed over its own keys (the step repeated), and
    /// over another service's only when its preparation was told so.
    #[tokio::test]
    async fn an_offline_setup_keeps_the_keys_of_another_service() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let complete = async |key: &str, replace| {
            check_before_completing(&file_store(), &path, key, &[], replace).await
        };
        complete("z-new", false).await.unwrap();
        let store = create_secret_store(&file_store(), &path).unwrap();
        store.set(&keys()).await.unwrap();
        complete("z-signing", false).await.unwrap();
        complete("z-new", true).await.unwrap();
        let refused = complete("z-new", false).await.unwrap_err();
        assert_eq!(
            wizard_exit_code(&refused),
            crate::server::setup_recipe::EXIT_REPROVISION_REFUSED
        );

        // The bundle's service has run since, and got a key the bundle lacks.
        let added = OperatingKey {
            kid: "did:example:service#key-9".into(),
            role: OperatingKeyRole::Operational,
            key_type: vta_sdk::keys::KeyType::Ed25519,
            private: "z-added".into(),
        };
        let mut later = keys();
        later.operating_keys = vec![added.clone()].into();
        store.set(&later).await.unwrap();
        complete("z-signing", false).await.unwrap_err();
        check_before_completing(&file_store(), &path, "z-signing", &[added], false)
            .await
            .unwrap();
    }

    /// A store that cannot be read is not an empty one, also when its keys may
    /// be replaced; and a config that cannot be written stops setup.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_cannot_be_read_or_written_stops_setup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        check_before_provisioning(&file_store(), &path, false)
            .await
            .unwrap();
        let entry = dir.path().join(&files(dir.path())[0].0);
        std::fs::write(&entry, "not an entry").unwrap();
        for replace in [false, true] {
            let e = check_before_provisioning(&file_store(), &path, replace)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("cannot be read"), "{e}");
            assert!(e.contains("before any keys were made"), "{e}");
        }
        assert_eq!(std::fs::read_to_string(&entry).unwrap(), "not an entry");

        // Its directory is a file.
        let e = check_before_provisioning(&file_store(), &entry.join("config.toml"), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot be written"), "{e}");
    }

    /// A new file is its owner's only; an existing one keeps its rights.
    #[cfg(unix)]
    #[test]
    fn a_setup_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join("config.toml");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        write_setup_file(&path, "a longer text").unwrap();
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_setup_file(&path, "short").unwrap();
        assert_eq!(mode(), 0o640);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "short");
    }

    #[test]
    fn back_up_config_skips_missing_file() {
        // Verifies the no-op branch doesn't error on a fresh install.
        let p = PathBuf::from("/tmp/__webvh_does_not_exist__/config.toml");
        back_up_config(&p).expect("missing file is a no-op");
    }
}
