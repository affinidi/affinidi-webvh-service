//! `[store]`: the storage backend selection and its environment overrides.

use crate::server::error::AppError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::env::parse_env_bool;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Redis connection URL (e.g. `redis://localhost:6379`). Used by `store-redis` backend.
    pub redis_url: Option<String>,
    /// DynamoDB table name prefix (default: `"webvh"`). Used by `store-dynamodb` backend.
    pub dynamodb_table_prefix: Option<String>,
    /// AWS region for DynamoDB. Used by the `store-dynamodb` and
    /// `store-dynamodb-single` backends.
    pub dynamodb_region: Option<String>,
    /// The one table the `store-dynamodb-single` backend keeps everything in.
    /// Required by that backend. The table must already exist: the backend
    /// neither creates nor describes it.
    pub dynamodb_table_name: Option<String>,
    /// Namespace for `store-dynamodb-single`'s rows. When set, a row's
    /// partition key is `{namespace}#{keyspace}`, so several stores can share
    /// a table without sharing rows; unset, it is the bare keyspace name.
    /// ASCII letters, digits, `_`, `-` and `.`; at most 32 characters.
    pub dynamodb_key_namespace: Option<String>,
    /// Strongly consistent reads for `store-dynamodb-single`. Unset means
    /// `true`; `false` reads at half the capacity, but a read may miss a
    /// write that just completed.
    pub dynamodb_consistent_reads: Option<bool>,
    /// How a table the `store-dynamodb` backend creates is billed:
    /// `pay_per_request` (the default, on-demand) or
    /// `provisioned:<read units>:<write units>`. Tables that already exist
    /// are left as they are.
    pub dynamodb_billing_mode: Option<String>,
    /// Whether the `store-dynamodb` backend creates a missing table (the
    /// default) or refuses to start using it. Set `false` where tables are
    /// provisioned ahead (Terraform, CloudFormation) and the service's role
    /// has no `dynamodb:CreateTable`.
    pub dynamodb_auto_create: Option<bool>,
    /// GCP project ID for Firestore. Used by `store-firestore` backend.
    pub firestore_project: Option<String>,
    /// Firestore database name (default: `"(default)"`). Used by `store-firestore` backend.
    pub firestore_database: Option<String>,
    /// Azure Cosmos DB connection string. Used by `store-cosmosdb` backend.
    pub cosmosdb_connection_string: Option<String>,
    /// Cosmos DB database name (default: `"webvh"`). Used by `store-cosmosdb` backend.
    pub cosmosdb_database: Option<String>,
    /// Cosmos DB container holding every keyspace (default: `"kv"`), so a
    /// batch can be one transactional batch. Created, partitioned on `/pk`,
    /// if missing. Used by `store-cosmosdb` backend.
    pub cosmosdb_container: Option<String>,
    /// Azure region name for Cosmos DB routing (e.g. `"eastus"`, `"westeurope"`,
    /// or display form `"West US 2"`). Defaults to `"eastus"` when unset. The
    /// SDK normalizes the name; see `azure_data_cosmos::Region` for the list
    /// of well-known regions.
    pub cosmosdb_region: Option<String>,
}

// `redis_url` and `cosmosdb_connection_string` can carry credentials; the
// other backend fields are non-sensitive identifiers. Manual Debug keeps
// startup-config logging from leaking the credential-bearing URLs.
impl std::fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreConfig")
            .field("data_dir", &self.data_dir)
            .field("redis_url", &self.redis_url.as_ref().map(|_| "<redacted>"))
            .field("dynamodb_table_prefix", &self.dynamodb_table_prefix)
            .field("dynamodb_region", &self.dynamodb_region)
            .field("dynamodb_table_name", &self.dynamodb_table_name)
            .field("dynamodb_key_namespace", &self.dynamodb_key_namespace)
            .field("dynamodb_consistent_reads", &self.dynamodb_consistent_reads)
            .field("dynamodb_billing_mode", &self.dynamodb_billing_mode)
            .field("dynamodb_auto_create", &self.dynamodb_auto_create)
            .field("firestore_project", &self.firestore_project)
            .field("firestore_database", &self.firestore_database)
            .field(
                "cosmosdb_connection_string",
                &self
                    .cosmosdb_connection_string
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("cosmosdb_database", &self.cosmosdb_database)
            .field("cosmosdb_container", &self.cosmosdb_container)
            .field("cosmosdb_region", &self.cosmosdb_region)
            .finish()
    }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("data/did-hosting-server")
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            redis_url: None,
            dynamodb_table_prefix: None,
            dynamodb_region: None,
            dynamodb_table_name: None,
            dynamodb_key_namespace: None,
            dynamodb_consistent_reads: None,
            dynamodb_billing_mode: None,
            dynamodb_auto_create: None,
            firestore_project: None,
            firestore_database: None,
            cosmosdb_connection_string: None,
            cosmosdb_database: None,
            cosmosdb_container: None,
            cosmosdb_region: None,
        }
    }
}

/// A [`StoreConfig`] at `data_dir` with the store environment overrides
/// applied, as a service's own config load would apply them.
///
/// Setup has no config file yet, so it builds its store config here: a backend
/// that takes its table or connection from the environment would otherwise
/// open (and record in the new config) a store the running service does not
/// use. Each of `prefixes` is one [`apply_store_env_overrides`] takes, applied
/// in order, so a later one wins.
pub fn store_config_with_env(
    data_dir: PathBuf,
    prefixes: &[&str],
) -> Result<StoreConfig, AppError> {
    let mut store = StoreConfig {
        data_dir,
        ..StoreConfig::default()
    };
    for prefix in prefixes {
        apply_store_env_overrides(prefix, &mut store)?;
    }
    Ok(store)
}

/// `config` as the TOML setup writes to the new config file, without store
/// credentials.
///
/// Setup's stores come from [`store_config_with_env`], so a Redis URL or a
/// Cosmos DB connection string in them is the operator's environment variable.
/// Both can carry a password: they stay in the environment, where the service
/// reads them again, and are never copied to disk.
pub fn setup_config_toml<T: Serialize>(config: &T) -> Result<String, toml::ser::Error> {
    let mut doc = toml::Table::try_from(config)?;
    let mut held_credentials = false;
    for store in ["store", "witness_store"] {
        if let Some(store) = doc.get_mut(store).and_then(toml::Value::as_table_mut) {
            for key in ["redis_url", "cosmosdb_connection_string"] {
                held_credentials |= store.remove(key).is_some();
            }
        }
    }
    if held_credentials {
        toml::to_string_pretty(&doc)
    } else {
        toml::to_string_pretty(config)
    }
}

/// Apply the `{prefix}_*` store overrides (`_DATA_DIR`, `_REDIS_URL`,
/// `_DYNAMODB_TABLE_PREFIX`, …) to one [`StoreConfig`].
///
/// [`apply_env_overrides`](super::apply_env_overrides) calls it with `{PREFIX}_STORE`; a binary with a
/// second store calls it once more with that store's own prefix (the daemon's
/// `[witness_store]` reads `DAEMON_WITNESS_STORE_*`).
pub fn apply_store_env_overrides(prefix: &str, store: &mut StoreConfig) -> Result<(), AppError> {
    macro_rules! env_opt {
        ($var:expr, $field:expr) => {
            if let Ok(v) = std::env::var($var) {
                $field = Some(v);
            }
        };
    }
    let store_data_dir_var = format!("{prefix}_DATA_DIR");
    if let Ok(data_dir) = std::env::var(&store_data_dir_var) {
        store.data_dir = PathBuf::from(data_dir);
    }
    env_opt!(&format!("{prefix}_REDIS_URL"), store.redis_url);
    env_opt!(
        &format!("{prefix}_DYNAMODB_TABLE_PREFIX"),
        store.dynamodb_table_prefix
    );
    env_opt!(&format!("{prefix}_DYNAMODB_REGION"), store.dynamodb_region);
    env_opt!(
        &format!("{prefix}_DYNAMODB_TABLE_NAME"),
        store.dynamodb_table_name
    );
    env_opt!(
        &format!("{prefix}_DYNAMODB_KEY_NAMESPACE"),
        store.dynamodb_key_namespace
    );
    let consistent_reads_var = format!("{prefix}_DYNAMODB_CONSISTENT_READS");
    if let Ok(v) = std::env::var(&consistent_reads_var) {
        store.dynamodb_consistent_reads = Some(parse_env_bool(&consistent_reads_var, &v)?);
    }
    env_opt!(
        &format!("{prefix}_DYNAMODB_BILLING_MODE"),
        store.dynamodb_billing_mode
    );
    let auto_create_var = format!("{prefix}_DYNAMODB_AUTO_CREATE");
    if let Ok(v) = std::env::var(&auto_create_var) {
        store.dynamodb_auto_create = Some(parse_env_bool(&auto_create_var, &v)?);
    }
    env_opt!(
        &format!("{prefix}_FIRESTORE_PROJECT"),
        store.firestore_project
    );
    env_opt!(
        &format!("{prefix}_FIRESTORE_DATABASE"),
        store.firestore_database
    );
    env_opt!(
        &format!("{prefix}_COSMOSDB_CONNECTION_STRING"),
        store.cosmosdb_connection_string
    );
    env_opt!(
        &format!("{prefix}_COSMOSDB_DATABASE"),
        store.cosmosdb_database
    );
    env_opt!(
        &format!("{prefix}_COSMOSDB_CONTAINER"),
        store.cosmosdb_container
    );
    env_opt!(&format!("{prefix}_COSMOSDB_REGION"), store.cosmosdb_region);
    Ok(())
}

// `std::env::set_var` / `remove_var` are `unsafe` in edition 2024; these tests
// set variables no other test reads.
#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    /// Set `vars` around `f`. Each test uses a prefix of its own, so tests
    /// running in parallel never see one another's.
    fn with_vars<T>(vars: &[(&str, &str)], f: impl FnOnce() -> T) -> T {
        // SAFETY: test-only, and only the calling test touches these names.
        unsafe { vars.iter().for_each(|(k, v)| std::env::set_var(k, v)) };
        let out = f();
        unsafe { vars.iter().for_each(|(k, _)| std::env::remove_var(k)) };
        out
    }

    #[test]
    fn env_overrides_set_the_single_table_fields() {
        let store = with_vars(
            &[
                ("TEST_STORE_ENV_A_DYNAMODB_TABLE_NAME", "tbl"),
                ("TEST_STORE_ENV_A_DYNAMODB_KEY_NAMESPACE", "witness"),
                ("TEST_STORE_ENV_A_DYNAMODB_CONSISTENT_READS", "false"),
            ],
            || store_config_with_env(PathBuf::from("/d"), &["TEST_STORE_ENV_A"]),
        )
        .expect("valid overrides");
        assert_eq!(store.dynamodb_table_name.as_deref(), Some("tbl"));
        assert_eq!(store.dynamodb_key_namespace.as_deref(), Some("witness"));
        assert_eq!(store.dynamodb_consistent_reads, Some(false));
        assert_eq!(store.data_dir, PathBuf::from("/d"));
    }

    /// A typo must not silently weaken consistency.
    #[test]
    fn an_unparseable_consistent_reads_override_is_refused() {
        let result = with_vars(
            &[("TEST_STORE_ENV_B_DYNAMODB_CONSISTENT_READS", "flase")],
            || store_config_with_env(PathBuf::from("/d"), &["TEST_STORE_ENV_B"]),
        );
        assert!(
            matches!(&result, Err(AppError::Config(m)) if m.contains("CONSISTENT_READS")),
            "{result:?}"
        );
    }

    #[test]
    fn store_config_with_env_applies_the_prefixes_in_order() {
        let store = with_vars(
            &[
                ("TEST_STORE_ENV_C1_DYNAMODB_TABLE_NAME", "first"),
                ("TEST_STORE_ENV_C1_DYNAMODB_REGION", "eu-west-1"),
                ("TEST_STORE_ENV_C2_DYNAMODB_TABLE_NAME", "second"),
            ],
            || {
                store_config_with_env(
                    PathBuf::from("/d"),
                    &["TEST_STORE_ENV_C1", "TEST_STORE_ENV_C2"],
                )
            },
        )
        .expect("valid overrides");
        assert_eq!(store.dynamodb_table_name.as_deref(), Some("second"));
        assert_eq!(store.dynamodb_region.as_deref(), Some("eu-west-1"));
    }

    #[test]
    fn the_single_table_fields_are_read_from_toml_and_optional() {
        let store: StoreConfig = toml::from_str(
            r#"
            dynamodb_table_name = "webvh"
            dynamodb_key_namespace = "witness"
            dynamodb_consistent_reads = false
            "#,
        )
        .expect("parse");
        assert_eq!(store.dynamodb_table_name.as_deref(), Some("webvh"));
        assert_eq!(store.dynamodb_key_namespace.as_deref(), Some("witness"));
        assert_eq!(store.dynamodb_consistent_reads, Some(false));

        let old: StoreConfig = toml::from_str("").expect("parse");
        assert_eq!(old.dynamodb_table_name, None);
        assert_eq!(old.dynamodb_consistent_reads, None);
    }

    /// Credentials given in the environment reach the store setup opens, and
    /// never the file it writes.
    #[test]
    fn setup_config_toml_leaves_store_credentials_out() {
        #[derive(Serialize)]
        struct Config {
            store: StoreConfig,
            witness_store: StoreConfig,
        }
        let open = |prefix: &str| store_config_with_env(PathBuf::from("/d"), &[prefix]);
        let (store, witness_store) = with_vars(
            &[
                ("TEST_STORE_ENV_D_REDIS_URL", "redis://u:hunter2@h"),
                ("TEST_STORE_ENV_D_DYNAMODB_TABLE_NAME", "tbl"),
                (
                    "TEST_STORE_ENV_E_COSMOSDB_CONNECTION_STRING",
                    "AccountKey=hunter2",
                ),
            ],
            || (open("TEST_STORE_ENV_D"), open("TEST_STORE_ENV_E")),
        );
        let config = Config {
            store: store.expect("valid"),
            witness_store: witness_store.expect("valid"),
        };
        assert!(config.store.redis_url.is_some());

        let written = setup_config_toml(&config).expect("serialise");

        assert!(!written.contains("hunter2"), "{written}");
        let doc: toml::Table = toml::from_str(&written).expect("valid TOML");
        assert_eq!(doc["store"]["dynamodb_table_name"].as_str(), Some("tbl"));
        assert_eq!(doc["witness_store"]["data_dir"].as_str(), Some("/d"));
    }
}
