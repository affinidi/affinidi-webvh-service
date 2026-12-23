//! Single-table DynamoDB storage backend.
//!
//! Consolidates the table-per-keyspace layout of the `store-dynamodb`
//! backend into a **single externally-provisioned** DynamoDB
//! table with a composite key. The table must exist before the service
//! starts — this backend performs **no `DescribeTable`/`CreateTable`**
//! calls and therefore requires no table-management IAM permissions at
//! runtime.
//!
//! # Schema
//!
//! ```text
//! pk  : String (HASH)   — keyspace name          e.g. "dids", "sessions"
//! sk  : String (RANGE)  — the record key          e.g. "did:tenant/alice"
//! val : Binary          — JSON or raw value bytes (unchanged from multi-table)
//! ```
//!
//! # Why a sort key
//!
//! The multi-table backend's `prefix_iter_raw` runs a full-table
//! `Scan` because `pk` is the only attribute. A composite `(pk, sk)`
//! turns every prefix listing into a partition-scoped
//! `Query(pk = :ks AND begins_with(sk, :prefix))` — server-side,
//! bounded to one partition, no client-side filtering.
//!
//! # UTF-8 keys
//!
//! Every keyspace key in the workspace is constructed with
//! `format!("prefix:{}", …)` and is therefore valid UTF-8. This
//! backend enforces that invariant at the boundary: any non-UTF-8
//! key returns [`AppError::Store`] rather than silently corrupting
//! via `from_utf8_lossy`.
//!
//! # Batch limits
//!
//! A batch is one `TransactWriteItems`: at most 100 writes and 4 MB. A larger
//! one is refused before anything is sent, as every bounded backend refuses it
//! (see [`super::Store::batch`]); `commit_in_parts` splits it instead, for bulk
//! loads that are safe to re-run.

use std::collections::HashMap;
use std::sync::Arc;

use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_dynamodb::operation::delete_item::DeleteItemError;
use aws_sdk_dynamodb::operation::put_item::PutItemError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::{
    AttributeValue, Delete, Put, ReturnValue, Select, TransactWriteItem,
};
use tracing::{info, warn};

use crate::server::config::StoreConfig;
use crate::server::error::{AppError, QuotaKind};

use super::dynamodb_errors::{self, MAX_ITEM_BYTES};
use super::{BatchOps, BoxFuture, KeyspaceOps, PrefixPage, RawKvPair, StorageBackend};

const PK_ATTR: &str = "pk";
const SK_ATTR: &str = "sk";
const VAL_ATTR: &str = "val";
const CNT_ATTR: &str = "cnt";

/// A failed request as an [`AppError`]; see [`dynamodb_errors::request_error`].
fn request_error<E, R>(op: &str, e: SdkError<E, R>) -> AppError
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
    R: std::fmt::Debug,
{
    dynamodb_errors::request_error("dynamodb-single", op, e)
}

/// [`request_error`] for `TransactWriteItems`, whose throttling can also
/// arrive as a cancelled transaction naming throttling as an item's reason.
fn transact_error<R: std::fmt::Debug>(e: SdkError<TransactWriteItemsError, R>) -> AppError {
    if dynamodb_errors::cancelled_for_throttling(&e) {
        return dynamodb_errors::throttled_transaction("dynamodb-single", &e);
    }
    request_error("transact", e)
}

/// Refuse a `pk`/`sk`/`val` item DynamoDB would reject as too large.
fn check_item_size(pk: &str, sk: &str, value: &[u8]) -> Result<(), AppError> {
    let size = PK_ATTR.len() + pk.len() + SK_ATTR.len() + sk.len() + VAL_ATTR.len() + value.len();
    super::check_item_size("DynamoDB", size, MAX_ITEM_BYTES)
}

// ---------------------------------------------------------------------------
// SingleTableDynamoDbBackend
// ---------------------------------------------------------------------------

/// Externally-managed single-table DynamoDB backend.
///
/// The table name is supplied by the operator via config or env var;
/// the backend never issues `CreateTable`.
pub struct SingleTableDynamoDbBackend {
    client: Client,
    table_name: String,
    namespace: Option<String>,
    consistent_reads: bool,
}

/// Longest accepted key namespace.
const MAX_NAMESPACE_LEN: usize = 32;

/// Separates a namespace from the keyspace in the partition key. Keyspace names
/// may not contain it (see [`SingleTableDynamoDbBackend::keyspace`]), so
/// `"witness#acl"` can only ever mean keyspace `acl` in namespace `witness`.
const NAMESPACE_SEP: char = '#';

/// Check a key namespace against a strict allowlist: ASCII letters, digits,
/// `_`, `-` and `.`, 1 to [`MAX_NAMESPACE_LEN`] characters. The namespace is an
/// isolation boundary and part of every partition key, so nothing else is let
/// through (in particular not [`NAMESPACE_SEP`], whitespace or non-ASCII).
fn validate_namespace(ns: &str) -> Result<(), String> {
    if ns.is_empty() || ns.len() > MAX_NAMESPACE_LEN {
        return Err(format!("must be 1 to {MAX_NAMESPACE_LEN} characters"));
    }
    if !ns
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("may contain only ASCII letters, digits, '_', '-' and '.'".into());
    }
    Ok(())
}

/// Reserved keyspace and key the startup probe reads; never written.
const PROBE_KEYSPACE: &str = "_probe";
const PROBE_KEY: &str = "_probe";

/// Classify a failed probe. `Err` is a definitive configuration error that must
/// stop startup; `Ok` means the probe was inconclusive and startup continues.
fn probe_outcome(code: Option<&str>, message: Option<&str>, table: &str) -> Result<(), AppError> {
    match code {
        Some("ResourceNotFoundException") => Err(AppError::Config(format!(
            "DynamoDB table `{table}` was not found. store-dynamodb-single needs an \
             existing table with partition key `{PK_ATTR}` (String) and sort key \
             `{SK_ATTR}` (String); it never creates one"
        ))),
        Some("ValidationException") => Err(AppError::Config(format!(
            "DynamoDB table `{table}` does not match the expected key schema \
             (partition key `{PK_ATTR}` String, sort key `{SK_ATTR}` String), or its \
             name is invalid: {}",
            message.unwrap_or("no detail")
        ))),
        _ => Ok(()),
    }
}

/// The `pk` attribute for a keyspace: the bare keyspace name, or
/// `"{namespace}#{keyspace}"` when a namespace is set.
fn pk_for(namespace: Option<&str>, keyspace: &str) -> String {
    match namespace {
        Some(ns) => format!("{ns}{NAMESPACE_SEP}{keyspace}"),
        None => keyspace.to_string(),
    }
}

/// Validated, normalised settings for the backend, derived from a
/// [`StoreConfig`] in one place so every rule is checked before any AWS call.
struct Settings {
    table_name: String,
    namespace: Option<String>,
    consistent_reads: bool,
}

impl Settings {
    fn from_config(config: &StoreConfig) -> Result<Self, AppError> {
        let table_name = config.dynamodb_table_name.clone().ok_or_else(|| {
            AppError::Config(
                "store-dynamodb-single requires `store.dynamodb_table_name` \
                 (env: <PREFIX>_STORE_DYNAMODB_TABLE_NAME)"
                    .into(),
            )
        })?;
        if table_name.trim().is_empty() {
            return Err(AppError::Config(
                "`store.dynamodb_table_name` is blank \
                 (env: <PREFIX>_STORE_DYNAMODB_TABLE_NAME)"
                    .into(),
            ));
        }
        let namespace = config.dynamodb_key_namespace.clone();
        if let Some(ns) = &namespace {
            validate_namespace(ns).map_err(|reason| {
                AppError::Config(format!(
                    "`store.dynamodb_key_namespace` {reason} \
                     (env: <PREFIX>_STORE_DYNAMODB_KEY_NAMESPACE)"
                ))
            })?;
        }
        Ok(Self {
            table_name,
            namespace,
            // Unset means strongly consistent: the store backs sessions, refresh
            // tokens and lockout counters, which must read their own writes.
            consistent_reads: config.dynamodb_consistent_reads.unwrap_or(true),
        })
    }
}

impl SingleTableDynamoDbBackend {
    pub async fn open(config: &StoreConfig) -> Result<Box<dyn StorageBackend>, AppError> {
        let settings = Settings::from_config(config)?;

        let mut aws_config_loader = aws_config::from_env();
        if let Some(ref region) = config.dynamodb_region {
            aws_config_loader = aws_config_loader.region(aws_config::Region::new(region.clone()));
        }
        let aws_config = aws_config_loader.load().await;
        let client = Client::new(&aws_config);

        info!(
            table = %settings.table_name,
            namespace = settings.namespace.as_deref().unwrap_or("(none)"),
            consistent_reads = settings.consistent_reads,
            "opening single-table dynamodb store"
        );

        let backend = Self::new(client, settings);
        backend.check_table().await?;
        Ok(Box::new(backend))
    }

    /// Fail at startup, with a message that says what to fix, when the table is
    /// missing or has the wrong key schema, instead of on the first request deep
    /// in the service.
    ///
    /// A strongly consistent `GetItem` on a reserved key, then a one-row `Query`
    /// on the same partition: the only permissions the backend already needs (no
    /// `DescribeTable`). Only a *definitive* answer stops startup; throttling, a
    /// timeout, or an access error is logged and startup continues, so a
    /// transient blip never keeps a working service from starting.
    ///
    /// The `GetItem` alone is not enough: it names `pk` and `sk` without saying
    /// which is the partition key, so a table keyed the other way round (`sk`
    /// HASH, `pk` RANGE) answers it and starts fine, then fails every prefix
    /// `Query`. The `Query` conditions on `pk` for equality and `sk` with
    /// `begins_with`, which DynamoDB only accepts when the roles are right.
    async fn check_table(&self) -> Result<(), AppError> {
        let pk = pk_for(self.namespace.as_deref(), PROBE_KEYSPACE);
        let got = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key(PK_ATTR, AttributeValue::S(pk.clone()))
            .key(SK_ATTR, AttributeValue::S(PROBE_KEY.to_string()))
            .projection_expression(PK_ATTR)
            .consistent_read(true)
            .send()
            .await;
        if let Err(e) = &got {
            self.probe_failed(e)?;
        }

        let queried = self
            .client
            .query()
            .table_name(&self.table_name)
            .key_condition_expression("#pk = :ks AND begins_with(#sk, :pfx)")
            .expression_attribute_names("#pk", PK_ATTR)
            .expression_attribute_names("#sk", SK_ATTR)
            .expression_attribute_values(":ks", AttributeValue::S(pk))
            .expression_attribute_values(":pfx", AttributeValue::S(PROBE_KEY.to_string()))
            .projection_expression("#pk")
            .consistent_read(true)
            .limit(1)
            .send()
            .await;
        if let Err(e) = &queried {
            self.probe_failed(e)?;
        }
        Ok(())
    }

    /// What a failed probe call means for startup: a definitive configuration
    /// error stops it, anything else is logged and let through.
    fn probe_failed<E: ProvideErrorMetadata + std::fmt::Display>(
        &self,
        e: &E,
    ) -> Result<(), AppError> {
        let outcome = probe_outcome(e.code(), e.message(), &self.table_name);
        if outcome.is_ok() {
            warn!(
                table = %self.table_name,
                error = %e,
                "could not confirm the DynamoDB table at startup; continuing"
            );
        }
        outcome
    }

    fn new(client: Client, settings: Settings) -> Self {
        Self {
            client,
            table_name: settings.table_name,
            namespace: settings.namespace,
            consistent_reads: settings.consistent_reads,
        }
    }
}

impl SingleTableDynamoDbBackend {
    fn open_keyspace(
        &self,
        name: &str,
        consistent_reads: bool,
        consistent_scans: bool,
    ) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        // A '#' in a keyspace name would let it alias another namespace's
        // partition ("witness#acl" is keyspace `acl` in namespace `witness`).
        if name.contains(NAMESPACE_SEP) {
            return Err(AppError::Config(format!(
                "dynamodb-single: keyspace name must not contain '{NAMESPACE_SEP}'"
            )));
        }
        Ok((
            name.to_string(),
            Arc::new(SingleTableKeyspace {
                client: self.client.clone(),
                table_name: self.table_name.clone(),
                pk: pk_for(self.namespace.as_deref(), name),
                consistent_reads,
                consistent_scans,
            }),
        ))
    }
}

impl StorageBackend for SingleTableDynamoDbBackend {
    fn keyspace(&self, name: &str) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        self.open_keyspace(name, self.consistent_reads, self.consistent_reads)
    }

    /// Point reads strongly consistent whatever `dynamodb_consistent_reads`
    /// says: a caller asks for this where a stale read would decide a write
    /// wrongly. Scans follow the setting, as the trait documents.
    fn keyspace_consistent(&self, name: &str) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        self.open_keyspace(name, true, self.consistent_reads)
    }

    /// Point reads and scans strongly consistent whatever the setting says.
    fn keyspace_consistent_with_scans(
        &self,
        name: &str,
    ) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        self.open_keyspace(name, true, true)
    }

    fn batch(&self) -> Box<dyn BatchOps> {
        Box::new(SingleTableBatch {
            client: self.client.clone(),
            table_name: self.table_name.clone(),
            namespace: self.namespace.clone(),
            ops: Vec::new(),
            invalid: None,
        })
    }

    fn persist(&self) -> BoxFuture<'_, Result<(), AppError>> {
        // DynamoDB is fully managed; no-op.
        Box::pin(async { Ok(()) })
    }

    fn max_item_bytes(&self) -> Option<usize> {
        Some(MAX_ITEM_BYTES)
    }
}

// ---------------------------------------------------------------------------
// SingleTableKeyspace
// ---------------------------------------------------------------------------

struct SingleTableKeyspace {
    client: Client,
    table_name: String,
    /// The `pk` attribute of every row in this keyspace (namespace included).
    pk: String,
    /// `ConsistentRead` on `GetItem` (`get_raw`, `contains_key`).
    consistent_reads: bool,
    /// `ConsistentRead` on `Query` (`prefix_iter_raw`).
    consistent_scans: bool,
}

/// Convert a raw key (bytes) into a `String` for the `sk` attribute.
///
/// Rejects non-UTF-8 rather than lossily replacing invalid bytes —
/// silently corrupting a lookup key is worse than surfacing an error.
fn key_as_string(key: &[u8]) -> Result<String, AppError> {
    std::str::from_utf8(key)
        .map(str::to_owned)
        .map_err(|e| AppError::Store(format!("dynamodb-single: key is not valid UTF-8: {e}")))
}

impl KeyspaceOps for SingleTableKeyspace {
    fn insert_raw(&self, key: Vec<u8>, value: Vec<u8>) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            check_item_size(&self.pk, &sk, &value)?;
            self.client
                .put_item()
                .table_name(&self.table_name)
                .item(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .item(SK_ATTR, AttributeValue::S(sk))
                .item(VAL_ATTR, AttributeValue::B(Blob::new(value)))
                .send()
                .await
                .map_err(|e| request_error("put", e))?;
            Ok(())
        })
    }

    fn get_raw(&self, key: Vec<u8>) -> BoxFuture<'_, Result<Option<Vec<u8>>, AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            let result = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .key(SK_ATTR, AttributeValue::S(sk))
                .consistent_read(self.consistent_reads)
                .send()
                .await
                .map_err(|e| request_error("get", e))?;

            Ok(result.item.and_then(extract_val_bytes))
        })
    }

    fn remove(&self, key: Vec<u8>) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            self.client
                .delete_item()
                .table_name(&self.table_name)
                .key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .key(SK_ATTR, AttributeValue::S(sk))
                .send()
                .await
                .map_err(|e| request_error("delete", e))?;
            Ok(())
        })
    }

    fn contains_key(&self, key: Vec<u8>) -> BoxFuture<'_, Result<bool, AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            let result = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .key(SK_ATTR, AttributeValue::S(sk))
                .projection_expression(PK_ATTR)
                .consistent_read(self.consistent_reads)
                .send()
                .await
                .map_err(|e| request_error("get", e))?;
            Ok(result.item.is_some())
        })
    }

    fn take_raw_atomic(&self, key: Vec<u8>) -> BoxFuture<'_, Result<Option<Vec<u8>>, AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            // Conditional on the item existing, so exactly one of any number
            // of concurrent callers deletes it and gets the old value. An
            // unconditional delete with ALL_OLD is not enough: concurrent
            // deletes can each be handed the old attributes (see the
            // `store-dynamodb` backend).
            let response = match self
                .client
                .delete_item()
                .table_name(&self.table_name)
                .key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .key(SK_ATTR, AttributeValue::S(sk))
                .condition_expression("attribute_exists(#pk)")
                .expression_attribute_names("#pk", PK_ATTR)
                .return_values(ReturnValue::AllOld)
                .send()
                .await
            {
                Ok(response) => response,
                Err(e)
                    if e.as_service_error()
                        .is_some_and(DeleteItemError::is_conditional_check_failed_exception) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(request_error("delete (atomic take)", e)),
            };
            Ok(response.attributes.and_then(extract_val_bytes))
        })
    }

    fn incr_raw(&self, key: Vec<u8>) -> BoxFuture<'_, Result<u64, AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            // `ADD` on a Number attribute is DynamoDB's native atomic
            // counter: the read-modify-write happens server-side under the
            // item's lock, so replicas racing this call each get a distinct,
            // correctly-ordered result. The counter lives in its own `cnt`
            // attribute on the (pk, sk) item — same shape as the multi-table
            // backend — and `UpdatedNew` returns the post-increment value in
            // the same round trip.
            let response = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .key(SK_ATTR, AttributeValue::S(sk))
                .update_expression("ADD #cnt :one")
                .expression_attribute_names("#cnt", CNT_ATTR)
                .expression_attribute_values(":one", AttributeValue::N("1".to_string()))
                .return_values(ReturnValue::UpdatedNew)
                .send()
                .await
                .map_err(|e| request_error("update (incr)", e))?;
            response
                .attributes
                .as_ref()
                .and_then(|attrs| attrs.get(CNT_ATTR))
                .and_then(|attr| match attr {
                    AttributeValue::N(s) => s.parse::<u64>().ok(),
                    _ => None,
                })
                .ok_or_else(|| {
                    AppError::Store("dynamodb-single incr: no numeric counter in response".into())
                })
        })
    }

    /// A conditional `PutItem`: DynamoDB evaluates the condition and writes
    /// under the item's lock, so of any number of replicas swapping from the
    /// same value, one wins and the rest fail the condition.
    fn compare_and_swap_raw(
        &self,
        key: Vec<u8>,
        expected: Option<Vec<u8>>,
        new: Vec<u8>,
    ) -> BoxFuture<'_, Result<bool, AppError>> {
        Box::pin(async move {
            let sk = key_as_string(&key)?;
            check_item_size(&self.pk, &sk, &new)?;
            let request = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item(PK_ATTR, AttributeValue::S(self.pk.clone()))
                .item(SK_ATTR, AttributeValue::S(sk))
                .item(VAL_ATTR, AttributeValue::B(Blob::new(new)));
            let request = match expected {
                Some(expected) => request
                    .condition_expression("#val = :expected")
                    .expression_attribute_names("#val", VAL_ATTR)
                    .expression_attribute_values(
                        ":expected",
                        AttributeValue::B(Blob::new(expected)),
                    ),
                None => request
                    .condition_expression("attribute_not_exists(#pk)")
                    .expression_attribute_names("#pk", PK_ATTR),
            };
            match request.send().await {
                Ok(_) => Ok(true),
                Err(e)
                    if e.as_service_error()
                        .is_some_and(PutItemError::is_conditional_check_failed_exception) =>
                {
                    Ok(false)
                }
                Err(e) => Err(request_error("put (compare-and-swap)", e)),
            }
        })
    }

    fn prefix_iter_raw(&self, prefix: Vec<u8>) -> BoxFuture<'_, Result<Vec<RawKvPair>, AppError>> {
        Box::pin(async move {
            // Server-side partition-scoped Query, where the `store-dynamodb`
            // backend must Scan the whole table for every prefix listing.
            let prefix_str = prefix_as_string(&prefix)?;

            let mut results = Vec::new();
            let mut last_key: Option<HashMap<String, AttributeValue>> = None;

            loop {
                let mut req = self.prefix_query(prefix_str.as_deref());
                if let Some(ref lk) = last_key {
                    req = req.set_exclusive_start_key(Some(lk.clone()));
                }

                let resp = req.send().await.map_err(|e| request_error("query", e))?;

                if let Some(items) = resp.items {
                    extract_pairs(items, &mut results);
                }

                last_key = resp.last_evaluated_key;
                if last_key.is_none() {
                    break;
                }
            }

            Ok(results)
        })
    }

    /// One `Query` request of `limit` items on the keyspace's partition,
    /// resumed from the cursor (the last sort key read). The sort key orders
    /// the partition, so pages arrive in key order.
    fn prefix_page_raw(
        &self,
        prefix: Vec<u8>,
        cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<PrefixPage>, AppError>> {
        Box::pin(async move {
            let prefix_str = prefix_as_string(&prefix)?;
            let mut req = self
                .prefix_query(prefix_str.as_deref())
                .limit(i32::try_from(limit.max(1)).unwrap_or(i32::MAX));
            if let Some(sk) = cursor {
                // A caller may start after any key it names
                // (`pages_in_key_order`). DynamoDB refuses a start key outside
                // the prefix, so answer those here: one before it starts at the
                // prefix's beginning, one after it has nothing left.
                let in_prefix = sk.starts_with(&prefix);
                if !in_prefix && sk > prefix {
                    return Ok(Some(PrefixPage {
                        ordered: true,
                        ..PrefixPage::default()
                    }));
                }
                if in_prefix {
                    req = req
                        .exclusive_start_key(PK_ATTR, AttributeValue::S(self.pk.clone()))
                        .exclusive_start_key(SK_ATTR, AttributeValue::S(key_as_string(&sk)?));
                }
            }
            let resp = req.send().await.map_err(|e| request_error("query", e))?;
            let mut page = PrefixPage {
                ordered: true,
                ..PrefixPage::default()
            };
            if let Some(items) = resp.items {
                extract_pairs(items, &mut page.rows);
            }
            page.next = resp
                .last_evaluated_key
                .and_then(|key| match key.get(SK_ATTR) {
                    Some(AttributeValue::S(sk)) => Some(sk.as_bytes().to_vec()),
                    _ => None,
                });
            Ok(Some(page))
        })
    }

    /// The sort key orders the partition, and a page's cursor is its last key.
    fn pages_in_key_order(&self) -> bool {
        true
    }

    /// The prefix `Query` projected to the sort key: the same read units, but
    /// no values sent back.
    fn prefix_keys_raw(&self, prefix: Vec<u8>) -> BoxFuture<'_, Result<Vec<Vec<u8>>, AppError>> {
        Box::pin(async move {
            let prefix_str = prefix_as_string(&prefix)?;
            let mut keys = Vec::new();
            let mut last_key: Option<HashMap<String, AttributeValue>> = None;
            loop {
                let resp = self
                    .values_only(self.prefix_query(prefix_str.as_deref()))
                    .projection_expression(SK_ATTR)
                    .set_exclusive_start_key(last_key.take())
                    .send()
                    .await
                    .map_err(|e| request_error("query", e))?;
                for item in resp.items.unwrap_or_default() {
                    if let Some(AttributeValue::S(sk)) = item.get(SK_ATTR) {
                        keys.push(sk.as_bytes().to_vec());
                    }
                }
                last_key = resp.last_evaluated_key;
                if last_key.is_none() {
                    return Ok(keys);
                }
            }
        })
    }

    /// Counted server-side (`Select: COUNT`).
    fn prefix_count(&self, prefix: Vec<u8>) -> BoxFuture<'_, Result<usize, AppError>> {
        Box::pin(async move {
            let prefix_str = prefix_as_string(&prefix)?;
            let mut count = 0usize;
            let mut last_key: Option<HashMap<String, AttributeValue>> = None;
            loop {
                let resp = self
                    .values_only(self.prefix_query(prefix_str.as_deref()))
                    .select(Select::Count)
                    .set_exclusive_start_key(last_key.take())
                    .send()
                    .await
                    .map_err(|e| request_error("query", e))?;
                count = count.saturating_add(usize::try_from(resp.count).unwrap_or_default());
                last_key = resp.last_evaluated_key;
                if last_key.is_none() {
                    return Ok(count);
                }
            }
        })
    }
}

/// A listing prefix as a `begins_with` operand; `None` lists everything
/// (DynamoDB refuses an empty operand). Non-UTF-8 is an error rather than a
/// silently empty listing: no stored key could match it.
fn prefix_as_string(prefix: &[u8]) -> Result<Option<String>, AppError> {
    if prefix.is_empty() {
        return Ok(None);
    }
    key_as_string(prefix).map(Some)
}

impl SingleTableKeyspace {
    /// Keep a listing to rows holding a value, as `prefix_iter_raw` does:
    /// counters (`incr_raw`) are rows without one.
    fn values_only(
        &self,
        query: aws_sdk_dynamodb::operation::query::builders::QueryFluentBuilder,
    ) -> aws_sdk_dynamodb::operation::query::builders::QueryFluentBuilder {
        query
            .filter_expression("attribute_exists(#val)")
            .expression_attribute_names("#val", VAL_ATTR)
    }

    /// A `Query` on this keyspace's partition, narrowed to the sort keys
    /// starting with `prefix` when there is one.
    fn prefix_query(
        &self,
        prefix: Option<&str>,
    ) -> aws_sdk_dynamodb::operation::query::builders::QueryFluentBuilder {
        let req = self
            .client
            .query()
            .table_name(&self.table_name)
            .consistent_read(self.consistent_scans)
            .expression_attribute_values(":ks", AttributeValue::S(self.pk.clone()))
            .expression_attribute_names("#pk", PK_ATTR);
        match prefix {
            Some(p) => req
                .key_condition_expression("#pk = :ks AND begins_with(#sk, :pfx)")
                .expression_attribute_names("#sk", SK_ATTR)
                .expression_attribute_values(":pfx", AttributeValue::S(p.to_owned())),
            None => req.key_condition_expression("#pk = :ks"),
        }
    }
}

/// Extract the `val` attribute as raw bytes from a single item.
fn extract_val_bytes(item: HashMap<String, AttributeValue>) -> Option<Vec<u8>> {
    item.get(VAL_ATTR).and_then(|attr| {
        if let AttributeValue::B(blob) = attr {
            Some(blob.as_ref().to_vec())
        } else {
            None
        }
    })
}

/// Reduce a page of query items to `(sk_bytes, val_bytes)` pairs.
///
/// The returned key is `sk` (the record key), *not* the composite
/// `pk+sk` — callers of `prefix_iter_raw` expect the original per-
/// keyspace key back, exactly as the multi-table backend returns it.
fn extract_pairs(items: Vec<HashMap<String, AttributeValue>>, out: &mut Vec<RawKvPair>) {
    for item in items {
        let sk = match item.get(SK_ATTR) {
            Some(AttributeValue::S(s)) => s.as_bytes().to_vec(),
            _ => continue,
        };
        let val = match item.get(VAL_ATTR) {
            Some(AttributeValue::B(blob)) => blob.as_ref().to_vec(),
            _ => continue,
        };
        out.push((sk, val));
    }
}

// ---------------------------------------------------------------------------
// SingleTableBatch
// ---------------------------------------------------------------------------

/// `TransactWriteItems` takes at most 100 actions.
const MAX_TRANSACT_ACTIONS: usize = 100;

/// `TransactWriteItems` takes at most 4 MB of items in all. Counted as
/// 4,000,000 bytes, not 4 MiB, so the bound errs on the side of refusing.
const MAX_TRANSACT_BYTES: usize = 4_000_000;

enum SingleTableBatchOp {
    Insert {
        pk: String,
        sk: String,
        value: Vec<u8>,
    },
    Remove {
        pk: String,
        sk: String,
    },
}

impl SingleTableBatchOp {
    /// The item this operation targets.
    fn target(&self) -> (&str, &str) {
        match self {
            Self::Insert { pk, sk, .. } | Self::Remove { pk, sk } => (pk, sk),
        }
    }

    /// The size DynamoDB counts against a transaction: a put's whole item, a
    /// delete's key.
    fn size(&self) -> usize {
        let (pk, sk) = self.target();
        let key = PK_ATTR.len() + pk.len() + SK_ATTR.len() + sk.len();
        match self {
            Self::Insert { value, .. } => key + VAL_ATTR.len() + value.len(),
            Self::Remove { .. } => key,
        }
    }
}

struct SingleTableBatch {
    client: Client,
    table_name: String,
    namespace: Option<String>,
    ops: Vec<SingleTableBatchOp>,
    /// Set when an operation named something that cannot be stored (a key that
    /// is not UTF-8, a keyspace name containing '#'). The batch API cannot
    /// return an error per operation, so the whole batch is then refused at
    /// commit, before anything is written: nothing is altered to fit.
    invalid: Option<&'static str>,
}

const INVALID_KEY: &str = "write batch contains a key that is not valid UTF-8";
const INVALID_KEYSPACE: &str = "write batch names a keyspace that is not allowed";

impl SingleTableBatch {
    /// The item `key` in `keyspace` names, or `None` (recorded in `invalid`)
    /// when it cannot be stored. A keyspace name with a `#` would alias another
    /// namespace's partition.
    fn item(&mut self, keyspace: &str, key: &[u8]) -> Option<(String, String)> {
        if keyspace.contains(NAMESPACE_SEP) {
            self.invalid = Some(INVALID_KEYSPACE);
            return None;
        }
        let Ok(sk) = key_as_string(key) else {
            self.invalid = Some(INVALID_KEY);
            return None;
        };
        Some((pk_for(self.namespace.as_deref(), keyspace), sk))
    }

    /// Refuse a batch naming something that cannot be stored; otherwise the
    /// operations to send.
    fn prepare(self) -> Result<(Client, String, Vec<SingleTableBatchOp>), AppError> {
        if let Some(reason) = self.invalid {
            return Err(AppError::Store(format!("dynamodb-single: {reason}")));
        }
        Ok((self.client, self.table_name, prepare_ops(self.ops)?))
    }
}

/// Check every item fits, then keep only the last operation on each item.
///
/// The size check runs over every operation before anything is sent, so a
/// refused item writes nothing. DynamoDB refuses a transaction that names an
/// item twice; applied in order, the batch leaves each item as its last
/// operation says, so that is the one kept.
fn prepare_ops(ops: Vec<SingleTableBatchOp>) -> Result<Vec<SingleTableBatchOp>, AppError> {
    let mut last = HashMap::with_capacity(ops.len());
    for (i, op) in ops.iter().enumerate() {
        if let SingleTableBatchOp::Insert { pk, sk, value } = op {
            check_item_size(pk, sk, value)?;
        }
        last.insert(op.target(), i);
    }
    let mut keep = vec![false; ops.len()];
    for i in last.into_values() {
        keep[i] = true;
    }
    Ok(ops
        .into_iter()
        .zip(keep)
        .filter_map(|(op, keep)| keep.then_some(op))
        .collect())
}

/// Refuse, before any write, a batch that cannot be one atomic transaction.
fn check_transaction(ops: &[SingleTableBatchOp]) -> Result<(), AppError> {
    let bytes: usize = ops.iter().map(SingleTableBatchOp::size).sum();
    if ops.len() <= MAX_TRANSACT_ACTIONS && bytes <= MAX_TRANSACT_BYTES {
        return Ok(());
    }
    warn!(
        writes = ops.len(),
        bytes, "batch refused: over one DynamoDB transaction"
    );
    Err(AppError::quota(
        QuotaKind::Size,
        format!(
            "a change of {} writes ({bytes} bytes) is over the store's size limit for \
             one atomic write: {MAX_TRANSACT_ACTIONS} writes and {MAX_TRANSACT_BYTES} bytes",
            ops.len()
        ),
    ))
}

/// Split operations into runs that each fit one transaction. Every item
/// already fits on its own ([`check_item_size`]), so no run is empty.
fn split_transactions(mut ops: Vec<SingleTableBatchOp>) -> Vec<Vec<SingleTableBatchOp>> {
    let mut parts = Vec::new();
    let mut part = Vec::new();
    let mut bytes = 0;
    for op in ops.drain(..) {
        let size = op.size();
        if !part.is_empty()
            && (part.len() == MAX_TRANSACT_ACTIONS || bytes + size > MAX_TRANSACT_BYTES)
        {
            parts.push(std::mem::take(&mut part));
            bytes = 0;
        }
        bytes += size;
        part.push(op);
    }
    if !part.is_empty() {
        parts.push(part);
    }
    parts
}

/// Send `ops` as one `TransactWriteItems`: all of it applies or none does.
async fn send_transaction(
    client: &Client,
    table_name: &str,
    ops: Vec<SingleTableBatchOp>,
) -> Result<(), AppError> {
    let mut items = Vec::with_capacity(ops.len());
    for op in ops {
        items.push(match op {
            SingleTableBatchOp::Insert { pk, sk, value } => {
                let put = Put::builder()
                    .table_name(table_name)
                    .item(PK_ATTR, AttributeValue::S(pk))
                    .item(SK_ATTR, AttributeValue::S(sk))
                    .item(VAL_ATTR, AttributeValue::B(Blob::new(value)))
                    .build()
                    .map_err(|e| AppError::Store(format!("dynamodb-single put build: {e}")))?;
                TransactWriteItem::builder().put(put).build()
            }
            SingleTableBatchOp::Remove { pk, sk } => {
                let del = Delete::builder()
                    .table_name(table_name)
                    .key(PK_ATTR, AttributeValue::S(pk))
                    .key(SK_ATTR, AttributeValue::S(sk))
                    .build()
                    .map_err(|e| AppError::Store(format!("dynamodb-single delete build: {e}")))?;
                TransactWriteItem::builder().delete(del).build()
            }
        });
    }
    client
        .transact_write_items()
        .set_transact_items(Some(items))
        .send()
        .await
        .map_err(transact_error)?;
    Ok(())
}

impl BatchOps for SingleTableBatch {
    fn insert_raw(&mut self, keyspace: &str, key: Vec<u8>, value: Vec<u8>) {
        if let Some((pk, sk)) = self.item(keyspace, &key) {
            self.ops.push(SingleTableBatchOp::Insert { pk, sk, value });
        }
    }

    fn remove(&mut self, keyspace: &str, key: Vec<u8>) {
        if let Some((pk, sk)) = self.item(keyspace, &key) {
            self.ops.push(SingleTableBatchOp::Remove { pk, sk });
        }
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), AppError>> {
        Box::pin(async move {
            let (client, table_name, ops) = self.prepare()?;
            if ops.is_empty() {
                return Ok(());
            }
            check_transaction(&ops)?;
            send_transaction(&client, &table_name, ops).await
        })
    }

    fn commit_in_parts(self: Box<Self>) -> BoxFuture<'static, Result<(), AppError>> {
        Box::pin(async move {
            let (client, table_name, ops) = self.prepare()?;
            for part in split_transactions(ops) {
                send_transaction(&client, &table_name, part).await?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_dynamodb::error::ErrorMetadata;
    use aws_sdk_dynamodb::types::CancellationReason;
    use aws_sdk_dynamodb::types::error::TransactionCanceledException;

    fn transact_failure(code: &str) -> SdkError<TransactWriteItemsError, ()> {
        SdkError::service_error(
            TransactWriteItemsError::generic(ErrorMetadata::builder().code(code).build()),
            (),
        )
    }

    #[test]
    fn only_a_throttled_transaction_is_rate_limited() {
        for code in [
            "ProvisionedThroughputExceededException",
            "ThrottlingException",
            "RequestLimitExceeded",
        ] {
            let e = transact_error(transact_failure(code));
            assert!(e.is_store_throttled(), "{code}: {e:?}");
        }
        let cancelled = |code: &str| {
            SdkError::<_, ()>::service_error(
                TransactWriteItemsError::TransactionCanceledException(
                    TransactionCanceledException::builder()
                        .cancellation_reasons(CancellationReason::builder().code("None").build())
                        .cancellation_reasons(CancellationReason::builder().code(code).build())
                        .build(),
                ),
                (),
            )
        };
        assert!(transact_error(cancelled("ThrottlingError")).is_store_throttled());
        assert!(matches!(
            transact_error(cancelled("ConditionalCheckFailed")),
            AppError::Store(_)
        ));
        assert!(matches!(
            transact_error(transact_failure("InternalServerError")),
            AppError::Store(_)
        ));
    }

    /// An item at DynamoDB's 400 KB limit is accepted; one byte over is
    /// refused as a size quota.
    #[test]
    fn item_over_400_kb_is_refused_as_a_size_quota() {
        let (pk, sk) = ("dids", "content:alice:log");
        let overhead = PK_ATTR.len() + pk.len() + SK_ATTR.len() + sk.len() + VAL_ATTR.len();
        check_item_size(pk, sk, &vec![b'x'; MAX_ITEM_BYTES - overhead]).unwrap();

        let err = check_item_size(pk, sk, &vec![b'x'; MAX_ITEM_BYTES - overhead + 1]).unwrap_err();
        let AppError::QuotaExceeded { message, .. } = &err else {
            panic!("expected a size quota, got {err:?}");
        };
        assert!(
            message.contains("per-item limit of 409600 bytes"),
            "{message}"
        );
    }

    fn item(pk: &str, sk: &str, val: &[u8]) -> HashMap<String, AttributeValue> {
        HashMap::from([
            (PK_ATTR.to_string(), AttributeValue::S(pk.to_string())),
            (SK_ATTR.to_string(), AttributeValue::S(sk.to_string())),
            (
                VAL_ATTR.to_string(),
                AttributeValue::B(Blob::new(val.to_vec())),
            ),
        ])
    }

    #[test]
    fn extract_pairs_returns_sk_and_val() {
        let items = vec![
            item("dids", "did:alice", b"a"),
            item("dids", "did:bob", b"b"),
        ];
        let mut out = Vec::new();
        extract_pairs(items, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, b"did:alice");
        assert_eq!(out[0].1, b"a");
        assert_eq!(out[1].0, b"did:bob");
        assert_eq!(out[1].1, b"b");
    }

    #[test]
    fn extract_pairs_skips_items_missing_attrs() {
        // Missing sk (invalid — shouldn't happen with our schema, but
        // extract_pairs must not panic).
        let missing_sk = HashMap::from([
            (PK_ATTR.to_string(), AttributeValue::S("dids".to_string())),
            (
                VAL_ATTR.to_string(),
                AttributeValue::B(Blob::new(b"v".to_vec())),
            ),
        ]);
        // sk of wrong type (Binary instead of String).
        let wrong_sk_type = HashMap::from([
            (PK_ATTR.to_string(), AttributeValue::S("dids".to_string())),
            (
                SK_ATTR.to_string(),
                AttributeValue::B(Blob::new(b"did:x".to_vec())),
            ),
            (
                VAL_ATTR.to_string(),
                AttributeValue::B(Blob::new(b"v".to_vec())),
            ),
        ]);
        let items = vec![missing_sk, wrong_sk_type, item("dids", "did:z", b"v")];
        let mut out = Vec::new();
        extract_pairs(items, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, b"did:z");
    }

    #[test]
    fn extract_val_bytes_returns_binary() {
        let mut item = HashMap::new();
        item.insert(
            VAL_ATTR.to_string(),
            AttributeValue::B(Blob::new(b"hello".to_vec())),
        );
        assert_eq!(extract_val_bytes(item), Some(b"hello".to_vec()));
    }

    #[test]
    fn extract_val_bytes_rejects_non_binary() {
        let mut item = HashMap::new();
        item.insert(
            VAL_ATTR.to_string(),
            AttributeValue::S("not-binary".to_string()),
        );
        assert_eq!(extract_val_bytes(item), None);
    }

    #[test]
    fn key_as_string_accepts_utf8() {
        assert_eq!(key_as_string(b"did:alice").unwrap(), "did:alice");
        assert_eq!(key_as_string(b"").unwrap(), "");
        // Unicode is fine.
        assert_eq!(key_as_string("μ".as_bytes()).unwrap(), "μ");
    }

    #[test]
    fn key_as_string_rejects_non_utf8() {
        // 0xFF is never a valid UTF-8 start byte.
        let err = key_as_string(&[0xff, 0x00]).unwrap_err();
        match err {
            AppError::Store(msg) => assert!(msg.contains("not valid UTF-8")),
            other => panic!("expected AppError::Store, got {other:?}"),
        }
    }

    #[test]
    fn extract_pairs_preserves_order() {
        // Verify that order is preserved when extracting multiple items.
        let items = vec![
            item("ks", "z_item", b"z"),
            item("ks", "a_item", b"a"),
            item("ks", "m_item", b"m"),
        ];
        let mut out = Vec::new();
        extract_pairs(items, &mut out);
        assert_eq!(out.len(), 3);
        // Order comes from the input vector.
        assert_eq!(out[0].0, b"z_item");
        assert_eq!(out[1].0, b"a_item");
        assert_eq!(out[2].0, b"m_item");
    }

    #[test]
    fn extract_pairs_handles_empty_values() {
        // Values can be empty bytes.
        let items = vec![item("ks", "empty", b"")];
        let mut out = Vec::new();
        extract_pairs(items, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, b"empty");
        assert_eq!(out[0].1, b"");
    }

    #[test]
    fn extract_pairs_all_missing_returns_empty() {
        // All items missing required attributes.
        let items = vec![
            HashMap::from([(PK_ATTR.to_string(), AttributeValue::S("ks".to_string()))]),
            HashMap::from([(SK_ATTR.to_string(), AttributeValue::S("k".to_string()))]),
        ];
        let mut out = Vec::new();
        extract_pairs(items, &mut out);
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn extract_val_bytes_with_empty_blob() {
        // Empty blob should still return Some.
        let mut item = HashMap::new();
        item.insert(
            VAL_ATTR.to_string(),
            AttributeValue::B(Blob::new(Vec::new())),
        );
        assert_eq!(extract_val_bytes(item), Some(Vec::new()));
    }

    #[test]
    fn extract_val_bytes_missing_val_attr() {
        // Item without VAL_ATTR returns None.
        let item = HashMap::from([(PK_ATTR.to_string(), AttributeValue::S("test".to_string()))]);
        assert_eq!(extract_val_bytes(item), None);
    }

    #[test]
    fn key_as_string_with_special_chars() {
        // UTF-8 strings with special characters should work.
        assert_eq!(
            key_as_string("special:chars:!@#$%".as_bytes()).unwrap(),
            "special:chars:!@#$%"
        );
        assert_eq!(
            key_as_string("path/to/resource".as_bytes()).unwrap(),
            "path/to/resource"
        );
    }

    fn insert(sk: &str, value_len: usize) -> SingleTableBatchOp {
        SingleTableBatchOp::Insert {
            pk: "ks".into(),
            sk: sk.into(),
            value: vec![0; value_len],
        }
    }

    fn remove(sk: &str) -> SingleTableBatchOp {
        SingleTableBatchOp::Remove {
            pk: "ks".into(),
            sk: sk.into(),
        }
    }

    fn inserts(n: usize, value_len: usize) -> Vec<SingleTableBatchOp> {
        (0..n)
            .map(|i| insert(&format!("k{i:03}"), value_len))
            .collect()
    }

    fn is_size_quota(r: Result<(), AppError>) -> bool {
        matches!(&r, Err(e @ AppError::QuotaExceeded { .. }) if e.quota_kind() == QuotaKind::Size)
    }

    #[test]
    fn a_transaction_takes_100_writes_and_no_more() {
        assert!(check_transaction(&inserts(100, 1)).is_ok());
        assert!(is_size_quota(check_transaction(&inserts(101, 1))));
    }

    #[test]
    fn a_transaction_over_4_mb_is_refused() {
        assert!(check_transaction(&inserts(10, 390 * 1024)).is_ok());
        assert!(is_size_quota(check_transaction(&inserts(11, 390 * 1024))));
    }

    #[test]
    fn sizes_count_the_attribute_names_keys_and_an_inserts_value() {
        // "pk" + "ks" + "sk" + "abc" = 9, and "val" + 10 bytes for the insert.
        assert_eq!(remove("abc").size(), 9);
        assert_eq!(insert("abc", 10).size(), 22);
    }

    /// Each item keeps its last operation, in order; the same key in another
    /// keyspace is another item.
    #[test]
    fn prepare_keeps_each_items_last_operation() {
        let other = SingleTableBatchOp::Insert {
            pk: "other".into(),
            sk: "a".into(),
            value: vec![],
        };
        let ops = prepare_ops(vec![
            insert("a", 1),
            remove("b"),
            other,
            remove("a"),
            insert("b", 2),
        ])
        .unwrap();
        let kept: Vec<_> = ops
            .iter()
            .map(|op| (op.target(), matches!(op, SingleTableBatchOp::Insert { .. })))
            .collect();
        assert_eq!(
            kept,
            [
                (("other", "a"), true),
                (("ks", "a"), false),
                (("ks", "b"), true)
            ]
        );
    }

    #[test]
    fn parts_stay_within_a_transaction_and_keep_every_write_in_order() {
        for (n, value_len) in [(250, 10), (30, 300 * 1024)] {
            let parts = split_transactions(inserts(n, value_len));
            assert!(parts.len() > 1);
            for part in &parts {
                assert!(!part.is_empty() && check_transaction(part).is_ok());
            }
            let keys: Vec<_> = parts
                .iter()
                .flatten()
                .map(|op| op.target().1.to_owned())
                .collect();
            let expected: Vec<_> = (0..n).map(|i| format!("k{i:03}")).collect();
            assert_eq!(keys, expected);
        }
        assert!(split_transactions(Vec::new()).is_empty());
    }

    // -----------------------------------------------------------------------
    // Request capture: assert what is sent on the wire, with no network.
    //
    // dynamodb-local cannot tell us whether a read was strongly consistent, so
    // the SDK's own interceptor hook records each serialised request and then
    // aborts before transmission.
    // -----------------------------------------------------------------------

    use aws_sdk_dynamodb::config::interceptors::BeforeTransmitInterceptorContextRef;
    use aws_sdk_dynamodb::config::{
        BehaviorVersion, ConfigBag, Credentials, Intercept, Region, RuntimeComponents,
    };
    use aws_sdk_dynamodb::error::BoxError;
    use std::sync::Mutex;

    /// One captured request: the DynamoDB operation and its JSON body.
    type Sent = (String, serde_json::Value);

    #[derive(Debug, Clone, Default)]
    struct Capture(Arc<Mutex<Vec<Sent>>>);

    impl Intercept for Capture {
        fn name(&self) -> &'static str {
            "capture"
        }

        fn read_before_transmit(
            &self,
            context: &BeforeTransmitInterceptorContextRef<'_>,
            _runtime_components: &RuntimeComponents,
            _cfg: &mut ConfigBag,
        ) -> Result<(), BoxError> {
            let request = context.request();
            let operation = request
                .headers()
                .get("x-amz-target")
                .and_then(|t| t.rsplit('.').next())
                .unwrap_or_default()
                .to_string();
            let body = request
                .body()
                .bytes()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or(serde_json::Value::Null);
            self.0.lock().expect("capture lock").push((operation, body));
            // Abort before the network: the call returns an error we ignore.
            Err("captured".into())
        }
    }

    fn capturing_backend(consistent_reads: Option<bool>) -> (SingleTableDynamoDbBackend, Capture) {
        let capture = Capture::default();
        let conf = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("k", "s", None, None, "test"))
            .interceptor(capture.clone())
            .build();
        let settings = Settings::from_config(&StoreConfig {
            dynamodb_table_name: Some("t".into()),
            dynamodb_consistent_reads: consistent_reads,
            ..StoreConfig::default()
        })
        .expect("settings");
        (
            SingleTableDynamoDbBackend::new(Client::from_conf(conf), settings),
            capture,
        )
    }

    /// Run every keyspace operation once and return what was sent, by operation.
    async fn exercise(backend: &SingleTableDynamoDbBackend, capture: &Capture) -> Vec<Sent> {
        let (_, ks) = backend.keyspace("meta").expect("keyspace");
        let _ = ks.get_raw(b"k".to_vec()).await;
        let _ = ks.contains_key(b"k".to_vec()).await;
        let _ = ks.prefix_iter_raw(b"p".to_vec()).await;
        let _ = ks.prefix_iter_raw(Vec::new()).await;
        let _ = ks.insert_raw(b"k".to_vec(), b"v".to_vec()).await;
        let _ = ks.remove(b"k".to_vec()).await;
        let _ = ks.take_raw_atomic(b"k".to_vec()).await;
        let _ = ks.incr_raw(b"k".to_vec()).await;
        capture.0.lock().expect("capture lock").clone()
    }

    fn consistent(body: &serde_json::Value) -> Option<bool> {
        body.get("ConsistentRead")
            .and_then(serde_json::Value::as_bool)
    }

    #[tokio::test]
    async fn reads_are_strongly_consistent_by_default() {
        let (backend, capture) = capturing_backend(None);
        let sent = exercise(&backend, &capture).await;

        let reads: Vec<_> = sent
            .iter()
            .filter(|(op, _)| op == "GetItem" || op == "Query")
            .collect();
        assert_eq!(
            reads.len(),
            4,
            "two GetItem (get, contains) and two Query (prefix, all): {sent:?}"
        );
        for (op, body) in reads {
            assert_eq!(
                consistent(body),
                Some(true),
                "{op} must be strongly consistent: {body}"
            );
        }
    }

    #[tokio::test]
    async fn reads_can_opt_out_of_strong_consistency() {
        let (backend, capture) = capturing_backend(Some(false));
        let sent = exercise(&backend, &capture).await;

        for (op, body) in sent
            .iter()
            .filter(|(op, _)| op == "GetItem" || op == "Query")
        {
            assert_ne!(consistent(body), Some(true), "{op} opted out: {body}");
        }
    }

    /// A caller that asks for a consistent keyspace gets consistent point
    /// reads even when the operator opted out; its scans follow the opt-out
    /// unless it asked for consistent scans too.
    #[tokio::test]
    async fn consistent_keyspaces_override_the_opt_out_only_where_asked() {
        let (backend, capture) = capturing_backend(Some(false));
        let (_, ks) = backend.keyspace_consistent("dids").expect("keyspace");
        let _ = ks.get_raw(b"k".to_vec()).await;
        let _ = ks.contains_key(b"k".to_vec()).await;
        let _ = ks.prefix_iter_raw(b"p".to_vec()).await;
        let (_, ks) = backend
            .keyspace_consistent_with_scans("dids")
            .expect("keyspace");
        let _ = ks.prefix_iter_raw(b"p".to_vec()).await;

        let sent = capture.0.lock().expect("capture lock").clone();
        let flags: Vec<_> = sent
            .iter()
            .map(|(op, body)| (op.as_str(), consistent(body) == Some(true)))
            .collect();
        assert_eq!(
            flags,
            [
                ("GetItem", true),
                ("GetItem", true),
                ("Query", false),
                ("Query", true)
            ],
            "{sent:?}"
        );
    }

    /// A page is one `Query` of `limit` items on the keyspace's partition,
    /// resumed from the cursor's sort key, never a walk of the whole prefix.
    #[tokio::test]
    async fn a_prefix_page_is_one_query_from_the_cursor() {
        let (backend, capture) = capturing_backend(None);
        let (_, ks) = backend.keyspace("timeseries").expect("keyspace");
        let _ = ks.prefix_page_raw(b"ts:".to_vec(), None, 50).await;
        let _ = ks
            .prefix_page_raw(b"ts:".to_vec(), Some(b"ts:a:300".to_vec()), 50)
            .await;

        let sent = capture.0.lock().expect("capture lock").clone();
        assert_eq!(sent.len(), 2, "one query a page: {sent:?}");
        for (op, body) in &sent {
            assert_eq!(op, "Query");
            assert_eq!(body["Limit"], 50);
            assert_eq!(body["ExpressionAttributeValues"][":ks"]["S"], "timeseries");
            assert_eq!(body["ExpressionAttributeValues"][":pfx"]["S"], "ts:");
        }
        assert!(
            sent[0].1.get("ExclusiveStartKey").is_none(),
            "{:?}",
            sent[0]
        );
        assert_eq!(
            sent[1].1["ExclusiveStartKey"],
            serde_json::json!({"pk": {"S": "timeseries"}, "sk": {"S": "ts:a:300"}})
        );
    }

    /// A start key outside the prefix never reaches DynamoDB, which would
    /// refuse it: before the prefix the walk starts at its beginning, after it
    /// there is nothing left.
    #[tokio::test]
    async fn a_cursor_outside_the_prefix_is_answered_without_a_start_key() {
        let (backend, capture) = capturing_backend(None);
        let (_, ks) = backend.keyspace("dids").expect("keyspace");

        let page = ks
            .prefix_page_raw(b"did:".to_vec(), Some(b"owner:a".to_vec()), 50)
            .await
            .expect("page")
            .expect("paged");
        assert!(page.rows.is_empty() && page.next.is_none());
        assert!(capture.0.lock().expect("capture lock").is_empty());

        let _ = ks
            .prefix_page_raw(b"did:".to_vec(), Some(b"content:a".to_vec()), 50)
            .await;
        let sent = capture.0.lock().expect("capture lock").clone();
        assert!(sent[0].1.get("ExclusiveStartKey").is_none(), "{sent:?}");
    }

    /// Listing keys and counting follow the scan consistency setting and send
    /// no values back.
    #[tokio::test]
    async fn key_listings_and_counts_are_queries_without_values() {
        let (backend, capture) = capturing_backend(None);
        let (_, ks) = backend.keyspace("dids").expect("keyspace");
        let _ = ks.prefix_keys_raw(b"did:".to_vec()).await;
        let _ = ks.prefix_count(Vec::new()).await;

        let sent = capture.0.lock().expect("capture lock").clone();
        assert!(
            sent.iter()
                .all(|(op, body)| op == "Query" && consistent(body) == Some(true)),
            "{sent:?}"
        );
        assert_eq!(sent[0].1["ProjectionExpression"], "sk");
        assert_eq!(sent[1].1["Select"], "COUNT");
    }

    /// An oversized item is refused before anything is sent, on its own and
    /// in a batch.
    #[tokio::test]
    async fn an_oversized_item_is_refused_before_it_is_sent() {
        let (backend, capture) = capturing_backend(None);
        let big = vec![b'x'; MAX_ITEM_BYTES];
        let (_, ks) = backend.keyspace("dids").expect("keyspace");
        let err = ks.insert_raw(b"content:a:log".to_vec(), big.clone()).await;
        assert!(
            matches!(err, Err(AppError::QuotaExceeded { .. })),
            "{err:?}"
        );

        let mut batch = backend.batch();
        batch.insert_raw("dids", b"did:a".to_vec(), b"{}".to_vec());
        batch.insert_raw("dids", b"content:a:log".to_vec(), big);
        let err = batch.commit().await;
        assert!(
            matches!(err, Err(AppError::QuotaExceeded { .. })),
            "{err:?}"
        );

        assert!(capture.0.lock().expect("capture lock").is_empty());
    }

    #[tokio::test]
    async fn writes_never_carry_a_consistency_flag() {
        let (backend, capture) = capturing_backend(None);
        let sent = exercise(&backend, &capture).await;

        for (op, body) in sent
            .iter()
            .filter(|(op, _)| matches!(op.as_str(), "PutItem" | "DeleteItem" | "UpdateItem"))
        {
            assert!(body.get("ConsistentRead").is_none(), "{op}: {body}");
        }
    }

    #[test]
    fn settings_default_to_strongly_consistent_reads() {
        let cfg = |reads| StoreConfig {
            dynamodb_table_name: Some("t".into()),
            dynamodb_consistent_reads: reads,
            ..StoreConfig::default()
        };
        assert!(Settings::from_config(&cfg(None)).unwrap().consistent_reads);
        assert!(
            Settings::from_config(&cfg(Some(true)))
                .unwrap()
                .consistent_reads
        );
        assert!(
            !Settings::from_config(&cfg(Some(false)))
                .unwrap()
                .consistent_reads
        );
    }

    #[test]
    fn the_partition_key_is_the_bare_keyspace_unless_a_namespace_is_set() {
        assert_eq!(pk_for(None, "dids"), "dids");
        assert_eq!(pk_for(Some("witness"), "dids"), "witness#dids");
    }

    #[test]
    fn namespaces_use_a_strict_allowlist() {
        for ok in ["witness", "a", "A1", "a-b_c.d", &"x".repeat(32)] {
            assert!(validate_namespace(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a#b",
            "a b",
            "a/b",
            "caf\u{e9}",
            "a\nb",
            &"x".repeat(33),
        ] {
            assert!(validate_namespace(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn settings_validate_the_namespace_and_name_the_field() {
        let cfg = |ns: Option<&str>| StoreConfig {
            dynamodb_table_name: Some("t".into()),
            dynamodb_key_namespace: ns.map(str::to_string),
            ..StoreConfig::default()
        };
        assert_eq!(Settings::from_config(&cfg(None)).unwrap().namespace, None);
        assert_eq!(
            Settings::from_config(&cfg(Some("witness")))
                .unwrap()
                .namespace
                .as_deref(),
            Some("witness")
        );
        let err = Settings::from_config(&cfg(Some("a#b")))
            .err()
            .expect("refused");
        assert!(
            matches!(&err, AppError::Config(m) if m.contains("dynamodb_key_namespace")),
            "{err:?}"
        );
    }

    #[test]
    fn a_keyspace_name_with_a_hash_is_refused() {
        let (backend, _) = capturing_backend(None);
        assert!(backend.keyspace("dids").is_ok());
        assert!(backend.keyspace("witness#dids").is_err());
    }

    // -----------------------------------------------------------------------
    // Startup probe and table-name validation
    // -----------------------------------------------------------------------

    fn is_config_error_containing(r: Result<(), AppError>, needle: &str) -> bool {
        matches!(&r, Err(AppError::Config(m)) if m.contains(needle))
    }

    #[test]
    fn a_missing_table_is_a_definitive_configuration_error() {
        let r = probe_outcome(
            Some("ResourceNotFoundException"),
            Some("Requested resource not found"),
            "my-table",
        );
        assert!(is_config_error_containing(r, "my-table"));
        let r = probe_outcome(Some("ResourceNotFoundException"), None, "my-table");
        assert!(is_config_error_containing(r, "not found"));
    }

    #[test]
    fn a_wrong_key_schema_is_a_definitive_configuration_error() {
        let r = probe_outcome(
            Some("ValidationException"),
            Some("The provided key element does not match the schema"),
            "my-table",
        );
        assert!(
            is_config_error_containing(r, "key schema"),
            "names the expected schema"
        );
    }

    #[test]
    fn anything_else_is_inconclusive_and_never_blocks_startup() {
        for code in [
            Some("AccessDeniedException"),
            Some("ThrottlingException"),
            Some("ProvisionedThroughputExceededException"),
            Some("InternalServerError"),
            None, // a dispatch failure or timeout carries no service code
        ] {
            assert!(probe_outcome(code, None, "t").is_ok(), "{code:?}");
        }
    }

    #[tokio::test]
    async fn the_probe_is_a_consistent_get_item_then_a_one_row_query_on_a_reserved_key() {
        let (backend, capture) = capturing_backend(None);
        // The captured requests are aborted before the network: inconclusive, so Ok.
        backend
            .check_table()
            .await
            .expect("an inconclusive probe must not fail startup");

        let sent = capture.0.lock().expect("capture lock").clone();
        assert_eq!(sent.len(), 2, "exactly two requests: {sent:?}");
        let (op, body) = &sent[0];
        assert_eq!(
            op, "GetItem",
            "the only permission the backend already needs"
        );
        assert_eq!(body["Key"]["pk"]["S"], "_probe");
        assert_eq!(consistent(body), Some(true));

        // The query tells the partition key from the sort key: equality on `pk`,
        // `begins_with` on `sk`, as every prefix listing does.
        let (op, body) = &sent[1];
        assert_eq!(op, "Query");
        assert_eq!(
            body["KeyConditionExpression"],
            "#pk = :ks AND begins_with(#sk, :pfx)"
        );
        assert_eq!(body["ExpressionAttributeNames"]["#pk"], "pk");
        assert_eq!(body["ExpressionAttributeNames"]["#sk"], "sk");
        assert_eq!(body["ExpressionAttributeValues"][":ks"]["S"], "_probe");
        assert_eq!(body["ExpressionAttributeValues"][":pfx"]["S"], "_probe");
        assert_eq!(body["Limit"], 1, "one row is enough to prove the schema");
        assert_eq!(consistent(body), Some(true));
    }

    #[tokio::test]
    async fn the_probe_follows_the_namespace() {
        let capture = Capture::default();
        let conf = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("k", "s", None, None, "test"))
            .interceptor(capture.clone())
            .build();
        let settings = Settings::from_config(&StoreConfig {
            dynamodb_table_name: Some("t".into()),
            dynamodb_key_namespace: Some("witness".into()),
            ..StoreConfig::default()
        })
        .expect("settings");
        let backend = SingleTableDynamoDbBackend::new(Client::from_conf(conf), settings);
        backend.check_table().await.expect("probe");
        let sent = capture.0.lock().expect("capture lock").clone();
        assert_eq!(sent[0].1["Key"]["pk"]["S"], "witness#_probe");
        assert_eq!(
            sent[1].1["ExpressionAttributeValues"][":ks"]["S"],
            "witness#_probe"
        );
    }

    #[test]
    fn a_blank_table_name_is_refused() {
        for blank in ["", " ", "\t\n"] {
            let r = Settings::from_config(&StoreConfig {
                dynamodb_table_name: Some(blank.into()),
                ..StoreConfig::default()
            });
            assert!(
                matches!(&r, Err(AppError::Config(m)) if m.contains("dynamodb_table_name")),
                "{blank:?}"
            );
        }
        assert!(
            Settings::from_config(&StoreConfig {
                dynamodb_table_name: Some("webvh".into()),
                ..StoreConfig::default()
            })
            .is_ok()
        );
    }
}
