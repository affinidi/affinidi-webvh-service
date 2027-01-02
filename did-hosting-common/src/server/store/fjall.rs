//! The embedded fjall store backend.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex};

use fjall::{KeyspaceCreateOptions, PersistMode, Readable};
use tokio::sync::{OwnedRwLockReadGuard, RwLock};
use tracing::info;

use crate::server::config::{FjallTuning, StoreConfig, human_bytes};
use crate::server::error::AppError;

use super::{BatchOps, BoxFuture, KeyspaceOps, PrefixPage, RawKvPair, StorageBackend};

// ---------------------------------------------------------------------------
// FjallBackend
// ---------------------------------------------------------------------------

pub struct FjallBackend {
    db: fjall::Database,
    locks: Arc<KeyspaceLocks>,
    /// Keeps fjall's memtables flushed (see [`super::flusher`]). Shared
    /// with every keyspace handle, so it runs as long as anything can
    /// still write.
    flusher: Arc<super::flusher::Flusher>,
    /// The directory the database was opened in, for [`StorageBackend::probe`].
    data_dir: std::path::PathBuf,
}

/// fjall's on-disk "this directory is a database root" marker
/// (`fjall::file::VERSION_MARKER`, which the crate does not re-export).
const FJALL_VERSION_MARKER: &str = "version";

/// One lock per keyspace *name*, which every write to that keyspace takes.
///
/// A write that depends on what the key holds (`take_raw_atomic`, `incr_raw`,
/// `compare_and_swap_raw`) reads and then writes, and fjall does not make the
/// two one step. It holds the lock exclusively. A plain write and a batch hold
/// it shared: beside each other, but never between that read and that write,
/// where theirs would be overwritten unseen. fjall is a single-process
/// embedded store, so excluding this process's writers is enough.
///
/// Keyed on the name, and shared with every handle and batch:
/// [`StorageBackend::keyspace`] mints a fresh `FjallKeyspace` on every call,
/// so a lock owned by that instance would exclude only callers that happened
/// to share one handle.
///
/// The guard moves into the blocking task that writes. A caller that is
/// dropped while it waits does not stop that task, and the lock must not be
/// free before the task is done.
#[derive(Default)]
struct KeyspaceLocks(StdMutex<HashMap<String, Arc<RwLock<()>>>>);

impl KeyspaceLocks {
    fn of(&self, name: &str) -> Arc<RwLock<()>> {
        let mut locks = self.0.lock().expect("keyspace lock table poisoned");
        locks.entry(name.to_string()).or_default().clone()
    }
}

/// fjall's own rule (`fjall::keyspace::name::is_valid_keyspace_name`) —
/// non-empty, at most 255 bytes. `Database::keyspace` *asserts* it, so it
/// is checked here first to turn a bad name into an error, not a panic.
fn is_valid_keyspace_name(name: &str) -> bool {
    !name.is_empty() && u8::try_from(name.len()).is_ok()
}

fn open_keyspace(db: &fjall::Database, name: &str) -> Result<fjall::Keyspace, AppError> {
    if !is_valid_keyspace_name(name) {
        return Err(AppError::Store(format!("invalid keyspace name {name:?}")));
    }
    db.keyspace(name, KeyspaceCreateOptions::default)
        .map_err(|e| AppError::Store(e.to_string()))
}

impl FjallBackend {
    /// [`super::Store::open`] and [`super::Store::open_with`] for the fjall
    /// backend — both funnel here via [`super::create_backend`], the former
    /// with `tuning` at [`FjallTuning::default()`] (fjall's own memory
    /// tuning left at its defaults).
    pub fn open_with(
        config: &StoreConfig,
        tuning: &FjallTuning,
    ) -> Result<Box<dyn StorageBackend>, AppError> {
        Ok(Box::new(Self::open_local(config, tuning)?))
    }

    /// Same logic as [`Self::open_with`], but returns the concrete
    /// `FjallBackend` rather than a boxed `dyn StorageBackend` — the trait
    /// object erases the underlying `fjall::Database`, which tests need
    /// direct access to (e.g. `cache_capacity()`) to assert a configured
    /// value actually took effect, not just that opening didn't panic.
    fn open_local(config: &StoreConfig, tuning: &FjallTuning) -> Result<Self, AppError> {
        // Defense in depth: re-checked here regardless of how `tuning` was
        // built (the config-file deserializer and `apply_fjall_env_overrides`
        // both validate already, but a directly-constructed `FjallTuning` —
        // a test fixture, a future caller — must never reach the asserting
        // `Builder` calls below with a value fjall itself would panic on.
        tuning.validate().map_err(AppError::Config)?;

        std::fs::create_dir_all(&config.data_dir).map_err(AppError::Io)?;

        let mut builder = fjall::Database::builder(&config.data_dir);
        if let Some(bytes) = tuning.block_cache {
            builder = builder.cache_size(bytes);
        }
        if let Some(bytes) = tuning.max_journal {
            builder = builder.max_journaling_size(bytes);
        }
        if let Some(bytes) = tuning.write_buffer {
            // `Builder::max_write_buffer_size` is `#[doc(hidden)]` and
            // `#[deprecated = "todo"]` upstream, and in fjall 3.1.12/3.1.13
            // the value is stored but never read: nothing enforces it.
            // The limit is enforced by [`super::flusher`] instead (same
            // value); it is still passed through here so a fjall release
            // that starts honouring it picks it up.
            #[allow(deprecated)]
            {
                builder = builder.max_write_buffer_size(Some(bytes));
            }
        }

        info!(
            path = %config.data_dir.display(),
            block_cache = %tuning.block_cache.map(human_bytes).unwrap_or_else(|| "default".to_string()),
            write_buffer = %tuning.write_buffer.map(human_bytes).unwrap_or_else(|| "default".to_string()),
            max_journal = %tuning.max_journal.map(human_bytes).unwrap_or_else(|| "default".to_string()),
            "opening fjall store"
        );

        let db = builder.open().map_err(|e| match e {
            fjall::Error::Locked => AppError::StoreLocked(e.to_string()),
            e => AppError::Store(e.to_string()),
        })?;
        // fjall 3.1 never flushes keyspaces below 64 MiB each and ignores
        // its write-buffer limit, so without this every write stays in
        // memory for the life of the process (see [`super::flusher`]).
        let flusher = super::flusher::Flusher::spawn(
            db.clone(),
            super::flusher::FlushPolicy::from_write_buffer(tuning.write_buffer),
        )
        .map_err(AppError::Io)?;

        Ok(Self {
            db,
            locks: Arc::default(),
            flusher: Arc::new(flusher),
            data_dir: config.data_dir.clone(),
        })
    }
}

impl StorageBackend for FjallBackend {
    fn keyspace(&self, name: &str) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        let ks = open_keyspace(&self.db, name)?;
        Ok((
            name.to_string(),
            Arc::new(FjallKeyspace {
                db: self.db.clone(),
                keyspace: ks,
                lock: self.locks.of(name),
                _flusher: self.flusher.clone(),
            }),
        ))
    }

    fn batch(&self) -> Box<dyn BatchOps> {
        Box::new(FjallBatch {
            db: self.db.clone(),
            batch: self.db.batch(),
            locks: self.locks.clone(),
            keyspaces: BTreeSet::new(),
            error: None,
        })
    }

    fn persist(&self) -> BoxFuture<'_, Result<(), AppError>> {
        let db = self.db.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || db.persist(PersistMode::SyncAll))
                .await
                .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
                .map_err(|e| AppError::Store(e.to_string()))?;
            Ok(())
        })
    }

    /// fjall locks its directory: one process has it open.
    fn is_shared(&self) -> bool {
        false
    }

    /// Two checks, neither a write nor a sync. An open database goes on
    /// answering from memory after its directory is deleted or its volume
    /// unmounted, so the version marker must still be there; and once fjall
    /// has hit an I/O error it is poisoned, which a buffer-only persist (no
    /// fsync) reports.
    fn probe<'a>(&'a self, _ks: &'a dyn KeyspaceOps) -> BoxFuture<'a, Result<(), AppError>> {
        let db = self.db.clone();
        let marker = self.data_dir.join(FJALL_VERSION_MARKER);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                if !marker.is_file() {
                    return Err(AppError::Store(format!(
                        "store directory no longer holds the database ({} is missing)",
                        marker.display()
                    )));
                }
                db.persist(PersistMode::Buffer)
                    .map_err(|e| AppError::Store(e.to_string()))
            })
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        })
    }
}

// ---------------------------------------------------------------------------
// FjallKeyspace
// ---------------------------------------------------------------------------

struct FjallKeyspace {
    /// Reads go through `db.snapshot()`, never `Keyspace::get` directly.
    /// fjall's direct reads look at `SeqNo::MAX` — every item already in a
    /// memtable — and a `WriteBatch` lands in the memtables item by item
    /// before its sequence number is published, so a direct read can see
    /// half a batch. A snapshot reads at the last *published* sequence
    /// number: a committed batch is seen whole or not at all, and every
    /// completed write (single ops publish too) is visible to the next read.
    db: fjall::Database,
    keyspace: fjall::Keyspace,
    /// Shared with every other handle to the same keyspace name — see
    /// [`KeyspaceLocks`].
    lock: Arc<RwLock<()>>,
    /// See [`FjallBackend::flusher`].
    _flusher: Arc<super::flusher::Flusher>,
}

impl FjallKeyspace {
    /// Run a plain write, beside others but not inside [`Self::exclusive`].
    async fn shared(
        &self,
        write: impl FnOnce(&fjall::Keyspace) -> fjall::Result<()> + Send + 'static,
    ) -> Result<(), AppError> {
        let guard = self.lock.clone().read_owned().await;
        let ks = self.keyspace.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            write(&ks)
        })
        .await
        .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        .map_err(|e| AppError::Store(e.to_string()))
    }

    /// Read `key`, and let `write` act on what it holds, with no other write
    /// to the keyspace in between.
    async fn exclusive<T: Send + 'static>(
        &self,
        key: Vec<u8>,
        write: impl FnOnce(&fjall::Keyspace, Vec<u8>, Option<Vec<u8>>) -> fjall::Result<T>
        + Send
        + 'static,
    ) -> Result<T, AppError> {
        let guard = self.lock.clone().write_owned().await;
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let current = db.snapshot().get(&ks, &key)?.map(|v| v.to_vec());
            write(&ks, key, current)
        })
        .await
        .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        .map_err(|e| AppError::Store(e.to_string()))
    }
}

impl KeyspaceOps for FjallKeyspace {
    fn pages_in_key_order(&self) -> bool {
        true
    }
    fn insert_raw(&self, key: Vec<u8>, value: Vec<u8>) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(self.shared(move |ks| ks.insert(key, value)))
    }

    fn get_raw(&self, key: Vec<u8>) -> BoxFuture<'_, Result<Option<Vec<u8>>, AppError>> {
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        Box::pin(async move {
            let result = tokio::task::spawn_blocking(move || db.snapshot().get(&ks, key))
                .await
                .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
                .map_err(|e| AppError::Store(e.to_string()))?;
            Ok(result.map(|v| v.to_vec()))
        })
    }

    fn remove(&self, key: Vec<u8>) -> BoxFuture<'_, Result<(), AppError>> {
        Box::pin(self.shared(move |ks| ks.remove(key)))
    }

    fn contains_key(&self, key: Vec<u8>) -> BoxFuture<'_, Result<bool, AppError>> {
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || db.snapshot().contains_key(&ks, key))
                .await
                .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
                .map_err(|e| AppError::Store(e.to_string()))
        })
    }

    fn prefix_iter_raw(&self, prefix: Vec<u8>) -> BoxFuture<'_, Result<Vec<RawKvPair>, AppError>> {
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<Vec<RawKvPair>, AppError> {
                let mut results = Vec::new();
                for guard in db.snapshot().prefix(&ks, &prefix) {
                    let (key, value) = guard
                        .into_inner()
                        .map_err(|e| AppError::Store(e.to_string()))?;
                    results.push((key.to_vec(), value.to_vec()));
                }
                Ok(results)
            })
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        })
    }

    fn prefix_keys_raw(&self, prefix: Vec<u8>) -> BoxFuture<'_, Result<Vec<Vec<u8>>, AppError>> {
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<Vec<Vec<u8>>, AppError> {
                let mut keys = Vec::new();
                for guard in db.snapshot().prefix(&ks, &prefix) {
                    let key = guard.key().map_err(|e| AppError::Store(e.to_string()))?;
                    keys.push(key.to_vec());
                }
                Ok(keys)
            })
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        })
    }

    fn prefix_page_raw(
        &self,
        prefix: Vec<u8>,
        cursor: Option<Vec<u8>>,
        limit: usize,
    ) -> BoxFuture<'_, Result<Option<PrefixPage>, AppError>> {
        let (db, ks) = (self.db.clone(), self.keyspace.clone());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<Option<PrefixPage>, AppError> {
                use std::ops::Bound;
                // The cursor is the last key of the previous page.
                let start = match cursor {
                    Some(a) if a.as_slice() >= prefix.as_slice() => Bound::Excluded(a),
                    _ => Bound::Included(prefix.clone()),
                };
                let limit = limit.max(1);
                let mut page = PrefixPage {
                    ordered: true,
                    ..PrefixPage::default()
                };
                for guard in db.snapshot().range(&ks, (start, Bound::Unbounded)) {
                    let (key, value) = guard
                        .into_inner()
                        .map_err(|e| AppError::Store(e.to_string()))?;
                    if !key.starts_with(&prefix) {
                        break;
                    }
                    if page.rows.len() == limit {
                        // One more within the prefix: the walk goes on.
                        page.next = page.rows.last().map(|(k, _)| k.clone());
                        break;
                    }
                    page.rows.push((key.to_vec(), value.to_vec()));
                }
                Ok(Some(page))
            })
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        })
    }

    fn take_raw_atomic(&self, key: Vec<u8>) -> BoxFuture<'_, Result<Option<Vec<u8>>, AppError>> {
        Box::pin(self.exclusive(key, |ks, key, current| {
            if current.is_some() {
                ks.remove(key)?;
            }
            Ok(current)
        }))
    }

    fn incr_raw(&self, key: Vec<u8>) -> BoxFuture<'_, Result<u64, AppError>> {
        Box::pin(self.exclusive(key, |ks, key, current| {
            let next = current
                .map(|bytes| decode_counter(&bytes))
                .unwrap_or(0)
                .saturating_add(1);
            ks.insert(key, encode_counter(next))?;
            Ok(next)
        }))
    }

    fn compare_and_swap_raw(
        &self,
        key: Vec<u8>,
        expected: Option<Vec<u8>>,
        new: Vec<u8>,
    ) -> BoxFuture<'_, Result<bool, AppError>> {
        Box::pin(self.exclusive(key, move |ks, key, current| {
            if current != expected {
                return Ok(false);
            }
            ks.insert(key, new)?;
            Ok(true)
        }))
    }
}

/// A counter as 8 big-endian bytes. Malformed or short values decode to 0
/// (defensive: a counter key should never hold anything else).
fn decode_counter(bytes: &[u8]) -> u64 {
    bytes.try_into().map(u64::from_be_bytes).unwrap_or_default()
}

fn encode_counter(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// FjallBatch — uses native OwnedWriteBatch directly
// ---------------------------------------------------------------------------

struct FjallBatch {
    db: fjall::Database,
    batch: fjall::OwnedWriteBatch,
    locks: Arc<KeyspaceLocks>,
    /// The keyspaces written to, whose locks `commit` takes, in one order.
    keyspaces: BTreeSet<String>,
    /// The first operation that could not be staged. A batch is all or
    /// nothing: once one op is lost, committing the rest would write a
    /// partial update the caller believes was atomic, so `commit` returns
    /// this instead and writes nothing.
    error: Option<AppError>,
}

impl FjallBatch {
    fn stage(&mut self, op: &str, keyspace: &str) -> Option<fjall::Keyspace> {
        if self.error.is_some() {
            return None;
        }
        match open_keyspace(&self.db, keyspace) {
            Ok(ks) => {
                self.keyspaces.insert(keyspace.to_string());
                Some(ks)
            }
            Err(e) => {
                tracing::error!(keyspace, error = %e, "batch {op}: keyspace lookup failed");
                self.error = Some(AppError::Store(format!(
                    "batch {op} on keyspace {keyspace:?}: {e}"
                )));
                None
            }
        }
    }
}

impl BatchOps for FjallBatch {
    fn insert_raw(&mut self, keyspace: &str, key: Vec<u8>, value: Vec<u8>) {
        if let Some(ks) = self.stage("insert", keyspace) {
            self.batch.insert(&ks, key, value);
        }
    }

    fn remove(&mut self, keyspace: &str, key: Vec<u8>) {
        if let Some(ks) = self.stage("remove", keyspace) {
            self.batch.remove(&ks, key);
        }
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), AppError>> {
        Box::pin(async move {
            if let Some(e) = self.error {
                // Dropping the uncommitted batch discards every staged op.
                return Err(e);
            }
            let mut guards: Vec<OwnedRwLockReadGuard<()>> = Vec::new();
            for keyspace in &self.keyspaces {
                guards.push(self.locks.of(keyspace).read_owned().await);
            }
            let batch = self.batch;
            tokio::task::spawn_blocking(move || {
                let _guards = guards;
                batch.commit().map_err(|e| AppError::Store(e.to_string()))
            })
            .await
            .map_err(|e| AppError::Internal(format!("blocking task panicked: {e}")))?
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::FjallBackend;
    use crate::server::config::{FjallTuning, MIN_MAX_JOURNAL_BYTES, MIN_WRITE_BUFFER_BYTES};
    use std::path::PathBuf;

    async fn temp_store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let store = Store::open(&config).await.unwrap();
        (store, dir)
    }

    /// The directory a store holds stays while a keyspace of it is in use, and
    /// goes with the last one.
    #[tokio::test]
    async fn a_held_directory_goes_with_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();
        let config = StoreConfig {
            data_dir: path.clone(),
            ..StoreConfig::default()
        };
        let store = Store::open(&config).await.expect("open").holding(dir);
        let ks = store.keyspace("held").expect("keyspace");
        drop(store);
        ks.insert_raw("k", "v").await.expect("insert");
        assert!(path.exists());
        drop(ks);
        assert!(!path.exists());
    }

    /// The shared `KeyspaceOps` contract every backend runs
    /// ([`super::super::conformance`]); the tests below are fjall's own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conformance_suite() {
        let (store, _dir) = temp_store().await;
        conformance::run(&store, &conformance::namespace()).await;
    }

    #[tokio::test]
    async fn a_write_is_tracked_even_when_it_fails_and_a_read_is_not() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        ks.insert("key1", &"hello").await.unwrap();

        let ((), wrote) = track_writes(async {
            let _: Option<String> = ks.get("key1").await.unwrap();
            ks.contains_key("key1").await.unwrap();
            ks.prefix_iter_raw("key").await.unwrap();
        })
        .await;
        assert!(!wrote, "reads are not writes");

        let refused = ks.throttled_writes_after(Arc::new(0.into()));
        let (result, wrote) = track_writes(refused.insert("key2", &"world")).await;
        assert!(result.unwrap_err().is_store_throttled());
        assert!(wrote, "a refused write may still have landed");

        let ((), wrote) = track_writes(async {
            let mut batch = store.batch();
            batch.remove(&ks, "key1");
            batch.commit().await.unwrap();
        })
        .await;
        assert!(wrote, "a batch commit is a write");
    }

    /// The serialisation must hold across *separately obtained* handles —
    /// every request handler calls `store.keyspace(..)` for itself, and
    /// each call mints a new `FjallKeyspace`. A lock owned by the instance
    /// would let these callers interleave their get-then-write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn incr_raw_serialises_across_separate_handles() {
        let (store, _dir) = temp_store().await;

        const N: u64 = 200;
        let mut handles = Vec::new();
        for _ in 0..N {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let ks = store.keyspace("test").unwrap();
                ks.incr_raw(b"counter:x".to_vec()).await.unwrap()
            }));
        }
        let mut results: Vec<u64> = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }
        results.sort_unstable();
        assert_eq!(
            results,
            (1..=N).collect::<Vec<_>>(),
            "lost or duplicate increment across handles"
        );
    }

    /// `take_raw` across separately obtained handles: exactly one winner
    /// per key, however many callers race.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn take_raw_atomic_serialises_across_separate_handles() {
        let (store, _dir) = temp_store().await;
        const KEYS: usize = 40;
        const RACERS: usize = 16;
        let seed = store.keyspace("test").unwrap();
        for k in 0..KEYS {
            seed.insert_raw(format!("refresh:{k}"), b"session".to_vec())
                .await
                .unwrap();
        }

        let mut handles = Vec::new();
        for k in 0..KEYS {
            for _ in 0..RACERS {
                let store = store.clone();
                handles.push(tokio::spawn(async move {
                    let ks = store.keyspace("test").unwrap();
                    (
                        k,
                        ks.take_raw(format!("refresh:{k}")).await.unwrap().is_some(),
                    )
                }));
            }
        }
        let mut winners = vec![0usize; KEYS];
        for h in handles {
            let (k, won) = h.await.unwrap();
            if won {
                winners[k] += 1;
            }
        }
        assert!(
            winners.iter().all(|w| *w == 1),
            "every key must be claimed exactly once, got {winners:?}"
        );
    }

    /// Run `op` until it has paused `pauses` times, run `other`, then finish
    /// `op`. `None` when `op` was done before that.
    async fn interrupted<T>(
        op: impl Future<Output = T>,
        pauses: usize,
        other: impl Future<Output = ()>,
    ) -> Option<T> {
        let mut op = crate::server::store::test_support::Turns::new(op);
        if op.pause(pauses).await.is_some() {
            return None;
        }
        other.await;
        Some(op.finish().await)
    }

    /// A plain write that lands while a take, an increment or a swap is under
    /// way comes after it. None of them writes over it, having read the key
    /// before it.
    #[tokio::test]
    async fn a_plain_write_is_not_lost_to_a_conditional_one() {
        let (store, _dir) = temp_store().await;
        // Separate handles: the lock belongs to the keyspace, not the handle.
        let ks = store.keyspace("test").unwrap();
        let plain = store.keyspace("test").unwrap();
        let before = super::encode_counter(5);
        for op in ["take", "incr", "swap"] {
            for write in ["insert", "remove", "batch insert", "batch remove"] {
                for pauses in 1..10 {
                    ks.insert_raw("k", before.clone()).await.unwrap();
                    let conditional = async {
                        match op {
                            "take" => {
                                ks.take_raw("k").await.unwrap();
                            }
                            "incr" => {
                                ks.incr_raw("k").await.unwrap();
                            }
                            _ => {
                                ks.compare_and_swap_raw("k", Some(before.clone()), "swapped")
                                    .await
                                    .unwrap();
                            }
                        }
                    };
                    let other = async {
                        let mut batch = store.batch();
                        match write {
                            "insert" => plain.insert_raw("k", "plain").await.unwrap(),
                            "remove" => plain.remove("k").await.unwrap(),
                            "batch insert" => batch.insert_raw(&plain, "k", "plain"),
                            _ => batch.remove(&plain, "k"),
                        }
                        batch.commit().await.unwrap();
                    };
                    if interrupted(conditional, pauses, other).await.is_none() {
                        break;
                    }
                    let expected = write.ends_with("insert").then(|| b"plain".to_vec());
                    assert_eq!(
                        ks.get_raw("k").await.unwrap(),
                        expected,
                        "{write} during {op}, pause {pauses}"
                    );
                }
            }
        }
    }

    /// Batches over the same keyspaces, staged in either order, do not wait
    /// for each other in a circle, with conditional writes queued between them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn batches_across_keyspaces_do_not_deadlock() {
        let (store, _dir) = temp_store().await;
        let mut tasks = Vec::new();
        for n in 0..16 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let (a, b) = (store.keyspace("a").unwrap(), store.keyspace("b").unwrap());
                for _ in 0..200 {
                    let (first, second) = if n % 2 == 0 { (&a, &b) } else { (&b, &a) };
                    let mut batch = store.batch();
                    batch.insert_raw(first, "k", "v");
                    batch.insert_raw(second, "k", "v");
                    batch.commit().await.unwrap();
                    first.incr_raw("n").await.unwrap();
                }
            }));
        }
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            for task in tasks {
                task.await.unwrap();
            }
        })
        .await
        .expect("every batch commits");
    }

    /// A committed batch is seen whole or not at all. fjall applies a batch
    /// to its memtables item by item before publishing it, so a direct
    /// `Keyspace::get` (which reads at `SeqNo::MAX`) could see `a` from a
    /// batch whose `b` was not applied yet. Reading `a` then `b`, `b` must
    /// never be behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_batch_is_never_seen_half_applied() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let read = |ks: KeyspaceHandle, key: &'static str| async move {
            ks.get_raw(key)
                .await
                .unwrap()
                .map_or(0, |v| super::decode_counter(&v))
        };
        let mut observers = Vec::new();
        for _ in 0..4 {
            let (ks, done) = (ks.clone(), done.clone());
            observers.push(tokio::spawn(async move {
                while !done.load(Ordering::Acquire) {
                    let a = read(ks.clone(), "a").await;
                    let b = read(ks.clone(), "b").await;
                    if b < a {
                        return Some((a, b));
                    }
                }
                None
            }));
        }
        for n in 1..=2000u64 {
            let mut batch = store.batch();
            batch.insert_raw(&ks, "a", super::encode_counter(n));
            batch.insert_raw(&ks, "b", super::encode_counter(n));
            batch.commit().await.unwrap();
        }
        done.store(true, Ordering::Release);
        for o in observers {
            assert_eq!(o.await.unwrap(), None, "saw a batch half-applied (a, b)");
        }
    }

    /// A batch op that cannot be staged must fail the whole batch: the
    /// committed state is all of it or none of it, never "everything but
    /// the op that was logged and dropped".
    #[tokio::test]
    async fn batch_with_an_unstageable_op_commits_nothing() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        ks.insert_raw("existing", b"keep".to_vec()).await.unwrap();

        let mut bad = ks.clone();
        bad.name = String::new(); // fjall refuses an empty keyspace name

        let mut batch = store.batch();
        batch.insert_raw(&ks, "first", b"1".to_vec());
        batch.insert_raw(&bad, "lost", b"x".to_vec());
        batch.remove(&ks, "existing");
        batch.insert_raw(&ks, "last", b"2".to_vec());
        let err = batch.commit().await.expect_err("partial batch must fail");
        assert!(err.to_string().contains("keyspace"), "got: {err}");

        assert!(ks.get_raw("first").await.unwrap().is_none());
        assert!(ks.get_raw("last").await.unwrap().is_none());
        assert_eq!(
            ks.get_raw("existing").await.unwrap(),
            Some(b"keep".to_vec())
        );
    }

    #[tokio::test]
    async fn prefix_page_raw_walks_a_prefix_in_key_order() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        for k in ["a:0", "p:3", "p:1", "p:2", "q:0"] {
            ks.insert_raw(k, k.as_bytes().to_vec()).await.unwrap();
        }
        let keys = |page: &PrefixPage| -> Vec<String> {
            page.rows
                .iter()
                .map(|(k, _)| String::from_utf8(k.clone()).unwrap())
                .collect()
        };
        let first = ks.prefix_page_raw("p:", None, 2).await.unwrap().unwrap();
        assert_eq!(keys(&first), ["p:1", "p:2"]);
        assert!(first.ordered);
        assert_eq!(first.next.as_deref(), Some(&b"p:2"[..]));
        let rest = ks
            .prefix_page_raw("p:", first.next, 2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(keys(&rest), ["p:3"], "stops at the end of the prefix");
        assert_eq!(rest.next, None, "the walk is complete");

        // A page that ends exactly at the end of the prefix is the last.
        let exact = ks.prefix_page_raw("p:", None, 3).await.unwrap().unwrap();
        assert_eq!(keys(&exact), ["p:1", "p:2", "p:3"]);
        assert_eq!(exact.next, None);
    }

    /// Collect a walk's keys, page by page.
    async fn walked(mut walk: crate::server::store::PrefixWalk<'_>) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(rows) = walk.next_page().await.unwrap() {
            out.extend(rows.into_iter().map(|(k, _)| String::from_utf8(k).unwrap()));
        }
        out
    }

    #[tokio::test]
    async fn walks_cover_the_prefix_on_every_kind_of_backend() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        for i in 0..23 {
            ks.insert_raw(format!("p:{i:02}"), b"v".to_vec())
                .await
                .unwrap();
        }
        ks.insert_raw("q:0", b"v".to_vec()).await.unwrap();
        let expected: Vec<String> = (0..23).map(|i| format!("p:{i:02}")).collect();

        assert!(ks.pages_in_key_order());
        assert_eq!(walked(ks.walk("p:", 5)).await, expected);
        // Starting after a key skips through it.
        assert_eq!(
            walked(ks.walk_after("p:", Some(b"p:19".to_vec()), 2)).await,
            ["p:20", "p:21", "p:22"]
        );

        // Hash-ordered pages: every key once, in some order; a walk cannot
        // start mid-prefix, so `walk_after` starts at the beginning.
        let hashed = ks.with_hash_ordered_pages();
        assert!(!hashed.pages_in_key_order());
        let mut got = walked(hashed.walk("p:", 4)).await;
        got.sort();
        assert_eq!(got, expected);
        let mut got = walked(hashed.walk_after("p:", Some(b"p:19".to_vec()), 4)).await;
        got.sort();
        assert_eq!(got, expected);

        // A backend that cannot page: one read of the whole prefix.
        let unordered = ks.without_ordered_pages();
        assert_eq!(walked(unordered.walk("p:", 4)).await, expected);

        assert_eq!(ks.approximate_len().await.unwrap(), 24);
    }

    #[tokio::test]
    async fn verify_integrity_counts_bad_json_and_skips_raw_rows() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("test").unwrap();
        ks.insert_raw("did:a", b"{}".to_vec()).await.unwrap();
        ks.insert_raw("did:b", b"not json".to_vec()).await.unwrap();
        ks.insert_raw("content:a:log", b"{\"x\":1}\nraw".to_vec())
            .await
            .unwrap();
        ks.insert_raw("domain:a.example:a", b"a".to_vec())
            .await
            .unwrap();
        for i in 0..300 {
            ks.insert_raw(format!("usage:{i}"), b"{\"count\":1,\"bytes\":0}".to_vec())
                .await
                .unwrap();
        }
        assert_eq!(ks.verify_integrity().await.unwrap(), 1);
    }

    // =======================================================================
    // Fjall memory settings (`FjallTuning` / STORAGE_FJALL_*)
    // =======================================================================

    /// `Store::open` — every pre-existing call site — must behave exactly
    /// as it did before `open_with` existed: fjall's own default cache
    /// capacity, no builder method called for write buffer or journal.
    /// `open_local` with `FjallTuning::default()` is exactly what
    /// `Store::open` reaches, via `Store::open_with` and `create_backend`.
    #[test]
    fn open_leaves_fjalls_own_default_cache_capacity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let backend = FjallBackend::open_local(&config, &FjallTuning::default()).expect("open");
        // fjall's own built-in default (see `fjall::db_config::Config::new`).
        assert_eq!(backend.db.cache_capacity(), 32 * 1024 * 1024);
    }

    /// `open_with` given `FjallTuning::default()` is identical to `open` —
    /// the shape [`Store::open`] is defined in terms of.
    #[test]
    fn open_with_default_tuning_matches_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let backend = FjallBackend::open_local(&config, &FjallTuning::default())
            .expect("open_with default tuning");
        assert_eq!(backend.db.cache_capacity(), 32 * 1024 * 1024);
    }

    /// A configured block cache reaches fjall's `Database` unchanged — the
    /// one setting fjall exposes a public getter for, so this is a
    /// concrete, not just "it didn't panic", check that the value actually
    /// took effect. `write_buffer` and `max_journal` are wired through the
    /// identical `if let Some(bytes) = ... { builder = builder.method(bytes) }`
    /// shape in `open_local`, and are exercised below by the
    /// success/refusal boundary tests instead, since fjall does not expose
    /// a getter for either configured maximum.
    #[test]
    fn configured_tuning_opens_and_the_block_cache_takes_effect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let tuning = FjallTuning {
            block_cache: Some(8 * 1024 * 1024),
            write_buffer: Some(MIN_WRITE_BUFFER_BYTES),
            max_journal: Some(MIN_MAX_JOURNAL_BYTES),
        };
        let backend =
            FjallBackend::open_local(&config, &tuning).expect("open_with configured tuning");
        assert_eq!(backend.db.cache_capacity(), 8 * 1024 * 1024);
    }

    /// A `FjallTuning` built by hand (bypassing the deserializer and
    /// `apply_fjall_env_overrides`, both of which already validate) with a
    /// below-floor value is still refused at `open_with` — the
    /// `tuning.validate()` defense-in-depth check — naming the setting,
    /// not a fjall panic.
    #[test]
    fn open_with_refuses_a_below_floor_setting_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let tuning = FjallTuning {
            block_cache: None,
            write_buffer: None,
            max_journal: Some(1024), // far under the 64 MiB floor
        };
        let Err(err) = FjallBackend::open_with(&config, &tuning) else {
            panic!("a below-floor max_journal must be refused");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("fjall.max_journal"),
            "error must name the setting, got: {msg}"
        );
    }

    /// Zero is refused with the same clear naming, not silently ignored.
    #[test]
    fn open_with_refuses_a_zero_setting_naming_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let tuning = FjallTuning {
            block_cache: Some(0),
            write_buffer: None,
            max_journal: None,
        };
        let Err(err) = FjallBackend::open_with(&config, &tuning) else {
            panic!("a zero block_cache must be refused");
        };
        let msg = err.to_string();
        assert!(msg.contains("fjall.block_cache"), "got: {msg}");
        assert!(msg.contains("zero"), "got: {msg}");
    }

    /// `Store::open_with` (the public, async wrapper every real startup path
    /// calls) reaches the same fjall database with the configured tuning.
    #[tokio::test]
    async fn store_open_with_applies_configured_tuning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        };
        let tuning = FjallTuning {
            block_cache: Some(16 * 1024 * 1024),
            write_buffer: None,
            max_journal: None,
        };
        // Only asserts the call succeeds and yields a usable store — the
        // block-cache-takes-effect assertion above already exercises the
        // same code path at the concrete-type level, where fjall's getter
        // is reachable.
        let store = Store::open_with(&config, &tuning)
            .await
            .expect("store opens with configured tuning");
        let ks = store.keyspace("test").unwrap();
        ks.insert("k", &"v").await.unwrap();
        let val: Option<String> = ks.get("k").await.unwrap();
        assert_eq!(val, Some("v".to_string()));
    }

    /// Raw-byte entries (reverse indexes holding a bare mnemonic, JSONL logs)
    /// are not JSON and must not be reported as corrupt; a JSON-typed key
    /// holding garbage still is.
    #[tokio::test]
    async fn verify_integrity_skips_raw_byte_entries() {
        let (store, _dir) = temp_store().await;
        let ks = store.keyspace("dids").unwrap();
        ks.insert_raw(b"name:example.com:alice".to_vec(), b"alice-vta".to_vec())
            .await
            .unwrap();
        ks.insert_raw(b"owner:did:key:z6Mk:alice".to_vec(), b"alice".to_vec())
            .await
            .unwrap();
        ks.insert_raw(b"hw:id:abc".to_vec(), b"{\"a\":1}\n{\"b\":2}\n".to_vec())
            .await
            .unwrap();
        ks.insert_raw(b"content:alice:log".to_vec(), b"{}\n{}\n".to_vec())
            .await
            .unwrap();
        ks.insert("did:alice", &"ok").await.unwrap();
        assert_eq!(ks.verify_integrity().await.unwrap(), 0);

        ks.insert_raw(b"did:bad".to_vec(), b"not json".to_vec())
            .await
            .unwrap();
        assert_eq!(ks.verify_integrity().await.unwrap(), 1);
    }
}
