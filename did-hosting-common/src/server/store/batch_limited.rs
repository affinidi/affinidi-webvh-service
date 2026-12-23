//! Test support: a store whose atomic batches are bounded.
//!
//! The embedded fjall store takes a batch of any size. The network backends
//! refuse one over their bound, writing nothing; this gives a test the same
//! refusal without a database.

use std::sync::Arc;

use super::{BatchOps, BoxFuture, KeyspaceOps, StorageBackend, Store};
use crate::server::error::{AppError, QuotaKind};

impl Store {
    /// This store, refusing any atomic batch of more than `max_ops` writes as
    /// a bounded backend does. Rows are shared with `self`.
    pub fn with_batch_limit(&self, max_ops: usize) -> Self {
        Self {
            inner: Arc::new(BatchLimited {
                inner: self.inner.clone(),
                max_ops,
            }),
        }
    }
}

struct BatchLimited {
    inner: Arc<dyn StorageBackend>,
    max_ops: usize,
}

impl StorageBackend for BatchLimited {
    fn keyspace(&self, name: &str) -> Result<(String, Arc<dyn KeyspaceOps>), AppError> {
        self.inner.keyspace(name)
    }

    fn batch(&self) -> Box<dyn BatchOps> {
        Box::new(LimitedBatch {
            inner: self.inner.batch(),
            ops: 0,
            max_ops: self.max_ops,
        })
    }

    fn persist(&self) -> BoxFuture<'_, Result<(), AppError>> {
        self.inner.persist()
    }
}

struct LimitedBatch {
    inner: Box<dyn BatchOps>,
    ops: usize,
    max_ops: usize,
}

impl BatchOps for LimitedBatch {
    fn insert_raw(&mut self, keyspace: &str, key: Vec<u8>, value: Vec<u8>) {
        self.ops += 1;
        self.inner.insert_raw(keyspace, key, value);
    }

    fn remove(&mut self, keyspace: &str, key: Vec<u8>) {
        self.ops += 1;
        self.inner.remove(keyspace, key);
    }

    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), AppError>> {
        if self.ops > self.max_ops {
            let message = format!("{} writes is over the limit of {}", self.ops, self.max_ops);
            return Box::pin(async move { Err(AppError::quota(QuotaKind::Size, message)) });
        }
        self.inner.commit()
    }

    fn commit_in_parts(self: Box<Self>) -> BoxFuture<'static, Result<(), AppError>> {
        self.inner.commit_in_parts()
    }
}
