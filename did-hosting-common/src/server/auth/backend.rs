//! did-hosting-side [`SessionStore`] adapter for did-hosting's
//! [`KeyspaceHandle`].
//!
//! VTI's canonical /auth/* handlers in
//! `vti_common::auth::handlers` operate over the
//! [`vti_common::auth::SessionStore`] trait. did-hosting writes
//! its own adapter (rather than reusing vti-common's
//! `KeyspaceSessionStore`) because the two repos carry separate
//! `KeyspaceHandle` types — vti-common's is a Local/Vsock enum,
//! did-hosting's is a struct with a pluggable backend trait
//! (fjall, Redis, DynamoDB, …).
//!
//! Each did-hosting service (control / server / witness) builds
//! its own `AuthBackend` impl on top of [`SessionStore`] —
//! they all share the same storage adapter but differ in
//! transport (REST id_token vs DIDComm) and in role / ACL
//! resolution.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use vti_common::auth::backend::SessionStore;
use vti_common::auth::session::{Session, SessionState};

use crate::server::auth::session;
use crate::server::error::AppError;
use crate::server::store::KeyspaceHandle;

/// `SessionStore` impl backed by did-hosting's `KeyspaceHandle`.
///
/// Thin newtype rather than a blanket impl so the
/// canonical-handler dispatch ergonomics match vti-common's
/// `KeyspaceSessionStore` (`backend.sessions().store_session(...)`).
#[derive(Clone)]
pub struct DidHostingSessionStore {
    inner: KeyspaceHandle,
    /// Set on the store handed to one refresh.
    refresh: Option<Arc<Refresh>>,
}

/// The refresh a [`DidHostingSessionStore::for_refresh`] store serves.
struct Refresh {
    /// The refresh token its client presented.
    presented: String,
    /// The session as the refresh read it.
    read: Mutex<Option<Session>>,
}

impl DidHostingSessionStore {
    pub fn new(inner: KeyspaceHandle) -> Self {
        Self {
            inner,
            refresh: None,
        }
    }

    /// The store for one `/auth/refresh` that presents `refresh_token`: the
    /// session it stores replaces the one it read only while that session
    /// still issues `refresh_token` ([`session::rotate_session`]).
    ///
    /// Only for as long as the canonical handler writes without a condition:
    /// once it stores through `SessionStore::rotate_session`, that method takes
    /// this one's place.
    pub fn for_refresh(inner: KeyspaceHandle, refresh_token: &str) -> Self {
        Self {
            inner,
            refresh: Some(Arc::new(Refresh {
                presented: refresh_token.to_string(),
                read: Mutex::new(None),
            })),
        }
    }

    pub fn handle(&self) -> &KeyspaceHandle {
        &self.inner
    }
}

#[async_trait]
impl SessionStore for DidHostingSessionStore {
    type Error = AppError;

    async fn store_session(&self, s: &Session) -> Result<(), Self::Error> {
        let Some(refresh) = &self.refresh else {
            return session::store_session(&self.inner, s).await;
        };
        let read = refresh
            .read
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| AppError::Internal("a refresh stored before it read".into()))?;
        if session::rotate_session(&self.inner, &read, s, &refresh.presented).await? {
            Ok(())
        } else {
            Err(AppError::Authentication(
                "the session ended while the refresh was in flight".into(),
            ))
        }
    }

    async fn get_session(&self, session_id: &str) -> Result<Option<Session>, Self::Error> {
        let session = session::get_session(&self.inner, session_id).await?;
        if let Some(refresh) = &self.refresh {
            *refresh.read.lock().unwrap_or_else(|e| e.into_inner()) = session.clone();
        }
        Ok(session)
    }

    async fn delete_session(&self, session_id: &str) -> Result<(), Self::Error> {
        session::delete_session(&self.inner, session_id).await
    }

    /// The atomic claim, overriding the trait's get-then-delete default: the
    /// canonical authenticate handler consumes a challenge with this, and so
    /// does challenge eviction on the control plane, so of an authentication
    /// and an eviction racing for one challenge exactly one wins.
    async fn take_session(&self, session_id: &str) -> Result<Option<Session>, Self::Error> {
        session::take_session(&self.inner, session_id).await
    }

    async fn store_refresh_index(
        &self,
        refresh_token: &str,
        session_id: &str,
    ) -> Result<(), Self::Error> {
        // A rotation writes the index with the session: written again here, it
        // could outlive a session that ended since.
        if self.refresh.is_some() {
            return Ok(());
        }
        session::store_refresh_index(&self.inner, refresh_token, session_id).await
    }

    async fn take_session_id_by_refresh(
        &self,
        refresh_token: &str,
    ) -> Result<Option<String>, Self::Error> {
        session::take_session_id_by_refresh(&self.inner, refresh_token).await
    }

    /// Read from the session row, which keeps the token's digest rather
    /// than the token. The canonical handler's fallback would hash the row's
    /// value again, and no presented token would ever match.
    async fn current_refresh_hash(&self, session_id: &str) -> Result<Option<String>, Self::Error> {
        Ok(session::get_session(&self.inner, session_id)
            .await?
            .and_then(|s| s.refresh_token)
            .map(|stored| session::refresh_hash_of_stored(&stored)))
    }

    /// O(N) prefix-scan implementation. did-hosting historically
    /// kept an O(1) per-DID tracker on control but not on
    /// server/witness; this canonical path uses the shared O(N)
    /// surface for all three. Acceptable at the keyspace sizes
    /// did-hosting operates at today; revisit if the count
    /// becomes a bottleneck (move the tracker behind a
    /// `pending_challenges:` keyspace shared by all three
    /// services).
    async fn count_pending_challenges(&self, did: &str) -> Result<usize, Self::Error> {
        let entries = self.inner.prefix_iter_raw("session:").await?;
        let mut count = 0usize;
        for (_key, value) in entries {
            if let Ok(s) = serde_json::from_slice::<Session>(&value)
                && s.did == did
                && s.state == SessionState::ChallengeSent
            {
                count += 1;
            }
        }
        Ok(count)
    }
}
