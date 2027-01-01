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
}

impl DidHostingSessionStore {
    pub fn new(inner: KeyspaceHandle) -> Self {
        Self { inner }
    }

    pub fn handle(&self) -> &KeyspaceHandle {
        &self.inner
    }
}

#[async_trait]
impl SessionStore for DidHostingSessionStore {
    type Error = AppError;

    async fn store_session(&self, s: &Session) -> Result<(), Self::Error> {
        session::store_session(&self.inner, s).await
    }

    async fn get_session(&self, session_id: &str) -> Result<Option<Session>, Self::Error> {
        session::get_session(&self.inner, session_id).await
    }

    /// The conditional write, overriding the trait's compare-then-write
    /// default: a session that ended or changed since the refresh read it is
    /// not written, and the handler judges it again.
    ///
    /// The row itself names the token it issues, so an unchanged row is also
    /// an unchanged [`Self::current_refresh_hash`].
    async fn rotate_session(
        &self,
        read: &Session,
        read_current: Option<&str>,
        rotated: &Session,
        new_refresh_token: &str,
    ) -> Result<bool, Self::Error> {
        let issued = read
            .refresh_token
            .as_deref()
            .map(session::refresh_hash_of_stored);
        if issued.as_deref() != read_current {
            return Ok(false);
        }
        session::rotate_session(&self.inner, read, rotated, new_refresh_token).await
    }

    async fn delete_session(&self, session_id: &str) -> Result<(), Self::Error> {
        // The shared handlers end a session only when a refresh token comes back
        // that was redeemed before; otherwise they drop unanswered challenges.
        let cause = session::Cause::service("a used refresh token was presented again");
        session::delete_session(&self.inner, session_id, cause).await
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

#[cfg(all(test, feature = "store-fjall"))]
mod tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_SESSIONS, Store};
    use vti_common::auth::session::refresh_token_hash;

    const ID: &str = "did:example:dana";

    fn issued(token: &str) -> Session {
        serde_json::from_value(serde_json::json!({
            "session_id": ID,
            "did": ID,
            "challenge": "",
            "state": "Authenticated",
            "created_at": session::now_epoch(),
            "refresh_token": token,
            "refresh_expires_at": session::now_epoch() + 3600,
            "token_id": "jti-1",
        }))
        .unwrap()
    }

    /// A refresh writes only over the session it read, with the token it read
    /// as current; read again, it writes.
    #[tokio::test]
    async fn a_rotation_is_conditional_on_what_was_read() {
        let dir = tempfile::tempdir().unwrap();
        let ks = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
            ..StoreConfig::default()
        })
        .await
        .unwrap()
        .keyspace(KS_SESSIONS)
        .unwrap();
        let store = DidHostingSessionStore::new(ks.clone());
        store.store_session(&issued("refresh-1")).await.unwrap();

        let read = store.get_session(ID).await.unwrap().unwrap();
        let current = store.current_refresh_hash(ID).await.unwrap();
        assert_eq!(current, Some(refresh_token_hash("refresh-1")));
        let rotated = |read: &Session| Session {
            token_id: Some("jti-2".into()),
            ..read.clone()
        };

        // Another token was read as current.
        let other = refresh_token_hash("refresh-0");
        for other in [Some(other.as_str()), None] {
            assert!(
                !store
                    .rotate_session(&read, other, &rotated(&read), "refresh-2")
                    .await
                    .unwrap()
            );
        }

        // The session changed meanwhile.
        session::touch_last_seen(&ks, &read, session::now_epoch())
            .await
            .unwrap();
        assert!(
            !store
                .rotate_session(&read, current.as_deref(), &rotated(&read), "refresh-2")
                .await
                .unwrap()
        );
        assert_eq!(
            store.take_session_id_by_refresh("refresh-2").await.unwrap(),
            None
        );

        let read = store.get_session(ID).await.unwrap().unwrap();
        assert!(
            store
                .rotate_session(&read, current.as_deref(), &rotated(&read), "refresh-2")
                .await
                .unwrap()
        );
        assert_eq!(
            store.current_refresh_hash(ID).await.unwrap(),
            Some(refresh_token_hash("refresh-2"))
        );
        assert_eq!(
            store.take_session_id_by_refresh("refresh-2").await.unwrap(),
            Some(ID.into())
        );
    }
}
