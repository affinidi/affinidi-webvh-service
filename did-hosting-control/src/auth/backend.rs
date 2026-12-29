//! did-hosting-control `AuthBackend` impl.
//!
//! Wires the canonical `/auth/*` handlers in `vti_common::auth::handlers`
//! to did-hosting-control's storage (`sessions_ks`, `acl_ks`), JWT
//! minter, and Role enum.
//!
//! Behaviour vs vti-common's defaults:
//!
//! - Per-DID rate limit is **off** at the canonical-handler level
//!   (`max_pending_challenges_per_did = 0`). did-hosting-control
//!   keeps its existing O(1) `PendingChallengeTracker` on `AppState`:
//!   `routes::auth::issue_challenge` reserves a slot around the
//!   canonical-handler call (for the plain `/api/auth/challenge` route
//!   and the `auth/challenge` Trust Task alike), and a successful authenticate releases it. The canonical handler's O(N)
//!   prefix-scan rate-limit would be redundant + slower; preserving
//!   the tracker is a deliberate choice (the gating mechanism is
//!   the same, just measured differently).
//! - DID-method allowlist: trait default (accept any).
//! - TEE attestation: trait default (not attested). did-hosting
//!   doesn't run in a TEE.
//! - Audit hook: trait default (`tracing::info!(audit=true)`).

use async_trait::async_trait;
use std::sync::Arc;

use did_hosting_common::server::auth::DidHostingSessionStore;
use did_hosting_common::server::auth::jwt::JwtKeys;
use vti_common::auth::backend::{AuthBackend, RoleResolution};

use crate::server::AppState;
use did_hosting_common::server::acl::Role;
use did_hosting_common::server::error::AppError;

pub struct DidHostingControlAuthBackend {
    state: Arc<AppState>,
    sessions: DidHostingSessionStore,
    jwt_keys: Arc<JwtKeys>,
    /// For a refresh, the access token id its session was pinned to when the
    /// refresh began.
    refreshes: Option<String>,
}

impl DidHostingControlAuthBackend {
    pub fn from_state(state: &AppState) -> Result<Self, AppError> {
        let jwt_keys = state
            .jwt_keys
            .clone()
            .ok_or_else(|| AppError::Internal("JWT keys not configured".into()))?;
        let sessions = DidHostingSessionStore::new(state.sessions_ks.clone());
        Ok(Self {
            state: Arc::new(state.clone()),
            sessions,
            jwt_keys,
            refreshes: None,
        })
    }

    /// The backend for one refresh that presents `refresh_token`
    /// ([`DidHostingSessionStore::for_refresh`]).
    pub fn for_refresh(state: &AppState, refresh_token: &str) -> Result<Self, AppError> {
        Ok(Self {
            sessions: DidHostingSessionStore::for_refresh(state.sessions_ks.clone(), refresh_token),
            ..Self::from_state(state)?
        })
    }

    /// Keep a step-up opened in the session open across this refresh. `token_id`
    /// is the access token id that session is pinned to now.
    pub(crate) fn keeping_step_up(mut self, token_id: Option<String>) -> Self {
        self.refreshes = token_id;
        self
    }
}

#[async_trait]
impl AuthBackend for DidHostingControlAuthBackend {
    type Store = DidHostingSessionStore;
    type Error = AppError;
    type Role = Role;

    fn sessions(&self) -> &Self::Store {
        &self.sessions
    }

    async fn mint_access_token(
        &self,
        subject: &str,
        session_id: &str,
        role: &Self::Role,
        _contexts: &[String],
        amr: &[String],
        acr: &str,
        _tee_attested: bool,
        ttl_secs: u64,
        jti: &str,
    ) -> Result<String, Self::Error> {
        // did-hosting's Claims has no `contexts` or `tee_attested`
        // fields — both args are accepted by the canonical
        // signature but ignored here. did-hosting's ACL is flat
        // and there's no TEE deployment surface.
        let mut claims = JwtKeys::new_claims(
            subject.to_string(),
            session_id.to_string(),
            role.to_string(),
            ttl_secs,
        );
        claims.amr = amr.to_vec();
        claims.acr = acr.to_string();
        // Override `new_claims`' own random `jti`: the caller pins this nonce
        // to the session's `token_id`, and the `AuthClaims` extractor rejects
        // any token whose `jti` doesn't match it.
        claims.jti = jti.to_string();
        // The canonical refresh mints first and then pins the session to this
        // token, so the step-up knows the new id before the session has it. One
        // that can't be kept has to be started again; that is no reason to
        // withhold the tokens.
        if let Some(from) = &self.refreshes
            && let Err(e) =
                crate::control_tasks::auth::carry_step_up(&self.state, session_id, from, jti).await
        {
            tracing::warn!(session_id, error = %e, "could not keep a pending step-up open");
        }
        self.jwt_keys
            .encode(&claims)
            .map_err(|e| AppError::Internal(format!("jwt encode failed: {e:?}")))
    }

    async fn check_acl(&self, did: &str) -> Result<RoleResolution<Self::Role>, Self::Error> {
        let role = did_hosting_common::server::acl::check_acl(&self.state.acl_ks, did).await?;
        // A `MetricsReader` is a counters-only sidecar credential and must
        // never obtain an interactive session. The challenge/authenticate
        // (AwsSigV4/WebAuthn) flow mints its token through this backend rather
        // than `create_authenticated_session`, so the refusal lives here too —
        // the two together keep the role off every sign-in path.
        if matches!(role, Role::MetricsReader) {
            return Err(AppError::Unauthorized(
                "a metrics-reader credential cannot authenticate an interactive session".into(),
            ));
        }
        // did-hosting's ACL is flat (no per-context scoping); leave
        // contexts empty so the JWT carries no scope claim.
        Ok(RoleResolution::new(role))
    }

    fn challenge_ttl(&self) -> u64 {
        self.state.config.auth.challenge_ttl
    }

    fn access_token_ttl(&self) -> u64 {
        self.state.config.auth.access_token_expiry
    }

    fn refresh_token_ttl(&self) -> u64 {
        self.state.config.auth.refresh_token_expiry
    }

    /// Disable canonical per-DID rate limiting — the existing
    /// O(1) `PendingChallengeTracker` on AppState owns this
    /// concern. See module-level docs.
    fn max_pending_challenges_per_did(&self) -> usize {
        0
    }
}
