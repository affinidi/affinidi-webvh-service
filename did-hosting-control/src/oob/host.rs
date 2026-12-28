//! This control plane as a [`vti_oob_server::OobHost`]: what wallet sign-in
//! needs of it that the shared crate cannot know.
//!
//! - **Who may approve**: an ACL entry, at every gate (`prove` before any DID
//!   is resolved, and `respond`), and again at `redeem`.
//! - **The step signer**: the service identity's current signing key — its
//!   `operational` key at key assurance level 2 or 3, which signs every Trust
//!   Task it sends (VTI-KEY-081), and its one key at level 1. Steps of the
//!   attested exchange (`claim/0.2`, `prove/0.3`, `respond/0.3`), signed for
//!   `assertionMethod`, are served only at level 1 (VTI-KEY-087,
//!   [`super::OobRuntime::serves_attested_steps`]).
//! - **Carried proofs**: `identify` under the member's `authentication`
//!   relationship, by the shared
//!   [`did_hosting_common::server::trust_tasks::TransportBoundVerifier`]; a
//!   grant by the approval verifier the VTC uses, under the relationship its
//!   version names — `assertionMethod` for `grant/0.3` and `0.4`,
//!   `authentication` for `grant/0.5`, the operational exchange a member at
//!   key assurance level 2 sends (VTI-KEY-089) — and from such a member only
//!   under its `operational` key (VTI-KEY-234), and never from a DID whose
//!   log is deactivated. A grant signed by the session key of one of the
//!   approver's own console sessions is refused in every version
//!   (VTI-KEY-235).
//! - **What `redeem` issues**: an ordinary console session with `K_b` as its
//!   session key, its bearer tokens handed back under `ext`
//!   ([`super::http::SESSION_EXT_NAMESPACE`]). `redeem` re-checks the ACL
//!   but **not** the approver's deactivation, which `respond` read fresh from
//!   the log: a deactivation landing between the two is not seen. The window
//!   is bounded by the exchange's decision window
//!   ([`vti_oob_server::DECISION_WINDOW_SECS`], from the claim, covering
//!   `respond` and `redeem` alike), so it is at most that long.
//!
//! The service has one audience, the console ([`ConsoleAudience`]), and
//! offers no `signingScope`.

use std::net::IpAddr;
use std::sync::Mutex;

use did_hosting_common::server::auth::session::{
    create_authenticated_session, is_session_key_of, now_epoch,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use trust_tasks_proof::affinidi::{CryptoSuite, SignOptions, sign_trust_task};
use trust_tasks_rs::TrustTask;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_oob_server::types::StepProof;
use vti_oob_server::{
    AMR, Approved, Audience, Completion, Eligibility, Gate, OobHost, OobMessages, SESSION_EXT,
    SignInEvent,
};
use vti_trust_task_server::AcceptedIdStore;

use super::http::OobRecords;
use crate::server::AppState;

/// The longest DID an ACL lookup is asked about.
const MAX_DID_LEN: usize = 512;

/// The longest a console session from a wallet sign-in lasts, whatever the
/// grant's `sessionEndsAt` asks for (up to the specification's 30 days): the
/// eight hours this service has always given a wallet sign-in.
pub const WALLET_SESSION_MAX_SECS: u64 = 8 * 3600;

/// How long after its `issuedAt` an `auth/oob/*` document is accepted, and so
/// how long its `id` is remembered. A sign-in is over in minutes; a stated
/// `expiresAt` may shorten this, never lengthen it.
pub const OOB_DOCUMENT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// The console session [`OobHost::complete`] created: its bearer tokens for the
/// `redeem` response, and its id, to end it if that response cannot be sent.
pub(crate) struct Issued {
    pub tokens: Value,
    pub session_id: String,
}

/// The one result a sign-in here can ask for: a console session. A request
/// naming any audience under [`SESSION_EXT`] is refused rather than read as
/// this one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConsoleAudience {
    #[default]
    Console,
}

impl Audience for ConsoleAudience {
    fn from_ext(ext: Option<&Value>) -> Result<Self, String> {
        match ext.and_then(|e| e.get(SESSION_EXT)) {
            None => Ok(Self::Console),
            Some(_) => Err(format!(
                "this service has one sign-in audience, its console; ext[\"{SESSION_EXT}\"] \
                 names none it serves"
            )),
        }
    }

    fn to_ext(self) -> Option<Value> {
        None
    }
}

/// The host, for one document.
pub(crate) struct DidHostingOob<'a> {
    state: &'a AppState,
    records: &'a OobRecords,
    /// The console session [`OobHost::complete`] created, for the `redeem`
    /// response.
    issued: Mutex<Option<Issued>>,
}

impl<'a> DidHostingOob<'a> {
    pub(crate) fn new(state: &'a AppState, records: &'a OobRecords) -> Self {
        Self {
            state,
            records,
            issued: Mutex::new(None),
        }
    }

    /// The session [`OobHost::complete`] issued, once.
    pub(crate) fn take_issued(&self) -> Option<Issued> {
        self.issued.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    async fn is_allowed(&self, did: &str) -> Result<bool, AppError> {
        if did.len() > MAX_DID_LEN {
            return Ok(false);
        }
        did_hosting_common::server::acl::get_acl_entry(&self.state.acl_ks, did)
            .await
            .map(|e| e.is_some())
            .map_err(|e| AppError::Internal(format!("ACL lookup: {e}")))
    }

    fn verifier(
        &self,
    ) -> Result<&did_hosting_common::server::trust_tasks::TransportBoundVerifier, AppError> {
        self.state
            .trust_tasks_verifier
            .as_deref()
            .ok_or_else(|| AppError::Internal("no Trust Task verifier configured".into()))
    }

    /// The console session for an approved request: tokens bound to `K_b`,
    /// never outliving the grant's `sessionEndsAt`, nor
    /// [`WALLET_SESSION_MAX_SECS`].
    async fn create_session(
        &self,
        subject: &str,
        start_key: &str,
        not_after: u64,
    ) -> Result<(Issued, u64), String> {
        let state = self.state;
        let role = did_hosting_common::server::acl::check_acl(&state.acl_ks, subject)
            .await
            .map_err(|e| e.to_string())?;
        let jwt_keys = state.jwt_keys.as_ref().ok_or("JWT keys not configured")?;
        let multikey = vti_oob_server::did_key_multikey(start_key)
            .ok_or("session key is not a did:key")?
            .to_string();
        let now = now_epoch();
        let auth = &state.config.auth;
        // The absolute lifetime `auth/refresh` enforces: never past
        // `sessionEndsAt`, never past eight hours, and never past the
        // configured absolute lifetime of any session.
        let ends_at = not_after
            .min(now + WALLET_SESSION_MAX_SECS)
            .min(now + auth.absolute_session_lifetime);
        let ttl = ends_at.saturating_sub(now).max(1);
        let tokens = create_authenticated_session(
            &state.sessions_ks,
            jwt_keys,
            subject,
            &role,
            auth.access_token_expiry.min(ttl),
            auth.refresh_token_expiry.min(ttl),
            Some(multikey),
            Some((AMR.iter().map(|s| s.to_string()).collect(), "aal1".into())),
        )
        .await
        .map_err(|e| e.to_string())?;
        crate::trust_tasks_auth::store_auth_proxy_meta(state, &tokens.session_id, None, ends_at)
            .await
            .map_err(|e| e.to_string())?;
        let session_id = tokens.session_id.clone();
        let canonical = tokens.into_canonical();
        let tokens = serde_json::to_value(&canonical.tokens).map_err(|e| e.to_string())?;
        Ok((Issued { tokens, session_id }, ends_at))
    }
}

/// Parse a carried document for a verifier.
fn parse(received: &Value) -> Result<TrustTask<Value>, AppError> {
    serde_json::from_value(received.clone())
        .map_err(|_| AppError::Unauthorized("not a Trust Task document".into()))
}

#[async_trait::async_trait]
impl OobHost for DidHostingOob<'_> {
    type Audience = ConsoleAudience;

    fn records(&self) -> &KeyspaceHandle {
        &self.records.requests
    }

    async fn service_did(&self) -> Option<String> {
        self.state.config.server_did.clone()
    }

    async fn public_url(&self) -> Option<String> {
        self.state.config.public_url.clone()
    }

    async fn service_name(&self) -> Option<String> {
        let url = self.state.config.public_url.as_deref()?;
        super::http::portal_origin(url).map(|(_, host)| host)
    }

    fn locate(&self, address: IpAddr) -> Option<String> {
        self.state.oob.geoip().locate(address)
    }

    async fn serves_attested_steps(&self) -> Result<bool, String> {
        self.state.oob.serves_attested_steps(self.state).await
    }

    async fn sign_step(&self, response: &mut Value, proof: StepProof) -> Result<(), String> {
        let did = self
            .state
            .config
            .server_did
            .as_deref()
            .ok_or("server_did not configured")?;
        // The current generation's signing key: the `operational` key at
        // level 2 or 3 (VTI-KEY-081).
        let secret =
            crate::signing::control_signing_secret(self.state, did).map_err(|e| e.to_string())?;
        // `assertionMethod` only while the service is at level 1, where its
        // one key is listed under every relationship; never at level 2 or 3,
        // which serve no attested step (VTI-KEY-087). The crate asks before
        // it gets here; this holds even if it did not. And only with the key
        // the level was read for: a level read before a move to level 2 never
        // lets the new operational key sign for `assertionMethod`.
        if proof == StepProof::Attestation
            && !self
                .state
                .oob
                .serves_attested_steps_with(self.state, &secret.id)
                .await?
        {
            return Err(
                "this service separates its keys by role and signs no sign-in step for \
                 assertionMethod (VTI-KEY-087)"
                    .into(),
            );
        }
        // Addressed to the wallet's lock key, which has no document to read a
        // posture from: a `pq` service signs with a set, any other with one
        // proof.
        if proof == StepProof::Authentication {
            let signer = crate::signing::control_document_signer(self.state, did)
                .map_err(|e| e.to_string())?;
            let document = parse(response).map_err(|e| e.to_string())?;
            let signed = did_hosting_common::server::trust_tasks::sign_document(&document, &signer)
                .await
                .map_err(|e| e.to_string())?;
            *response = serde_json::to_value(&signed).map_err(|e| e.to_string())?;
            return Ok(());
        }
        *response = sign_trust_task(
            response,
            &secret,
            SignOptions::new()
                .with_proof_purpose(proof.proof_purpose())
                .with_cryptosuite(CryptoSuite::EddsaJcs2022),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn verify_authentication(&self, received: &Value) -> Result<String, AppError> {
        let doc = parse(received)?;
        self.verifier()?
            .verify_operational(&doc)
            .await
            .map_err(|e| AppError::Unauthorized(e.to_string()))?;
        doc.issuer
            .ok_or_else(|| AppError::Unauthorized("the document names no issuer".into()))
    }

    /// The approval verifier the VTC uses
    /// ([`vti_trust_task_server::verify::verify_received_approval_proof`]),
    /// over the grant **as received**: the relationship its version names —
    /// `assertionMethod` for `grant/0.3` and `0.4`, `authentication` for
    /// `grant/0.5` (VTI-KEY-089) — by a key the member lists there
    /// (VTI-KEY-022); and from a member that separates its keys by role (key
    /// assurance level 2 or 3), only a method bound to `operational`, whatever
    /// the version, never one bound to `authenticator` (VTI-KEY-101,
    /// VTI-KEY-234).
    ///
    /// Resolved through this service's DID cache, which serves a document
    /// cached before a deactivation, so the proven signer is then held to a
    /// fresh read of its DID log
    /// ([`TransportBoundVerifier::require_not_deactivated`]): a deactivated
    /// `did:webvh` (or `did:scid`) identity is refused at this door as at
    /// every other. The whole check is bounded by
    /// [`OobHost::carried_proof_timeout`], as resolving the `identify` is.
    ///
    /// [`TransportBoundVerifier::require_not_deactivated`]: did_hosting_common::server::trust_tasks::TransportBoundVerifier::require_not_deactivated
    async fn verify_grant(&self, received: &Value, type_uri: &str) -> Result<String, AppError> {
        let check = async {
            let resolver = vta_sdk::trust_task_proof::TrustTaskVmResolver::from_optional(
                self.state.did_resolver.clone(),
            );
            let signer = vti_trust_task_server::verify::verify_received_approval_proof(
                &resolver, received, type_uri,
            )
            .await?;
            self.verifier()?
                .require_not_deactivated(&signer)
                .await
                .map_err(|e| AppError::Unauthorized(e.to_string()))?;
            Ok(signer)
        };
        tokio::time::timeout(self.carried_proof_timeout(), check)
            .await
            .map_err(|_| {
                AppError::Unauthorized("the approver's DID did not resolve in time".into())
            })?
    }

    /// Whether `signer` is the session key of one of the approver's own
    /// console sessions ([`is_session_key_of`]) — a key that signs for the
    /// approver, not as the approver: from `grant/0.5` it signs for
    /// `authentication` as the member does, so only this record tells them
    /// apart (VTI-KEY-235).
    ///
    /// The crate asks this only once the grant's signer is its issuer, the
    /// DID that identified at `prove`, so the approver is `signer` itself.
    /// Another subject's session naming the same key does not count: a
    /// session key is bound without proof of possession, and counting it would
    /// let one member lock another out.
    /// Bounded like the grant's verification ([`Self::carried_proof_timeout`]),
    /// and over at most `MAX_SESSIONS_PER_KEY` index rows: a lookup that runs
    /// out of time or rows is an `Err`, which the crate refuses (fails closed).
    async fn acts_for_approver(&self, signer: &str) -> Result<bool, AppError> {
        tokio::time::timeout(
            self.carried_proof_timeout(),
            is_session_key_of(&self.state.sessions_ks, signer, signer),
        )
        .await
        .map_err(|_| AppError::Internal("session lookup timed out".into()))?
        .map_err(|e| AppError::Internal(format!("session lookup: {e}")))
    }

    /// A short window: `issuedAt` required, at most
    /// [`OOB_DOCUMENT_MAX_AGE`] old, and a stated `expiresAt` honoured only up
    /// to that horizon — so no document can make this service remember its
    /// `id` for longer than five minutes. The framework's default (a 30-day
    /// expiry horizon) would let a stranger's documents fill the record.
    fn freshness_policy(&self) -> trust_tasks_rs::FreshnessPolicy {
        trust_tasks_rs::FreshnessPolicy::consequential()
            .with_max_age(OOB_DOCUMENT_MAX_AGE)
            .with_expiry_horizon(OOB_DOCUMENT_MAX_AGE)
    }

    // `prove_refusal_floor` is the crate's default, as the VTC's is: every
    // refused `prove` is held to two seconds, so its timing does not say
    // whether a DID is in the ACL (T15, VTI-OPS-035). Sign-in is served over
    // HTTPS only, where the wait holds the caller's own connection and no
    // shared pool (`vti_common::inbound_slot`).

    fn accepted_ids(&self) -> &dyn AcceptedIdStore {
        &self.records.accepted
    }

    async fn gate(
        &self,
        gate: Gate,
        _audience: ConsoleAudience,
        did: &str,
    ) -> Result<Eligibility, AppError> {
        Ok(if self.is_allowed(did).await? {
            Eligibility::Eligible
        } else {
            Eligibility::Refused {
                reason: match gate {
                    Gate::Decided => "no longer in the ACL",
                    _ => "not in the ACL",
                }
                .into(),
            }
        })
    }

    fn signing_scope(&self, _audience: ConsoleAudience) -> Option<Vec<String>> {
        None
    }

    async fn audit(&self, event: SignInEvent<'_, ConsoleAudience>) {
        #[cfg(test)]
        self.state
            .oob
            .audited_for_tests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((
                event.stage.to_string(),
                event.reason.unwrap_or_default().to_string(),
            ));
        tracing::info!(
            audit = true,
            op = "auth/oob",
            stage = event.stage,
            request_id = %event.record.request_id,
            did = event.member.unwrap_or_default(),
            reason = event.reason.unwrap_or_default(),
            "wallet sign-in"
        );
    }

    async fn complete(
        &self,
        approved: Approved<'_, ConsoleAudience>,
    ) -> Result<Completion, AppError> {
        let subject = approved.subject;
        // Still in the ACL, now. The request is already spent.
        if !self.is_allowed(subject).await? {
            return Ok(Completion::NotAuthorized);
        }
        let label = did_hosting_common::server::acl::get_acl_entry(&self.state.acl_ks, subject)
            .await
            .ok()
            .flatten()
            .and_then(|e| e.label)
            .filter(|l| !l.trim().is_empty());
        match self
            .create_session(subject, &approved.record.start_key, approved.not_after)
            .await
        {
            Ok((issued, ends_at)) => {
                *self.issued.lock().unwrap_or_else(|p| p.into_inner()) = Some(issued);
                let display_name = label.unwrap_or_else(|| subject.to_string());
                Ok(Completion::Issued {
                    display_name: display_name.chars().take(128).collect(),
                    ends_at,
                })
            }
            Err(e) => {
                tracing::error!(error = %e, "auth/oob/redeem: session creation failed");
                Ok(Completion::NotAuthorized)
            }
        }
    }

    fn messages(&self) -> OobMessages {
        OobMessages {
            request_https_only: "auth/oob/request is accepted only over HTTPS from the console",
            request_wrong_origin: "auth/oob/request is accepted only from this service's console",
            redeem_https_only: "auth/oob/redeem is served only over HTTPS",
            not_set_up: "wallet sign-in is not configured on this server",
        }
    }
}
