//! Passkey management as Trust Tasks: `auth/passkey/list/0.1` (a subject's
//! own inventory), `auth/passkey/admin-list/0.1` (an administrator reading
//! one subject's inventory, by purpose), and `auth/passkey/revoke/{start,
//! finish}/0.2` (revoking one credential — the caller's own, or, for an
//! administrator, another subject's).
//!
//! **Revoke is a re-authentication ceremony, not a bare delete.** `start`
//! answers a fresh WebAuthn user-verification challenge over the *caller's*
//! own credentials (the person acting proves they are present, whoever owns
//! the credential being revoked); `finish` verifies that assertion and only
//! then unbinds the named credential. This is deliberate even for an
//! administrator: an administrator's own standing can be re-checked at
//! commit time (`notAuthorized`), and nothing is unbound until a real
//! passkey ceremony completes.
//!
//! A lost passkey is recovered by an administrator revoking the missing
//! credential (freeing the subject to enrol a replacement) or, for a locked-
//! out subject with none left, by re-inviting them (`enrol::invite`).

use did_hosting_common::tasks::auth::passkey::{admin_list, list, revoke};
use serde_json::{Value, json};
use tracing::{info, warn};
use webauthn_rs::prelude::{CredentialID, Passkey, PublicKeyCredential};

use did_hosting_common::server::acl::{Role, get_acl_entry};
use did_hosting_common::server::auth::session::{Cause, SessionFate, now_epoch};
use did_hosting_common::server::passkey::invite::Purpose;
use did_hosting_common::server::passkey::store::{self as pk, PasskeyUser, cred_id_hex};

use super::enrol::{credential_store, require_webauthn, uv_options};
use super::{Cx, TaskError, at, typed};
use crate::server::AppState;
use did_hosting_common::server::error::AppError;

/// How long a revocation's user-verification ceremony stays open.
const CEREMONY_TTL_SECS: u64 = 300;

fn revocation_key(id: &str) -> String {
    format!("pk_revoke:{id}")
}

/// The per-process lock that serialises every read-modify-write of one
/// subject's credentials of one purpose — revocations against each other (so
/// two racing revokes can't each see the other's credential still present
/// and both pass the last-login-passkey guard) and against enrolment (so
/// neither write loses the other's change). In-process, like every other
/// `PathLocks` invariant here: the control plane is single-instance.
pub(crate) async fn credentials_guard(
    state: &AppState,
    purpose: Purpose,
    subject: &str,
) -> did_hosting_common::server::path_locks::PathGuard {
    state
        .path_locks
        .guard(&format!(
            "::passkey-credentials:{}:{subject}",
            purpose.as_str()
        ))
        .await
}

/// An open revocation: the producer's own user-verification ceremony, bound
/// server-side to the one credential it authorises unbinding. Its WebAuthn
/// state lives inside it, so one atomic take by the first finish that
/// presents its id consumes both.
#[derive(serde::Serialize, serde::Deserialize)]
struct RevocationCeremony {
    /// Who must answer the user-verification challenge: the caller of
    /// `revoke/start`, whoever the target credential belongs to.
    producer: String,
    target_subject: String,
    target_purpose: Purpose,
    /// Hex-encoded, as the store keys credentials — for lookups.
    target_credential_id_hex: String,
    /// Base64url, exactly as `revoke/start` received it — echoed back at
    /// `finish` rather than re-derived, so the response names the credential
    /// exactly as the producer named it.
    target_credential_id_wire: String,
    expires_at: u64,
    webauthn: webauthn_rs::prelude::PasskeyAuthentication,
}

/// A wire credential id — base64url, the same encoding `serde_json::to_value`
/// gives a `CredentialID` on the way out — decoded to the hex form the store
/// indexes by. `None` for anything that isn't valid base64url.
fn hex_from_wire(wire: &str) -> Option<String> {
    let id: CredentialID = serde_json::from_value(Value::String(wire.to_string())).ok()?;
    Some(cred_id_hex(&id))
}

/// The `RegisteredCredential` / `ListedCredential` shape both list tasks
/// answer: they differ only in title, and in `signCount`, which this service
/// does not track (WebAuthn's own signature counter is `Passkey`-internal and
/// not exposed by the library for reporting — most passkeys never increment
/// it anyway, being synchronised rather than device-bound).
fn credential_summary(user: &PasskeyUser, passkey: &Passkey) -> Result<Value, TaskError> {
    let id = cred_id_hex(passkey.cred_id());
    let mut v = json!({
        "credentialId": serde_json::to_value(passkey.cred_id())?,
        "registeredAt": at(user.registered_at.get(&id).copied().unwrap_or(0)),
    });
    if let Some(label) = user.labels.get(&id) {
        v["deviceLabel"] = json!(label);
    }
    Ok(v)
}

/// `auth/passkey/list/0.1`: the caller's own passkeys, of every purpose —
/// login and step-up alike, since it is the subject's own inventory rather
/// than an administrator's purpose-scoped read (`admin-list`).
pub(crate) async fn list(
    cx: &Cx<'_>,
    _p: list::v0_1::Payload,
) -> Result<list::v0_1::Response, TaskError> {
    use list::v0_1::error_codes;

    let auth = cx.auth().await?;
    let state = cx.state;
    if state.webauthn.is_none() {
        return Err(TaskError::Declared(
            error_codes::PASSKEYS_NOT_SUPPORTED,
            "this service does not manage passkeys".into(),
        ));
    }
    let mut credentials = Vec::new();
    for purpose in [Purpose::Session, Purpose::StepUp] {
        let ks = credential_store(state, purpose)?;
        if let Some(user) = pk::get_passkey_user_by_did(&ks, &auth.did).await? {
            for passkey in &user.credentials {
                credentials.push(credential_summary(&user, passkey)?);
            }
        }
    }
    credentials.sort_by(|a, b| {
        b["registeredAt"]
            .as_str()
            .unwrap_or_default()
            .cmp(a["registeredAt"].as_str().unwrap_or_default())
    });
    typed(
        json!({ "credentials": credentials }),
        "passkey list response",
    )
}

/// `auth/passkey/admin-list/0.1`: one subject's passkeys of one purpose.
/// Administrator only.
pub(crate) async fn admin_list(
    cx: &Cx<'_>,
    p: admin_list::v0_1::Payload,
) -> Result<admin_list::v0_1::Response, TaskError> {
    use admin_list::v0_1::{PayloadPurpose, error_codes};

    let auth = cx.auth().await?;
    if auth.role != Role::Admin {
        return Err(TaskError::Declared(
            error_codes::NOT_ADMINISTRATOR,
            "administrator standing required".into(),
        ));
    }
    let state = cx.state;
    if state.webauthn.is_none() {
        return Err(TaskError::Declared(
            error_codes::PURPOSE_NOT_SUPPORTED,
            "this service does not manage passkeys".into(),
        ));
    }
    let subject = p.subject.to_string();
    if get_acl_entry(&state.acl_ks, &subject).await?.is_none() {
        return Err(TaskError::Declared(
            error_codes::SUBJECT_UNKNOWN,
            "this service does not recognise the subject".into(),
        ));
    }
    let purpose = match p.purpose {
        PayloadPurpose::Session => Purpose::Session,
        PayloadPurpose::StepUp => Purpose::StepUp,
        _ => {
            return Err(TaskError::Declared(
                error_codes::PURPOSE_NOT_SUPPORTED,
                "this service manages session and stepUp credentials only".into(),
            ));
        }
    };
    let ks = credential_store(state, purpose)?;
    let mut credentials = Vec::new();
    if let Some(user) = pk::get_passkey_user_by_did(&ks, &subject).await? {
        for passkey in &user.credentials {
            credentials.push(credential_summary(&user, passkey)?);
        }
    }
    typed(
        json!({ "credentials": credentials, "purpose": purpose.as_str(), "subject": subject }),
        "passkey admin-list response",
    )
}

/// The credential named by `cred_hex`, for `target_subject`, in whichever of
/// the two credential stores holds it.
async fn find_credential(
    state: &AppState,
    target_subject: &str,
    cred_hex: &str,
) -> Result<Option<(Purpose, PasskeyUser)>, AppError> {
    for purpose in [Purpose::Session, Purpose::StepUp] {
        let ks = credential_store(state, purpose)
            .map_err(|_| AppError::Internal("credential store lookup failed".into()))?;
        if let Some(user) = pk::get_passkey_user_by_did(&ks, target_subject).await?
            && user
                .credentials
                .iter()
                .any(|c| cred_id_hex(c.cred_id()) == cred_hex)
        {
            return Ok(Some((purpose, user)));
        }
    }
    Ok(None)
}

/// `auth/passkey/revoke/start/0.2`: open a user-verification ceremony over
/// the caller's own credentials, bound server-side to the credential it will
/// authorise unbinding.
pub(crate) async fn revoke_start(
    cx: &Cx<'_>,
    p: revoke::start::v0_2::Payload,
) -> Result<revoke::start::v0_2::Response, TaskError> {
    use revoke::start::v0_2::error_codes;

    let auth = cx.auth().await?;
    let state = cx.state;
    require_webauthn(state)?;

    let target_subject = match p.subject.as_ref().map(|s| s.to_string()) {
        Some(s) if s != auth.did => {
            if auth.role != Role::Admin {
                return Err(TaskError::Declared(
                    error_codes::NOT_AUTHORIZED,
                    "only an administrator may revoke another subject's passkey".into(),
                ));
            }
            s
        }
        Some(s) => s,
        None => auth.did.clone(),
    };

    let cred_hex = hex_from_wire(p.credential_id.as_str()).ok_or_else(|| {
        TaskError::Declared(
            error_codes::CREDENTIAL_NOT_FOUND,
            "not a recognised credential id".into(),
        )
    })?;
    let Some((purpose, target_user)) = find_credential(state, &target_subject, &cred_hex).await?
    else {
        return Err(TaskError::Declared(
            error_codes::CREDENTIAL_NOT_FOUND,
            "no such credential for that subject".into(),
        ));
    };
    if purpose == Purpose::Session && target_user.credentials.len() <= 1 {
        return Err(TaskError::Declared(
            error_codes::LAST_CREDENTIAL,
            "the subject's last login passkey cannot be revoked this way".into(),
        ));
    }

    // The producer's own presence: a fresh assertion from their login
    // passkey, the credential every enrolled subject can be expected to
    // hold and the one they re-authenticate with elsewhere in this console.
    let producer_ks = credential_store(state, Purpose::Session)?;
    let producer_user = pk::get_passkey_user_by_did(&producer_ks, &auth.did)
        .await?
        .filter(|u| !u.credentials.is_empty())
        .ok_or_else(|| {
            TaskError::Declared(
                error_codes::REAUTH_UNAVAILABLE,
                "you hold no passkey this service can re-verify you with".into(),
            )
        })?;
    let webauthn = require_webauthn(state)?;
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&producer_user.credentials)
        .map_err(|e| AppError::Internal(format!("webauthn revoke start failed: {e}")))?;

    let revocation_id = format!("rvk_{}", uuid::Uuid::new_v4().simple());
    let ceremony = RevocationCeremony {
        producer: auth.did.clone(),
        target_subject: target_subject.clone(),
        target_purpose: purpose,
        target_credential_id_hex: cred_hex,
        target_credential_id_wire: p.credential_id.to_string(),
        expires_at: now_epoch() + CEREMONY_TTL_SECS,
        webauthn: auth_state,
    };
    state
        .sessions_ks
        .insert(revocation_key(&revocation_id), &ceremony)
        .await?;
    info!(
        did = %auth.did,
        target_subject = %target_subject,
        purpose = purpose.as_str(),
        "passkey revocation started"
    );
    typed(
        json!({ "revocationId": revocation_id, "uvOptions": uv_options(&rcr)? }),
        "revoke start response",
    )
}

/// What revoking one of a subject's passkeys does to one of its sessions.
///
/// `login_passkey`: the revoked passkey is a login (`session`) passkey, which
/// can sign a session in; a step-up passkey only elevates one. `keep`: the
/// session the revocation was made from.
fn passkey_revocation_fate(
    session: &did_hosting_common::server::auth::session::Session,
    login_passkey: bool,
    keep: Option<&str>,
) -> SessionFate {
    let by_passkey = session.amr.iter().any(|m| m == "passkey");
    let by_did = session.amr.iter().any(|m| m == "did");
    match (by_passkey, by_did) {
        // Signed in with a passkey. The session the revocation was made from
        // is kept: its holder has just passed user verification.
        (true, false) if login_passkey && keep != Some(session.session_id.as_str()) => {
            SessionFate::End
        }
        // Signed in with the subject's DID and elevated with a passkey: the
        // elevation goes, on the revoking session too.
        (true, true) => SessionFate::Demote,
        _ => SessionFate::Keep,
    }
}

/// `auth/passkey/revoke/finish/0.2`: verify the producer's user-verification
/// assertion and, on success, unbind the credential the matching `start`
/// bound server-side.
pub(crate) async fn revoke_finish(
    cx: &Cx<'_>,
    p: revoke::finish::v0_2::Payload,
) -> Result<revoke::finish::v0_2::Response, TaskError> {
    use revoke::finish::v0_2::error_codes;

    let auth = cx.auth().await?;
    let state = cx.state;
    let revocation_id = p.revocation_id.to_string();
    let not_found = || {
        TaskError::Declared(
            error_codes::REVOCATION_NOT_FOUND,
            "no pending revocation has that id".into(),
        )
    };
    // Only its producer can consume a revocation: checked before the take,
    // so someone else presenting the id can't cancel it. The take is the
    // single-use claim — of two racing finishes, one gets it.
    let peeked: RevocationCeremony = state
        .sessions_ks
        .get(revocation_key(&revocation_id))
        .await?
        .ok_or_else(not_found)?;
    if peeked.producer != auth.did {
        return Err(not_found());
    }
    let ceremony: RevocationCeremony = state
        .sessions_ks
        .take(revocation_key(&revocation_id))
        .await?
        .filter(|c: &RevocationCeremony| c.producer == auth.did)
        .ok_or_else(not_found)?;
    if now_epoch() > ceremony.expires_at {
        return Err(TaskError::Declared(
            error_codes::REVOCATION_EXPIRED,
            "the revocation ceremony has expired".into(),
        ));
    }
    let webauthn = require_webauthn(state)?;
    let credential: PublicKeyCredential =
        serde_json::from_value(serde_json::to_value(&p.uv_credential)?).map_err(|e| {
            TaskError::Declared(
                error_codes::USER_VERIFICATION_FAILED,
                format!("unreadable assertion: {e}"),
            )
        })?;
    let result = webauthn
        .finish_passkey_authentication(&credential, &ceremony.webauthn)
        .map_err(|e| {
            warn!(error = %e, "revoke user-verification refused");
            TaskError::Declared(
                error_codes::USER_VERIFICATION_FAILED,
                "the assertion did not verify".into(),
            )
        })?;
    if !result.user_verified() {
        return Err(TaskError::Declared(
            error_codes::USER_VERIFICATION_FAILED,
            "the assertion does not carry user verification".into(),
        ));
    }

    // Re-checked at commit time: administrator standing over another
    // subject can have been withdrawn since `start`.
    if ceremony.target_subject != ceremony.producer {
        let role = did_hosting_common::server::acl::check_acl(&state.acl_ks, &auth.did).await?;
        if role != Role::Admin {
            return Err(TaskError::Declared(
                error_codes::NOT_AUTHORIZED,
                "administrator standing was withdrawn meanwhile".into(),
            ));
        }
    }

    let store = credential_store(state, ceremony.target_purpose)?;
    let remaining = {
        let _guard =
            credentials_guard(state, ceremony.target_purpose, &ceremony.target_subject).await;
        let mut user = pk::get_passkey_user_by_did(&store, &ceremony.target_subject)
            .await?
            .ok_or_else(not_found)?;
        if ceremony.target_purpose == Purpose::Session && user.credentials.len() <= 1 {
            return Err(TaskError::Declared(
                error_codes::LAST_CREDENTIAL,
                "the subject's last login passkey cannot be revoked".into(),
            ));
        }
        if !user
            .credentials
            .iter()
            .any(|c| cred_id_hex(c.cred_id()) == ceremony.target_credential_id_hex)
        {
            // Already gone — another revocation completed meanwhile.
            return Err(not_found());
        }
        pk::remove_credential(&store, &mut user, &ceremony.target_credential_id_hex).await?;
        user.credentials.len()
    };

    // What the revoked passkey vouched for stops counting. A session does not
    // record which of its subject's passkeys established or elevated it, so
    // every one a passkey could have is settled: a session a login passkey
    // signed in ends, and a DID session a passkey elevated drops back to
    // `aal1`. The passkey session this request came in on is kept: its
    // holder has just passed user verification to make the revocation.
    let keep = cx
        .bearer_session()
        .filter(|b| b.did == ceremony.target_subject)
        .map(|b| b.session_id.clone());
    let login_passkey = ceremony.target_purpose == Purpose::Session;
    // The credential is already gone, so a failure here is logged rather than
    // reported as a failed revocation; the sessions it missed end at their own
    // expiry.
    let settled = crate::trust_tasks_auth::settle_subject_sessions(
        state,
        &ceremony.target_subject,
        Cause::did(&auth.did, "passkey revoked"),
        |session| passkey_revocation_fate(session, login_passkey, keep.as_deref()),
    )
    .await
    .unwrap_or_else(|e| {
        tracing::error!(
            subject = %ceremony.target_subject,
            error = %e,
            "passkey revoked, but the sessions it vouched for could not all be settled"
        );
        Default::default()
    });

    // Update the producer's own credential's use record, since it is the one
    // that was just asserted with — mirrors login/step-up's own bookkeeping.
    // Under the producer's own guard, taken only once the target's is
    // released, so two administrators revoking each other can't deadlock.
    {
        let producer_store = credential_store(state, Purpose::Session)?;
        let _guard = credentials_guard(state, Purpose::Session, &auth.did).await;
        if let Some(mut producer) = pk::get_passkey_user_by_did(&producer_store, &auth.did).await? {
            for c in &mut producer.credentials {
                c.update_credential(&result);
            }
            pk::store_passkey_user(&producer_store, &producer).await?;
        }
    }

    info!(
        target: "audit",
        event = "passkey.revoked",
        subject = %ceremony.target_subject,
        purpose = ceremony.target_purpose.as_str(),
        credential_id = %ceremony.target_credential_id_wire,
        revoked_by = %auth.did,
        sessions_ended = settled.ended.len(),
        sessions_demoted = settled.demoted,
        "passkey revoked"
    );
    typed(
        json!({
            "credentialId": ceremony.target_credential_id_wire,
            "purpose": ceremony.target_purpose.as_str(),
            "remaining": remaining,
            "revokedAt": did_hosting_common::server::time::now_timestamp(),
            "subject": ceremony.target_subject,
        }),
        "revoke finish response",
    )
}
