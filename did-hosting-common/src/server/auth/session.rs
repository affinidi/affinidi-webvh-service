//! Sessions: the stored session record, its lifecycle (challenge, active,
//! refresh, idle and absolute expiry) and cleanup.

use uuid::Uuid;

use crate::server::acl::Role;
use crate::server::auth::jwt::JwtKeys;
use crate::server::error::AppError;
use crate::server::store::{KeyspaceHandle, WriteBatch};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

// Canonical Session + SessionState now live in vti-common
// (`vti_common::auth::session`). Re-exported here so existing
// `use crate::server::auth::session::Session` paths keep
// compiling unchanged after the cross-repo unification.
//
// The storage helpers below (store_session, get_session, …)
// keep operating on did-hosting's own `KeyspaceHandle` +
// `AppError`; only the wire/storage shape is shared.
pub use ::vti_common::auth::session::{Session, SessionState};

fn session_key(session_id: &str) -> String {
    format!("session:{session_id}")
}

/// Prefix of a refresh token's stored form, [`refresh_token_digest`].
const REFRESH_DIGEST_PREFIX: &str = "sha256:";

/// The form a refresh token is kept in: `sha256:` and the lowercase hex
/// SHA-256 of the token. Neither the session row nor any index key holds the
/// token itself, so reading the sessions keyspace does not yield a token that
/// redeems.
pub fn refresh_token_digest(token: &str) -> String {
    format!(
        "{REFRESH_DIGEST_PREFIX}{}",
        ::vti_common::auth::session::refresh_token_hash(token)
    )
}

/// A session row's `refresh_token` as it is written: a value already in
/// digest form is kept, anything else (a token just minted, here or by the
/// canonical handlers) is replaced by its digest.
fn stored_refresh_form(value: &str) -> String {
    if value.starts_with(REFRESH_DIGEST_PREFIX) {
        value.to_string()
    } else {
        refresh_token_digest(value)
    }
}

/// The SHA-256 (hex) of the token a row's stored `refresh_token` stands for,
/// for [`vti_common::auth::backend::SessionStore::current_refresh_hash`]. A
/// row written before tokens were stored as digests holds the token itself.
pub fn refresh_hash_of_stored(stored: &str) -> String {
    match stored.strip_prefix(REFRESH_DIGEST_PREFIX) {
        Some(hex) => hex.to_string(),
        None => ::vti_common::auth::session::refresh_token_hash(stored),
    }
}

/// Whether a row's stored `refresh_token` is the one issued as `token`.
fn row_holds_refresh(stored: &str, token: &str) -> bool {
    if stored.starts_with(REFRESH_DIGEST_PREFIX) {
        stored == refresh_token_digest(token)
    } else {
        stored == token
    }
}

/// Whether the refresh index entry `refresh:{indexed}` belongs to a row whose
/// stored `refresh_token` is `stored`. An entry an earlier release wrote
/// holds the token itself and still belongs to the row once that row has
/// been rewritten with the token's digest.
fn index_matches_row(indexed: &str, stored: &str) -> bool {
    indexed == stored
        || (!indexed.starts_with(REFRESH_DIGEST_PREFIX) && refresh_token_digest(indexed) == stored)
}

/// Index key for a refresh token a client presents.
fn refresh_key(token: &str) -> String {
    format!("refresh:{}", refresh_token_digest(token))
}

/// Index key for a row's stored `refresh_token`: its digest, or, for a row
/// an earlier release wrote, the token it was indexed under then.
fn row_refresh_key(stored: &str) -> String {
    format!("refresh:{stored}")
}

/// Where an earlier release indexed `token`, which it kept as is. Only a
/// token of the shape those releases issued (a hyphenated UUID) is looked up
/// there, so a digest read from the store is never accepted in its place.
fn legacy_refresh_key(token: &str) -> Option<String> {
    (token.len() == 36 && Uuid::try_parse(token).is_ok()).then(|| format!("refresh:{token}"))
}

/// Per-DID reverse index: `session-did:{did}:{session_id}` → `session_id`.
///
/// Lets [`demote_non_passkey_step_up_sessions`] find one subject's sessions
/// without a full `session:` table scan. Written by [`store_session`],
/// removed by [`delete_session`] and [`cleanup_expired_sessions`] — every
/// path that writes or removes a `session:` row keeps this in lockstep. What
/// a stop between two writes leaves without its session, the sweep removes.
fn session_did_key(did: &str, session_id: &str) -> String {
    format!("{SESSION_DID_INDEX_PREFIX}{did}:{session_id}")
}

/// Every `session_did_key` row starts with this.
const SESSION_DID_INDEX_PREFIX: &str = "session-did:";

/// Prefix over `session_did_key` entries for `did` — every one of its
/// sessions. The trailing colon disambiguates DIDs that are a prefix of one
/// another (e.g. `did:example:ali` vs. `did:example:alice`).
fn session_did_prefix(did: &str) -> String {
    format!("session-did:{did}:")
}

/// Per-session-key index:
/// `session-key-subject:{multikey}:{subject}:{session_id}` → `session_id`,
/// for every session bound to a session key, where `{subject}` is the
/// session's subject DID normalised as [`same_subject`] compares it and
/// base64url-encoded ([`subject_index_part`]).
///
/// The subject sits in the key so a lookup reads only the approver's own
/// sessions: `auth/authenticate` binds the session key its caller names
/// without proof of possession, so any member can name another's identity
/// key as a session key, and a row count over every subject would let them
/// push the approver past [`MAX_SESSIONS_PER_KEY`] (VTI-KEY-235).
///
/// Lets [`is_session_key_of`] answer without a `session:` table scan.
/// Written by [`stage_session`] and removed by every path that removes a
/// `session:` row, in the same batch; the sweep ([`cleanup_expired_sessions`])
/// removes any whose session has gone. A lookup re-reads the session row, so
/// an index row that outlives its key's binding answers nothing.
fn session_pubkey_key(multikey: &str, subject: &str, session_id: &str) -> String {
    format!(
        "{SESSION_KEY_INDEX_PREFIX}{multikey}:{}:{session_id}",
        subject_index_part(subject)
    )
}

/// Prefix over `session_pubkey_key` entries for `multikey` whose subject is
/// `subject`.
fn session_pubkey_prefix(multikey: &str, subject: &str) -> String {
    format!(
        "{SESSION_KEY_INDEX_PREFIX}{multikey}:{}:",
        subject_index_part(subject)
    )
}

/// Every `session_pubkey_key` row starts with this.
const SESSION_KEY_INDEX_PREFIX: &str = "session-key-subject:";

/// The index rows of the first shape, `session-key:{multikey}:{session_id}`,
/// with no subject: never read, and removed by the sweep.
const LEGACY_SESSION_KEY_INDEX_PREFIX: &str = "session-key:";

/// The marker of the first index shape: never read, removed by the sweep.
const LEGACY_SESSION_KEY_INDEX_MARKER: &str = "session-key-index:v1";

/// A subject DID as the index keys it: the `did:key` form of a key-only DID
/// (so its `did:peer:0` form keys the same), any other DID without a
/// `did:scid` `src` — the identity [`same_subject`] compares — base64url so
/// the `:` that ends it cannot occur inside it.
fn subject_index_part(subject: &str) -> String {
    use base64::Engine;
    let normalised = match ed25519_multikey_of_did(subject) {
        Some(multikey) => format!("did:key:{multikey}"),
        None => crate::scid::strip_scid_src(subject).into_owned(),
    };
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(normalised)
}

/// Set once a sweep has walked every session row and indexed each one bound
/// to a session key. Until then [`is_session_key_of`] walks the rows instead,
/// so a lookup never answers from an index no sweep has completed.
///
/// The marker means only "a complete sweep has run": every sweep re-indexes
/// every live keyed row, so a row that arrives without its index row after the
/// marker is set (an older release sharing the store, a restored backup) is
/// indexed by the next sweep. A restore also clears the marker
/// ([`invalidate_session_key_index`]), so the walk answers until then.
///
/// `v2`: the index of rows keyed by subject; a store marked only `v1` (the
/// shape without the subject) walks until a sweep has built `v2`.
const SESSION_KEY_INDEX_MARKER: &str = "session-key-index:v2";

/// The most index rows [`is_session_key_of`] reads for one key and subject.
/// A session key is a browser's ephemeral key, bound to one session, and
/// only the subject can make sessions under its own DID; more rows than this
/// are refused rather than read (fails closed).
const MAX_SESSIONS_PER_KEY: usize = 64;

/// Clear the marker that says the session-key index is complete, so
/// [`is_session_key_of`] walks the session rows until the next sweep has
/// re-indexed them: for a restore, which writes session rows with or without
/// their index rows.
pub async fn invalidate_session_key_index(sessions: &KeyspaceHandle) -> Result<(), AppError> {
    sessions.remove(SESSION_KEY_INDEX_MARKER).await?;
    sessions.remove(LEGACY_SESSION_KEY_INDEX_MARKER).await
}

/// `session`'s session-key index row, when it is bound to a session key.
fn session_pubkey_index(session: &Session) -> Option<String> {
    session
        .session_pubkey_b58btc
        .as_deref()
        .map(|pk| session_pubkey_key(pk, &session.did, &session.session_id))
}

/// Serialises read-modify-writes of one session row in this process.
///
/// A row is rewritten by activity touches, step-up elevation and passkey
/// demotion, and removed by refresh rotation and logout. Each of those that
/// reads the row first must hold its stripe across the read and the write,
/// or a touch that read the row at request start writes back a copy that
/// undoes a demotion or resurrects a rotated-away session. Striped rather
/// than per-id so the table stays bounded however many sessions come and go.
const SESSION_LOCK_STRIPES: usize = 64;
static SESSION_LOCKS: std::sync::LazyLock<Vec<tokio::sync::Mutex<()>>> =
    std::sync::LazyLock::new(|| {
        (0..SESSION_LOCK_STRIPES)
            .map(|_| tokio::sync::Mutex::new(()))
            .collect()
    });

async fn lock_session(session_id: &str) -> tokio::sync::MutexGuard<'static, ()> {
    use std::hash::BuildHasher;
    static HASHER: std::sync::LazyLock<std::collections::hash_map::RandomState> =
        std::sync::LazyLock::new(std::collections::hash_map::RandomState::new);
    SESSION_LOCKS[(HASHER.hash_one(session_id) as usize) % SESSION_LOCK_STRIPES]
        .lock()
        .await
}

/// Stage `session`'s row and its per-DID index into `batch`. The row's
/// refresh token is written in digest form ([`stored_refresh_form`]).
fn stage_session(
    sessions: &KeyspaceHandle,
    batch: &mut WriteBatch,
    session: &Session,
) -> Result<(), AppError> {
    let hashed;
    let row = match session.refresh_token.as_deref() {
        Some(token) if !token.starts_with(REFRESH_DIGEST_PREFIX) => {
            let mut copy = session.clone();
            copy.refresh_token = Some(refresh_token_digest(token));
            hashed = copy;
            &hashed
        }
        _ => session,
    };
    batch.insert(sessions, session_key(&row.session_id), row)?;
    stage_session_indexes(sessions, batch, session);
    Ok(())
}

/// Stage the index rows that find `session` by its subject and by its bound
/// key into `batch`.
fn stage_session_indexes(sessions: &KeyspaceHandle, batch: &mut WriteBatch, session: &Session) {
    batch.insert_raw(
        sessions,
        session_did_key(&session.did, &session.session_id),
        session.session_id.as_bytes().to_vec(),
    );
    if let Some(index) = session_pubkey_index(session) {
        batch.insert_raw(sessions, index, session.session_id.as_bytes().to_vec());
    }
}

/// Store a new session in the `sessions` keyspace — the row and its
/// per-DID index in one atomic write, so neither exists without the other.
pub async fn store_session(sessions: &KeyspaceHandle, session: &Session) -> Result<(), AppError> {
    let mut batch = sessions.batch();
    stage_session(sessions, &mut batch, session)?;
    batch.commit().await?;
    debug!(session_id = %session.session_id, did = %session.did, "session stored");
    Ok(())
}

/// Store `session` with its refresh index (`refresh` → session id), and
/// drop the index of `retired_refresh` (the previous row's stored
/// `refresh_token`) if given, in one atomic write — a session is never left
/// without the index its client will present, and a rotated refresh token's
/// index never outlives the rotation.
async fn store_session_with_refresh(
    sessions: &KeyspaceHandle,
    session: &Session,
    refresh: &str,
    retired_refresh: Option<&str>,
) -> Result<(), AppError> {
    let mut batch = sessions.batch();
    stage_session(sessions, &mut batch, session)?;
    if let Some(old) = retired_refresh.filter(|old| !row_holds_refresh(old, refresh)) {
        batch.remove(sessions, row_refresh_key(old));
    }
    batch.insert_raw(
        sessions,
        refresh_key(refresh),
        session.session_id.as_bytes().to_vec(),
    );
    batch.commit().await?;
    debug!(session_id = %session.session_id, did = %session.did, "session stored");
    Ok(())
}

/// Whether `multikey` is a base58btc multikey encoding an Ed25519 public key
/// (`0xed 0x01` + 32 bytes) — the only session key a session can be bound to.
///
/// A session key is used by resolving `did:key:{pk}#{pk}` and verifying
/// `eddsa-jcs-2022`, so nothing else can ever sign. Decoded rather than
/// prefix-matched: a value that only *looks* like one (`z6Mk…` over the wrong
/// bytes) would bind a key whose every later proof is refused, on a login its
/// producer was told succeeded. Every route that accepts a session key checks
/// it here, before the login spends anything.
///
/// A value longer than any Ed25519 multikey (48 characters) is refused before
/// it is decoded: base58 decoding costs the square of the input's length.
pub fn is_ed25519_multikey(multikey: &str) -> bool {
    const MAX_ED25519_MULTIKEY_CHARS: usize = 64;
    multikey.len() <= MAX_ED25519_MULTIKEY_CHARS
        && matches!(
            multibase::decode(multikey),
            Ok((multibase::Base::Base58Btc, bytes)) if bytes.len() == 34 && bytes[..2] == [0xed, 0x01]
        )
}

/// The Ed25519 public key, as a base58btc multikey, that a key-only DID
/// names: `did:key:z6Mk…` or its `did:peer:0` form, with or without a
/// fragment. `None` for any other DID, or a key that is not Ed25519 — never a
/// session key ([`is_ed25519_multikey`]).
pub fn ed25519_multikey_of_did(did: &str) -> Option<&str> {
    let did = did.split('#').next().unwrap_or(did);
    let multikey = did
        .strip_prefix("did:key:")
        .or_else(|| did.strip_prefix("did:peer:0"))?;
    is_ed25519_multikey(multikey).then_some(multikey)
}

/// Whether two subject DIDs name the same identity: the same reference (a
/// `did:scid` with or without its `src`), or the same Ed25519 key in its
/// `did:key` and `did:peer:0` forms.
fn same_subject(a: &str, b: &str) -> bool {
    crate::scid::same_reference(a, b)
        || ed25519_multikey_of_did(a).is_some_and(|k| Some(k) == ed25519_multikey_of_did(b))
}

/// Whether this service records `signer` as the session key of a session
/// whose subject is `approver` — a key that acts for that approver, not an
/// identity of its own (VTI-KEY-235). `signer` is normalised to its
/// multikey first ([`ed25519_multikey_of_did`]); any other DID is no
/// session key.
///
/// Only the approver's own sessions count. `auth/authenticate` binds the
/// session key its caller names, without proof of possession, so counting
/// another subject's session would let one member name a second member's
/// identity key as a session key and lock that member out of signing in.
///
/// Any recorded row counts, live or not yet swept. Once it is gone the key
/// is unknown here, which is safe: a session key is an ephemeral `did:key`
/// with no DID document that could list it as anyone else's method, so a
/// proof by it can claim only its own `did:key`.
///
/// Reads the index under the approver's own subject only, re-checking each
/// session row, and refuses (`Err`) more than `MAX_SESSIONS_PER_KEY` (64)
/// rows — sessions only the approver can make. Until a sweep
/// has completed since the index existed (or since a restore), walks the
/// `session:` rows instead: never answers from an index no sweep has built.
pub async fn is_session_key_of(
    sessions: &KeyspaceHandle,
    approver: &str,
    signer: &str,
) -> Result<bool, AppError> {
    let Some(multikey) = ed25519_multikey_of_did(signer) else {
        return Ok(false);
    };
    let acts_for = |session: &Session| {
        session.session_pubkey_b58btc.as_deref() == Some(multikey)
            && same_subject(&session.did, approver)
    };
    if !sessions.contains_key(SESSION_KEY_INDEX_MARKER).await? {
        let mut walk = sessions.walk("session:", CLEANUP_PAGE_ROWS);
        while let Some(entries) = walk.next_page().await? {
            for (_, value) in entries {
                if serde_json::from_slice::<Session>(&value).is_ok_and(|s| acts_for(&s)) {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    let rows = sessions
        .prefix_iter_raw(session_pubkey_prefix(multikey, approver))
        .await?;
    if rows.len() > MAX_SESSIONS_PER_KEY {
        return Err(AppError::Internal(format!(
            "more than {MAX_SESSIONS_PER_KEY} of the approver's sessions record one session key; refusing to read them"
        )));
    }
    for (_, value) in rows {
        let Ok(session_id) = String::from_utf8(value) else {
            continue;
        };
        if get_session(sessions, &session_id)
            .await?
            .is_some_and(|s| acts_for(&s))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Load a session by session_id.
pub async fn get_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Option<Session>, AppError> {
    sessions.get(session_key(session_id)).await
}

/// [`get_session`] for the sweep: `Err` is the store's own failure, and
/// `Ok(Err(()))` a row that cannot be read, which stays, with what points at
/// it, and does not keep the sweep from the rest.
async fn get_session_to_sweep(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Result<Option<Session>, ()>, AppError> {
    let Some(raw) = sessions.get_raw(session_key(session_id)).await? else {
        return Ok(Ok(None));
    };
    Ok(serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| warn!("the sweep leaves a malformed session record: {e}")))
}

/// Store a reverse index from refresh token to session_id.
pub async fn store_refresh_index(
    sessions: &KeyspaceHandle,
    token: &str,
    session_id: &str,
) -> Result<(), AppError> {
    sessions
        .insert_raw(refresh_key(token), session_id.as_bytes().to_vec())
        .await
}

/// Look up a session_id by refresh token.
pub async fn get_session_by_refresh(
    sessions: &KeyspaceHandle,
    token: &str,
) -> Result<Option<String>, AppError> {
    let mut found = sessions.get_raw(refresh_key(token)).await?;
    if found.is_none()
        && let Some(legacy) = legacy_refresh_key(token)
    {
        found = sessions.get_raw(legacy).await?;
    }
    match found {
        Some(bytes) => {
            let session_id = String::from_utf8(bytes)
                .map_err(|e| AppError::Internal(format!("invalid session_id bytes: {e}")))?;
            Ok(Some(session_id))
        }
        None => Ok(None),
    }
}

/// Atomically look up *and consume* the refresh-token → session_id index.
///
/// Backed by `KeyspaceHandle::take_raw` (`Redis GETDEL` / DynamoDB
/// `DeleteItem`+`ReturnValues=ALL_OLD` / fjall mutex). Exactly one
/// concurrent caller observes `Some` for any given refresh token, even
/// across replicas backed by Redis or DynamoDB.
///
/// This is the cross-replica equivalent of the in-process `RefreshClaim`
/// added in an earlier round, and replaces it on the rotation path: the
/// caller that wins the take is the only one that proceeds to delete the
/// session and create a new one. Losers see `Ok(None)` and reject the
/// refresh as already consumed.
pub async fn take_session_id_by_refresh(
    sessions: &KeyspaceHandle,
    token: &str,
) -> Result<Option<String>, AppError> {
    let mut taken = sessions.take_raw(refresh_key(token)).await?;
    if taken.is_none()
        && let Some(legacy) = legacy_refresh_key(token)
    {
        taken = sessions.take_raw(legacy).await?;
    }
    match taken {
        Some(bytes) => {
            let session_id = String::from_utf8(bytes)
                .map_err(|e| AppError::Internal(format!("invalid session_id bytes: {e}")))?;
            Ok(Some(session_id))
        }
        None => Ok(None),
    }
}

/// Returns the current UNIX epoch timestamp in seconds.
///
/// Uses `unwrap_or_default()` so a system clock set before 1970 yields
/// 0 rather than panicking — every caller (JWT issue, session create,
/// log ingest) would otherwise propagate the panic and fail the
/// request with a 500 instead of a sensible error.
pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// How stale `last_seen` must be before an activity touch writes.
///
/// Without it a busy console rewrites the session row on every request for
/// no gain: the idle timeout is measured in minutes, so second-level
/// precision buys nothing and costs a store write per call.
pub const LAST_SEEN_GRANULARITY_SECS: u64 = 60;

/// Record activity on `session` by advancing `last_seen` to `now`.
///
/// `Ok(false)` means the write was skipped as unnecessary — the row is
/// already fresh within [`LAST_SEEN_GRANULARITY_SECS`], or the clock went
/// backwards.
///
/// **Only real requests should call this.** It is the clock the idle
/// timeout is measured against, so anything firing on a timer — a token
/// renewal above all — would, by touching it, hold the session open for as
/// long as the client ran and put the timeout permanently out of reach.
///
/// `session` is the copy the request loaded; only its id and `last_seen`
/// are used. The row is re-read under the session's lock and only its
/// `last_seen` advances: writing the request's copy back would undo
/// whatever changed the row since the request began (a refresh rotation
/// that removed it, a demotion that lowered its `acr`). A row that has
/// gone is left gone — `Ok(false)`.
pub async fn touch_last_seen(
    sessions: &KeyspaceHandle,
    session: &Session,
    now: u64,
) -> Result<bool, AppError> {
    if now < session.last_seen.saturating_add(LAST_SEEN_GRANULARITY_SECS) {
        return Ok(false);
    }
    let update = update_session_with(sessions, &session.session_id, |current| {
        if now < current.last_seen.saturating_add(LAST_SEEN_GRANULARITY_SECS) {
            return false;
        }
        current.last_seen = now;
        true
    })
    .await?;
    Ok(matches!(update, SessionUpdate::Updated(_)))
}

/// What [`update_session_with`] did.
#[derive(Debug)]
#[must_use = "a session that has ended or moved on was not updated"]
pub enum SessionUpdate {
    /// The session as it now stands.
    Updated(Box<Session>),
    /// The session is there, but the caller no longer accepts it as the one
    /// it was acting on. Nothing was written.
    Refused,
    /// The session has ended. Nothing was written.
    Gone,
}

/// How many times [`update_session_with`] reads a row again that another
/// process changed. This process's writers wait for the row's lock instead.
const SESSION_UPDATE_ATTEMPTS: usize = 64;

/// Change the session `session_id` in place, as it is stored now.
///
/// `change` is given the stored session and returns whether it is still one
/// the caller may change; `false` writes nothing. It runs under the session's
/// row lock, and the write replaces only the row it was given, so a session
/// that ended or changed since the caller last read it is neither brought back
/// nor put back as it was. It never creates a row. `change` may run more than
/// once.
///
/// The row lock holds within one process. Between processes sharing a store,
/// the conditional write is what keeps an ended session ended and another
/// process's change in place.
///
/// The session's id, subject, bound key and refresh token are written with the
/// index rows that name them, so `change` must leave them alone: a change to
/// one is an error.
pub async fn update_session_with<F>(
    sessions: &KeyspaceHandle,
    session_id: &str,
    change: F,
) -> Result<SessionUpdate, AppError>
where
    F: FnMut(&mut Session) -> bool,
{
    let _row = lock_session(session_id).await;
    update_locked(sessions, session_id, change).await
}

/// [`update_session_with`] for a caller that holds the session's row lock.
async fn update_locked<F>(
    sessions: &KeyspaceHandle,
    session_id: &str,
    mut change: F,
) -> Result<SessionUpdate, AppError>
where
    F: FnMut(&mut Session) -> bool,
{
    for _ in 0..SESSION_UPDATE_ATTEMPTS {
        let Some(raw) = sessions.get_raw(session_key(session_id)).await? else {
            return Ok(SessionUpdate::Gone);
        };
        let stored: Session = serde_json::from_slice(&raw)?;
        let mut session = stored.clone();
        if !change(&mut session) {
            return Ok(SessionUpdate::Refused);
        }
        if session.session_id != stored.session_id
            || session.did != stored.did
            || session.session_pubkey_b58btc != stored.session_pubkey_b58btc
            || session.refresh_token != stored.refresh_token
        {
            return Err(AppError::Internal(
                "a session update may not change an indexed member".into(),
            ));
        }
        let new = serde_json::to_vec(&session)?;
        if sessions
            .compare_and_swap_raw(session_key(session_id), Some(raw), new)
            .await?
        {
            return Ok(SessionUpdate::Updated(Box::new(session)));
        }
    }
    Err(AppError::Internal(format!(
        "session {session_id} kept changing while it was being updated"
    )))
}

/// Replace the session `read` with `rotated`, which issues
/// `new_refresh_token`, only while the stored session is still `read`.
/// `Ok(false)`, and no session written, when it has ended or changed since: the
/// refresh then judges it again as it stands.
///
/// The index of the new refresh token is written first, so a stored session
/// never lacks the index its client will present; it goes again when the
/// session is not written.
pub async fn rotate_session(
    sessions: &KeyspaceHandle,
    read: &Session,
    rotated: &Session,
    new_refresh_token: &str,
) -> Result<bool, AppError> {
    let session_id = &read.session_id;
    if rotated.session_id != *session_id || rotated.did != read.did {
        return Err(AppError::Internal(
            "not a rotation of the session read".into(),
        ));
    }
    let _row = lock_session(session_id).await;
    let Some(raw) = sessions.get_raw(session_key(session_id)).await? else {
        return Ok(false);
    };
    if serde_json::from_slice::<Session>(&raw)? != *read {
        return Ok(false);
    }
    let mut next = rotated.clone();
    next.refresh_token = Some(refresh_token_digest(new_refresh_token));
    let new = serde_json::to_vec(&next)?;

    let mut batch = sessions.batch();
    batch.insert_raw(
        sessions,
        session_did_key(&next.did, session_id),
        session_id.as_bytes().to_vec(),
    );
    if let Some(index) = session_pubkey_index(&next) {
        batch.insert_raw(sessions, index, session_id.as_bytes().to_vec());
    }
    batch.insert_raw(
        sessions,
        refresh_key(new_refresh_token),
        session_id.as_bytes().to_vec(),
    );
    batch.commit().await?;

    let written = sessions
        .compare_and_swap_raw(session_key(session_id), Some(raw), new)
        .await?;
    if written {
        debug!(session_id, "session rotated");
    } else if let Err(e) = sessions.remove(refresh_key(new_refresh_token)).await {
        // Nobody was given this token and the session does not issue it, so the
        // index admits nobody, and is swept. The refresh goes on: the token its
        // client presented is spent.
        warn!(session_id, error = %e, "could not remove the index of an unused refresh token");
    }
    Ok(written)
}

/// Who ends or demotes a session, and why, for the `audit` log target. A
/// session that expires, or that the subject's next sign-in replaces, leaves
/// no line.
#[derive(Debug, Clone, Copy)]
pub struct Cause<'a> {
    actor: Actor<'a>,
    reason: &'a str,
}

#[derive(Debug, Clone, Copy)]
enum Actor<'a> {
    /// Whoever the session belongs to.
    Subject,
    Did(&'a str),
    Operator,
    Service,
}

impl<'a> Cause<'a> {
    /// The session's own subject.
    pub fn subject(reason: &'a str) -> Self {
        Self {
            actor: Actor::Subject,
            reason,
        }
    }

    /// Whoever proved control of `did`.
    pub fn did(did: &'a str, reason: &'a str) -> Self {
        Self {
            actor: Actor::Did(did),
            reason,
        }
    }

    /// An operator, with a command on the host.
    pub fn operator(reason: &'a str) -> Self {
        Self {
            actor: Actor::Operator,
            reason,
        }
    }

    /// The service, of its own accord.
    pub fn service(reason: &'a str) -> Self {
        Self {
            actor: Actor::Service,
            reason,
        }
    }

    /// The actor as the log names it, for a session of `subject`.
    fn actor<'b>(&'b self, subject: &'b str) -> &'b str {
        match self.actor {
            Actor::Subject => subject,
            Actor::Did(did) => did,
            Actor::Operator => "operator",
            Actor::Service => "service",
        }
    }

    fn log_ended(&self, session: &Session) {
        // A challenge nobody has answered is no session yet.
        if session.state != SessionState::Authenticated {
            return;
        }
        info!(
            target: "audit", event = "session.ended",
            session_id = %session.session_id, subject = %session.did,
            actor = %self.actor(&session.did), reason = self.reason, "session ended"
        );
    }

    fn log_demoted(&self, session: &Session) {
        info!(
            target: "audit", event = "session.demoted",
            session_id = %session.session_id, subject = %session.did,
            actor = %self.actor(&session.did), reason = self.reason, "session demoted"
        );
    }
}

/// End a session: remove its row, then the indexes the removed row names.
///
/// Through [`take_session`], so a refresh or step-up in another process that
/// lands just before leaves no index of its new refresh token behind, and one
/// that lands after finds no row to replace.
pub async fn delete_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
    cause: Cause<'_>,
) -> Result<(), AppError> {
    claim_session(sessions, session_id, |session| cause.log_ended(session))
        .await
        .map(|_| ())
}

/// A token of a session, as the browser that is signing out holds it.
#[derive(Clone, Copy)]
pub enum HeldToken<'a> {
    /// The `jti` of an access token.
    Access(&'a str),
    /// A refresh token.
    Refresh(&'a str),
}

/// End the session `session_id` only while `held` is its current token, and
/// say whether it did. An id is no proof of which sign-in is meant: one keyed
/// by the DID is reused by the subject's next sign-in, which must not end with
/// the one before it.
pub async fn end_session_holding(
    sessions: &KeyspaceHandle,
    session_id: &str,
    held: HeldToken<'_>,
    cause: Cause<'_>,
) -> Result<bool, AppError> {
    for _ in 0..SESSION_UPDATE_ATTEMPTS {
        let Some(raw) = sessions.get_raw(session_key(session_id)).await? else {
            return Ok(false);
        };
        let session: Session = serde_json::from_slice(&raw)?;
        let current = match held {
            HeldToken::Access(jti) => session.token_id.as_deref() == Some(jti),
            HeldToken::Refresh(token) => session
                .refresh_token
                .as_deref()
                .is_some_and(|stored| row_holds_refresh(stored, token)),
        };
        if !current {
            return Ok(false);
        }
        if remove_session_as_read(sessions, &session, raw).await? {
            cause.log_ended(&session);
            return Ok(true);
        }
    }
    Err(AppError::Internal(format!(
        "session {session_id} kept changing while it was being ended"
    )))
}

/// Write the indexes of the session stored under `session_id` again, if there
/// is one.
///
/// A sign-in keyed by the DID reuses the id, and with it the index keys, and
/// storing one takes no row lock. One stored after the row was taken and before
/// its indexes were removed lost them; without its subject index, ending the
/// subject's sessions would not find it. One stored after that writes its own.
async fn restore_session_indexes(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<(), AppError> {
    if let Some(session) = get_session(sessions, session_id).await? {
        let mut batch = sessions.batch();
        stage_session_indexes(sessions, &mut batch, &session);
        batch.commit().await?;
    }
    Ok(())
}

/// Remove the session row `raw`, which the caller read as `session`, with its
/// indexes, only while it is still what is stored. `Ok(false)`, and nothing
/// removed, when the session was renewed, replaced by a sign-in with the same
/// id, or ended meanwhile.
///
/// No store backend removes a value on a condition, so the row is first
/// swapped for one that is past its end and issues no token, and that one is
/// removed. If the process stops in between, the next sweep finds it expired.
async fn remove_session_as_read(
    sessions: &KeyspaceHandle,
    session: &Session,
    raw: Vec<u8>,
) -> Result<bool, AppError> {
    let session_id = &session.session_id;
    let _row = lock_session(session_id).await;
    let mut ended = session.clone();
    // A challenge cannot be answered in between either.
    ended.state = SessionState::Authenticated;
    ended.refresh_token = None;
    ended.refresh_expires_at = None;
    ended.token_id = None;
    ended.not_after = Some(0);
    let ended = serde_json::to_vec(&ended)?;
    if !sessions
        .compare_and_swap_raw(session_key(session_id), Some(raw), ended.clone())
        .await?
    {
        return Ok(false);
    }
    // The indexes go before the row, so that one a later sign-in with this id
    // writes is never removed after it.
    let mut batch = sessions.batch();
    if let Some(ref token) = session.refresh_token {
        batch.remove(sessions, row_refresh_key(token));
    }
    batch.remove(sessions, session_did_key(&session.did, session_id));
    if let Some(index) = session_pubkey_index(session) {
        batch.remove(sessions, index);
    }
    batch.commit().await?;
    if sessions.get_raw(session_key(session_id)).await?.as_ref() != Some(&ended) {
        // Replaced by a sign-in, or signed out, already: nothing to take.
        restore_session_indexes(sessions, session_id).await?;
        return Ok(false);
    }
    let taken = sessions.take_raw(session_key(session_id)).await?;
    if let Some(row) = taken.filter(|row| *row != ended) {
        // A sign-in replaced the row since the swap: it goes back with its
        // indexes, unless a later one is there already.
        let login: Session = serde_json::from_slice(&row)?;
        let mut batch = sessions.batch();
        stage_session_indexes(sessions, &mut batch, &login);
        batch.commit().await?;
        sessions
            .compare_and_swap_raw(session_key(session_id), None, row)
            .await?;
        return Ok(false);
    }
    Ok(true)
}

/// Claim a session row: atomically remove it and return what it held, then
/// drop its refresh and per-DID indexes. Exactly one concurrent caller observes
/// `Some` for a given session id — the claim is the store's atomic
/// get-and-remove ([`KeyspaceHandle::take`]), so it holds across replicas
/// sharing a store. A caller that sees `None` lost the race (or the row was
/// never there) and must not act as if it held the row.
pub async fn take_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
) -> Result<Option<Session>, AppError> {
    claim_session(sessions, session_id, |_| ()).await
}

/// [`take_session`]; `taken` is told as soon as the row is gone, also when the
/// indexes then cannot be dropped.
async fn claim_session(
    sessions: &KeyspaceHandle,
    session_id: &str,
    taken: impl FnOnce(&Session),
) -> Result<Option<Session>, AppError> {
    let _row = lock_session(session_id).await;
    let session: Option<Session> = sessions.take(session_key(session_id)).await?;
    if let Some(ref session) = session {
        taken(session);
        // The claim must stay the store's atomic take (it is what makes one
        // caller the winner across replicas), so the indexes follow it in a
        // single batch rather than one remove each.
        let mut batch = sessions.batch();
        if let Some(ref token) = session.refresh_token {
            batch.remove(sessions, row_refresh_key(token));
        }
        batch.remove(sessions, session_did_key(&session.did, session_id));
        if let Some(index) = session_pubkey_index(session) {
            batch.remove(sessions, index);
        }
        batch.commit().await?;
        restore_session_indexes(sessions, session_id).await?;
        debug!(session_id, "session claimed");
    }
    Ok(session)
}

/// Demote every live session of `subject` that is currently elevated
/// (`acr == "aal2"`) without a passkey factor in `amr` — the wallet/VTA-signed
/// `didSigned` step-up route this relying party no longer honours for a
/// subject holding a step-up passkey (once enrolled, only that subject's own
/// step-up passkeys may satisfy step-up; any elevation reached another way
/// stops counting, SPEC step-up rule).
///
/// Call this once a step-up passkey is enrolled for `subject`. A session
/// already elevated *with* a passkey (`amr` contains `"passkey"`) is left
/// untouched — it satisfies the rule that now applies. The demoted row falls
/// back to the base `aal1`/`["did"]` shape; a live access token already
/// carrying the higher claims is unaffected until it is next refreshed or
/// expires, the same bound every other mid-session permission change in this
/// store is subject to (see `AuthClaims`, which reads `acr`/`amr`/`role` from
/// the JWT, not the session row, between refreshes).
///
/// Returns the number of sessions demoted.
///
/// Walks only `subject`'s own sessions, via the `session-did:{subject}:`
/// index (see `session_did_key`) — not a full `session:` table scan.
pub async fn demote_non_passkey_step_up_sessions(
    sessions: &KeyspaceHandle,
    subject: &str,
) -> Result<u64, AppError> {
    let entries = sessions
        .prefix_iter_raw(session_did_prefix(subject))
        .await?;
    let mut demoted = 0u64;
    for (_key, value) in entries {
        let Ok(session_id) = String::from_utf8(value) else {
            continue;
        };
        let update = update_session_with(sessions, &session_id, |session| {
            if session.did != subject
                || session.acr != "aal2"
                || session.amr.iter().any(|m| m == "passkey")
            {
                return false;
            }
            demote(session);
            true
        })
        .await?;
        if let SessionUpdate::Updated(session) = update {
            Cause::subject("a step-up passkey was enrolled").log_demoted(&session);
            demoted += 1;
        }
    }
    Ok(demoted)
}

/// Take `session` back to the base assurance level.
fn demote(session: &mut Session) {
    session.amr = vec!["did".to_string()];
    session.acr = "aal1".to_string();
    session.acr_expires_at = None;
}

/// What [`settle_subject_sessions`] does with one of the subject's sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFate {
    /// Leave the session as it is.
    Keep,
    /// Drop its elevation: back to the base `aal1`/`["did"]` shape.
    Demote,
    /// End it: the row and its refresh and per-DID indexes are removed.
    End,
}

/// What [`settle_subject_sessions`] did.
#[derive(Debug, Default)]
pub struct SettledSessions {
    /// The ids of the sessions it ended.
    pub ended: Vec<String>,
    /// How many sessions it demoted.
    pub demoted: u64,
}

/// A settled session's refresh token, `session-settled:{digest}` →
/// [`SettledMarker`]: what [`settle_subject_sessions`] did to the session that
/// token belonged to, kept until the token would have expired.
///
/// A refresh reads the session row, then writes the rotated row, and the
/// canonical refresh handler does not hold the row lock in between. A
/// settlement landing between the two would be undone by the write: the
/// rotated row brings an ended session back, or a demoted one back to its
/// elevation. The refresh path therefore checks for this marker after it has
/// rotated ([`settle_after_refresh`]) and applies the settlement again. Keyed
/// by the refresh token the settlement saw, which is the one an in-flight
/// refresh presented, so a later sign-in that reuses a session id is never
/// caught by it.
fn settled_marker_key(refresh_token: &str) -> String {
    format!("session-settled:{}", refresh_token_digest(refresh_token))
}

/// [`settled_marker_key`] for a row's stored `refresh_token`.
fn row_settled_marker_key(stored: &str) -> String {
    format!("session-settled:{}", stored_refresh_form(stored))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SettledMarker {
    fate: String,
    /// The [`Cause`], for the log. Empty in a marker of an older release.
    #[serde(default)]
    actor: String,
    #[serde(default)]
    reason: String,
    /// When the refresh token it is keyed by stops redeeming; swept after.
    expires_at: u64,
}

/// Apply `fate` to every live session of `subject`, each read and changed
/// under its row lock, so a concurrent touch or elevation cannot write back a
/// copy of a session this ended or demoted; a concurrent refresh is caught by
/// the marker it leaves ([`settle_after_refresh`]).
///
/// Called when what a session rests on is withdrawn — the subject's ACL entry,
/// or a passkey the session was established or elevated with. An ended
/// session's next request finds no row and is refused, and its refresh token
/// no longer redeems. Walks only `subject`'s sessions, via the
/// `session-did:` index; a session recorded under another reference to the
/// same identity (a `did:scid` with or without its `src`) is included.
pub async fn settle_subject_sessions(
    sessions: &KeyspaceHandle,
    subject: &str,
    cause: Cause<'_>,
    fate: impl Fn(&Session) -> SessionFate,
) -> Result<SettledSessions, AppError> {
    // No trailing colon: a `did:scid` session may be indexed with its `?src=`.
    // Other DIDs the prefix also matches are filtered out below.
    let entries = sessions
        .prefix_iter_raw(format!("session-did:{}", crate::scid::identity(subject)))
        .await?;
    let mut settled = SettledSessions::default();
    for (_key, value) in entries {
        let Ok(session_id) = String::from_utf8(value) else {
            continue;
        };
        let _row = lock_session(&session_id).await;
        let Some(session) = get_session(sessions, &session_id).await? else {
            continue;
        };
        if !crate::scid::same_reference(&session.did, subject) {
            continue;
        }
        let chosen = fate(&session);
        let still = |s: &Session| {
            crate::scid::same_reference(&s.did, subject) && fate(s) == SessionFate::Demote
        };
        if apply_fate(sessions, session, chosen, cause, true, still).await? {
            match chosen {
                SessionFate::End => settled.ended.push(session_id),
                SessionFate::Demote => settled.demoted += 1,
                SessionFate::Keep => {}
            }
        }
    }
    Ok(settled)
}

/// Apply `fate` to `session`, whose row lock the caller holds. With `mark`,
/// leave the [`SettledMarker`] for its refresh token in the same write.
/// Whether anything changed. A demotion reaches the row only while `still`
/// accepts it as stored; its marker is written before it.
async fn apply_fate(
    sessions: &KeyspaceHandle,
    session: Session,
    fate: SessionFate,
    cause: Cause<'_>,
    mark: bool,
    still: impl Fn(&Session) -> bool,
) -> Result<bool, AppError> {
    let label = match fate {
        SessionFate::Keep => return Ok(false),
        SessionFate::Demote => "demote",
        SessionFate::End => "end",
    };
    let mut batch = sessions.batch();
    if mark && let Some(ref token) = session.refresh_token {
        let marker = SettledMarker {
            fate: label.to_string(),
            actor: cause.actor(&session.did).to_string(),
            reason: cause.reason.to_string(),
            expires_at: session
                .refresh_expires_at
                .unwrap_or_else(|| now_epoch() + 86_400),
        };
        batch.insert(sessions, row_settled_marker_key(token), &marker)?;
    }
    match fate {
        SessionFate::Demote => {
            batch.commit().await?;
            let update = update_locked(sessions, &session.session_id, |s| {
                let accepted = still(s);
                if accepted {
                    demote(s);
                }
                accepted
            })
            .await?;
            return Ok(match update {
                SessionUpdate::Updated(session) => {
                    cause.log_demoted(&session);
                    true
                }
                _ => false,
            });
        }
        SessionFate::End => {
            if let Some(ref token) = session.refresh_token {
                batch.remove(sessions, row_refresh_key(token));
            }
            batch.remove(sessions, session_key(&session.session_id));
            batch.remove(sessions, session_did_key(&session.did, &session.session_id));
            if let Some(index) = session_pubkey_index(&session) {
                batch.remove(sessions, index);
            }
        }
        SessionFate::Keep => {}
    }
    batch.commit().await?;
    cause.log_ended(&session);
    Ok(true)
}

/// After a refresh redeemed `presented_refresh_token` and rotated the session
/// `session_id` to `rotated_refresh_token` and `rotated_token_id`: if a
/// settlement ended or demoted that session while the refresh was in flight,
/// apply it again to the rotated row, which the refresh wrote from what it
/// read before the settlement. Only the row this refresh wrote is touched: one
/// that has moved on since (a later refresh, a step-up) was written after the
/// settlement and is left alone. Returns the fate applied, `None` when there
/// was nothing to do.
pub async fn settle_after_refresh(
    sessions: &KeyspaceHandle,
    presented_refresh_token: &str,
    session_id: &str,
    rotated_refresh_token: &str,
    rotated_token_id: &str,
) -> Result<Option<SessionFate>, AppError> {
    let _row = lock_session(session_id).await;
    let Some(bytes) = sessions
        .take_raw(settled_marker_key(presented_refresh_token))
        .await?
    else {
        return Ok(None);
    };
    let Ok(marker) = serde_json::from_slice::<SettledMarker>(&bytes) else {
        return Ok(None);
    };
    let fate = match marker.fate.as_str() {
        "end" => SessionFate::End,
        "demote" => SessionFate::Demote,
        _ => return Ok(None),
    };
    let Some(session) = get_session(sessions, session_id).await? else {
        return Ok(None);
    };
    let rotated = |s: &Session| {
        s.refresh_token
            .as_deref()
            .is_some_and(|stored| row_holds_refresh(stored, rotated_refresh_token))
            && s.token_id.as_deref() == Some(rotated_token_id)
    };
    if !rotated(&session) {
        return Ok(None);
    }
    let cause = Cause::did(&marker.actor, &marker.reason);
    apply_fate(sessions, session, fate, cause, false, rotated).await?;
    Ok(Some(fate))
}

/// The control plane's passkey login ceremony rows, `pk_task_meta:{authId}`.
const LOGIN_CEREMONY_PREFIX: &str = "pk_task_meta:";

/// Where a login ceremony's WebAuthn state was kept before it moved into its
/// `pk_task_meta:` row, `pk_auth:{authId}`.
const LEGACY_LOGIN_STATE_PREFIX: &str = "pk_auth:";

/// Rows a page of [`cleanup_expired_sessions`]' walks reads.
const CLEANUP_PAGE_ROWS: usize = 512;

/// Remove expired sessions from the store.
///
/// - `ChallengeSent` sessions expire after `challenge_ttl` seconds from `created_at`.
/// - `Authenticated` sessions expire when `refresh_expires_at` has passed.
pub async fn cleanup_expired_sessions(
    sessions: &KeyspaceHandle,
    challenge_ttl: u64,
) -> Result<(), AppError> {
    // A page at a time: the sweep holds one page of rows, not the table.
    let mut walk = sessions.walk("session:", CLEANUP_PAGE_ROWS);
    let now = now_epoch();
    let mut removed = 0u64;
    // Every live row is (re-)indexed, so a row that came without its index
    // rows (written before the index existed, by an older release
    // sharing the store, or by a restore) is found by the index after this
    // sweep; the marker is set once a sweep has walked every row.
    // Each remaining session's stored refresh token, for the index sweep below.
    let mut live_refresh = std::collections::HashMap::new();

    while let Some(entries) = walk.next_page().await? {
        for (_, value) in entries {
            let session: Session = match serde_json::from_slice(&value) {
                Ok(s) => s,
                Err(e) => {
                    warn!("skipping malformed session record: {e}");
                    continue;
                }
            };

            let expired = match session.state {
                SessionState::ChallengeSent => {
                    now.saturating_sub(session.created_at) > challenge_ttl
                }
                SessionState::Authenticated => session
                    .refresh_expires_at
                    .is_none_or(|expires| now > expires),
            };

            if expired {
                if remove_session_as_read(sessions, &session, value).await? {
                    removed += 1;
                }
            } else {
                let by_subject = session_did_key(&session.did, &session.session_id);
                let by_key = session_pubkey_index(&session);
                for index in std::iter::once(by_subject).chain(by_key) {
                    if sessions.contains_key(index.clone()).await? {
                        continue;
                    }
                    sessions
                        .insert_raw(index, session.session_id.as_bytes().to_vec())
                        .await?;
                }
                if let Some(token) = session.refresh_token {
                    live_refresh.insert(session.session_id, token);
                }
            }
        }
    }
    if !sessions.contains_key(SESSION_KEY_INDEX_MARKER).await? {
        sessions
            .insert_raw(SESSION_KEY_INDEX_MARKER, b"1".to_vec())
            .await?;
    }

    // Index rows whose session has gone (a row removed by a path that
    // predates the index, or a crash between two writes), or whose session
    // no longer has that key or subject.
    let mut key_walk = sessions.walk(SESSION_KEY_INDEX_PREFIX, CLEANUP_PAGE_ROWS);
    while let Some(rows) = key_walk.next_page().await? {
        for (key, value) in rows {
            let current = match String::from_utf8(value) {
                Ok(session_id) => match get_session_to_sweep(sessions, &session_id).await? {
                    Ok(session) => session.and_then(|s| session_pubkey_index(&s)),
                    Err(()) => continue,
                },
                Err(_) => None,
            };
            if current.as_deref().map(str::as_bytes) != Some(key.as_slice()) {
                sessions.remove(key).await?;
            }
        }
    }
    // The same for the index by subject. Read and removed under the row's lock,
    // and written again when another process stored the session in between: a
    // demotion finds a subject's sessions by this index alone.
    let mut did_walk = sessions.walk(SESSION_DID_INDEX_PREFIX, CLEANUP_PAGE_ROWS);
    while let Some(rows) = did_walk.next_page().await? {
        for (key, value) in rows {
            let Ok(session_id) = String::from_utf8(value) else {
                sessions.remove(key).await?;
                removed += 1;
                continue;
            };
            // An unreadable session keeps its entry.
            let stays = |read: Result<Option<Session>, ()>| {
                read.map_or(true, |session| {
                    session.is_some_and(|s| {
                        session_did_key(&s.did, &s.session_id).as_bytes() == key.as_slice()
                    })
                })
            };
            if stays(get_session_to_sweep(sessions, &session_id).await?) {
                continue;
            }
            let _row = lock_session(&session_id).await;
            if stays(get_session_to_sweep(sessions, &session_id).await?) {
                continue;
            }
            sessions.remove(key.clone()).await?;
            restore_session_indexes(sessions, &session_id).await?;
            removed += 1;
        }
    }
    // The first index shape, without the subject: never read, so dropped.
    let mut legacy_walk = sessions.walk(LEGACY_SESSION_KEY_INDEX_PREFIX, CLEANUP_PAGE_ROWS);
    while let Some(rows) = legacy_walk.next_page().await? {
        for (key, _) in rows {
            sessions.remove(key).await?;
        }
    }
    sessions.remove(LEGACY_SESSION_KEY_INDEX_MARKER).await?;

    // Refresh index entries no session issues any more: one whose session has
    // gone, or one a later sign-in or rotation replaced without retiring it.
    // Neither redeems (a refresh must present the session's current token),
    // but nothing else would ever remove them. An entry that disagrees with
    // the scan above is checked against the row again before it goes, since
    // a sign-in may have written both after the scan.
    let mut refresh_walk = sessions.walk("refresh:", CLEANUP_PAGE_ROWS);
    while let Some(rows) = refresh_walk.next_page().await? {
        for (key, value) in rows {
            let Some(indexed) = key
                .strip_prefix(b"refresh:".as_slice())
                .and_then(|k| std::str::from_utf8(k).ok())
            else {
                continue;
            };
            let Ok(session_id) = String::from_utf8(value) else {
                continue;
            };
            if live_refresh
                .get(&session_id)
                .is_some_and(|stored| index_matches_row(indexed, stored))
            {
                continue;
            }
            // A refresh and a step-up write the index before the row, under
            // this lock.
            let _row = lock_session(&session_id).await;
            let Ok(current) = get_session_to_sweep(sessions, &session_id).await? else {
                continue;
            };
            let current = current.and_then(|row| row.refresh_token);
            if current.is_some_and(|stored| index_matches_row(indexed, &stored)) {
                continue;
            }
            sessions.remove(key.clone()).await?;
            removed += 1;
        }
    }

    // Expired passkey enrolment invites (`pk_invite:` + their `pk_invite_id:`
    // index and `pk_wrong:` wrong-claim-code counter) and enrolment
    // ceremonies (`pk_enrol:`). Both carry `expires_at`; an invite past it
    // can no longer be redeemed, and its hashes go with it.
    #[derive(serde::Deserialize)]
    struct Expiry {
        expires_at: u64,
        #[serde(default)]
        invite_id: Option<String>,
    }
    for prefix in ["pk_invite:", "pk_enrol:"] {
        for (key, value) in sessions.prefix_iter_raw(prefix).await? {
            if let Ok(e) = serde_json::from_slice::<Expiry>(&value)
                && now > e.expires_at
            {
                sessions.remove(key.clone()).await?;
                if let Some(id) = e.invite_id {
                    sessions.remove(format!("pk_invite_id:{id}")).await?;
                }
                if let Some(token_hash) = key
                    .strip_prefix(b"pk_invite:".as_slice())
                    .and_then(|h| std::str::from_utf8(h).ok())
                {
                    sessions.remove(format!("pk_wrong:{token_hash}")).await?;
                }
                removed += 1;
            }
        }
    }

    // Expired control-plane ceremonies: passkey login (`pk_task_meta:`, and
    // the `pk_auth:` row an older build kept its state in), passkey
    // revocation (`pk_revoke:`), step-up (`stepup-task:`) and DID ownership
    // transfer offers (`did_xfer:`). Each carries `expires_at`; a finish
    // refuses one past it, so the row is dead weight from then on. A login is
    // opened unauthenticated, so without this every abandoned one stayed.
    for prefix in [
        LOGIN_CEREMONY_PREFIX,
        "pk_revoke:",
        "stepup-task:",
        "did_xfer:",
        "session-settled:",
    ] {
        for (key, value) in sessions.prefix_iter_raw(prefix).await? {
            if let Ok(e) = serde_json::from_slice::<Expiry>(&value)
                && now > e.expires_at
            {
                sessions.remove(key.clone()).await?;
                if let Some(id) = key
                    .strip_prefix(LOGIN_CEREMONY_PREFIX.as_bytes())
                    .and_then(|id| std::str::from_utf8(id).ok())
                {
                    sessions
                        .remove(format!("{LEGACY_LOGIN_STATE_PREFIX}{id}"))
                        .await?;
                }
                removed += 1;
            }
        }
    }
    // A `pk_auth:` row is only ever read together with its `pk_task_meta:`
    // row; once that is gone (finished, swept, or never written) it is
    // unreachable.
    for (key, _) in sessions.prefix_iter_raw(LEGACY_LOGIN_STATE_PREFIX).await? {
        let Some(id) = key
            .strip_prefix(LEGACY_LOGIN_STATE_PREFIX.as_bytes())
            .and_then(|id| std::str::from_utf8(id).ok())
        else {
            continue;
        };
        if !sessions
            .contains_key(format!("{LOGIN_CEREMONY_PREFIX}{id}"))
            .await?
        {
            sessions.remove(key.clone()).await?;
            removed += 1;
        }
    }

    debug!(removed, "session cleanup complete");

    Ok(())
}

// ---------------------------------------------------------------------------
// Shared authenticated-session creation (used by DIDComm + passkey flows)
// ---------------------------------------------------------------------------

/// Response payload returned to clients after successful authentication.
/// Carries the absolute access/refresh expiries + the JWT's AAL claims
/// so the route handler can synthesise the canonical
/// `AuthenticateResponse { session, tokens }` shape without
/// re-deriving them.
#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub session_id: String,
    pub subject: String,
    pub access_token: String,
    pub access_expires_at: u64,
    pub refresh_token: String,
    pub refresh_expires_at: u64,
    /// Issuance moment (Unix seconds). The canonical wire encodes
    /// this as `session.issuedAt`; `expiresIn` = `access_expires_at -
    /// issued_at`.
    pub issued_at: u64,
    /// Authentication methods references — `["did"]` for the
    /// challenge-response path, augmented by step-up handlers.
    pub amr: Vec<String>,
    /// Authentication context class — `"aal1"` for single-factor,
    /// `"aal2"` after step-up.
    pub acr: String,
}

impl TokenResponse {
    /// Convert to the canonical `AuthenticateResponse { session, tokens }`
    /// wire shape. The route handler calls this once and returns
    /// `Json(token_resp.into_canonical())`.
    pub fn into_canonical(self) -> crate::AuthenticateResponse {
        let session_expires_at_epoch = self.refresh_expires_at.max(self.access_expires_at);
        crate::AuthenticateResponse {
            session: crate::Session {
                id: self.session_id,
                subject: self.subject,
                issued_at: crate::epoch_to_rfc3339(self.issued_at),
                expires_at: crate::epoch_to_rfc3339(session_expires_at_epoch),
                amr: self.amr,
                acr: self.acr,
            },
            tokens: crate::TokenBundle {
                access_token: self.access_token,
                refresh_token: Some(self.refresh_token),
                token_type: "Bearer".to_string(),
                expires_in: self.access_expires_at.saturating_sub(self.issued_at),
                refresh_expires_in: Some(self.refresh_expires_at.saturating_sub(self.issued_at)),
                scope: Vec::new(),
            },
        }
    }
}

/// Generate access + refresh tokens for an authenticated session.
///
/// `amr_acr_override` lets refresh paths preserve an elevated session's
/// AAL — pass `Some((["did","passkey"], "aal2"))` to mint a token at
/// the post-step-up level. `None` falls back to the Claims-struct
/// defaults (`["did"]`/`"aal1"`), correct for first-time authenticate.
fn generate_tokens(
    jwt_keys: &JwtKeys,
    did: &str,
    session_id: &str,
    role: &Role,
    access_expiry: u64,
    refresh_expiry: u64,
    amr_acr_override: Option<(Vec<String>, String)>,
) -> Result<(String, u64, String, u64, String), AppError> {
    let mut claims = JwtKeys::new_claims(
        did.to_string(),
        session_id.to_string(),
        role.to_string(),
        access_expiry,
    );
    if let Some((amr, acr)) = amr_acr_override {
        claims.amr = amr;
        claims.acr = acr;
    }
    let access_expires_at = claims.exp;
    let token_id = claims.jti.clone();
    let access_token = jwt_keys.encode(&claims)?;
    let refresh_token = Uuid::new_v4().to_string();
    let refresh_expires_at = now_epoch() + refresh_expiry;
    Ok((
        access_token,
        access_expires_at,
        refresh_token,
        refresh_expires_at,
        token_id,
    ))
}

/// Create a new authenticated session, returning access + refresh tokens.
///
/// Reusable across DIDComm and passkey authentication flows.
///
/// `session_pubkey_b58btc` is the optional client-supplied ephemeral
/// Ed25519 multikey (base58btc, `z6Mk…`) used for Data Integrity
/// proofs on REQUIRED-spec trust-task requests. `None` for backend
/// callers that sign with their own DID's verification methods, or
/// when the Web UI hasn't enabled in-band signing yet.
///
/// `amr_acr_override` lets the refresh handler preserve an elevated
/// session's AAL across the rotation. Initial authenticate paths
/// pass `None` and get the defaults (`["did"]`/`"aal1"`); refresh
/// reads the pre-rotation session's amr/acr and passes
/// `Some((..., ...))` so the new session row + JWT carry the same
/// values.
// Eight cohesive parameters shared by the DIDComm and passkey auth
// flows; grouping them into a struct would add churn at every call
// site for no clarity gain. (clippy::too_many_arguments is default-deny
// as of clippy 1.96.)
#[allow(clippy::too_many_arguments)]
pub async fn create_authenticated_session(
    sessions: &KeyspaceHandle,
    jwt_keys: &JwtKeys,
    did: &str,
    role: &Role,
    access_expiry: u64,
    refresh_expiry: u64,
    session_pubkey_b58btc: Option<String>,
    amr_acr_override: Option<(Vec<String>, String)>,
) -> Result<TokenResponse, AppError> {
    // A `MetricsReader` is a counters-only did:key sidecar, never an
    // interactive principal: it must never hold a bearer session a step-up
    // could then raise to aal2. The general task surface (`Cx::auth`) already
    // refuses it, but every sign-in path (OOB wallet redeem, passkey login)
    // mints its session here — so this is the single chokepoint that keeps the
    // role off every session, whatever the sign-in route. See also
    // `DidHostingControlAuthBackend::check_acl`, which refuses the
    // challenge/authenticate flow before it reaches a token.
    if matches!(role, Role::MetricsReader) {
        return Err(AppError::Unauthorized(
            "a metrics-reader credential cannot open an interactive session".into(),
        ));
    }

    let session_id = Uuid::new_v4().to_string();

    let (access_token, access_expires_at, refresh_token, refresh_expires_at, token_id) =
        generate_tokens(
            jwt_keys,
            did,
            &session_id,
            role,
            access_expiry,
            refresh_expiry,
            amr_acr_override.clone(),
        )?;

    let (amr, acr) =
        amr_acr_override.unwrap_or_else(|| (vec!["did".to_string()], "aal1".to_string()));
    let session = Session {
        session_id: session_id.clone(),
        did: did.to_string(),
        challenge: String::new(),
        state: SessionState::Authenticated,
        created_at: now_epoch(),
        last_seen: now_epoch(),
        refresh_token: Some(refresh_token_digest(&refresh_token)),
        refresh_expires_at: Some(refresh_expires_at),
        tee_attested: false,
        token_id: Some(token_id),
        session_pubkey_b58btc,
        amr: amr.clone(),
        acr: acr.clone(),
        // An elevated `acr` arriving via `amr_acr_override` carries no lapse
        // deadline: our step-up is bounded by the access token's TTL, not by
        // vti-common's read-time downgrade in `resolve_did_session`.
        acr_expires_at: None,
        not_after: None,
    };

    store_session_with_refresh(sessions, &session, &refresh_token, None).await?;

    Ok(TokenResponse {
        session_id,
        subject: did.to_string(),
        access_token,
        access_expires_at,
        refresh_token,
        refresh_expires_at,
        issued_at: now_epoch(),
        amr,
        acr,
    })
}

/// Elevate an existing authenticated session to a higher assurance level,
/// minting a fresh token with the given `amr`/`acr` and rotating the
/// session's `token_id` so the prior (lower-`acr`) access token is
/// invalidated. The `session_id` is preserved — this upgrades the session
/// in place rather than creating a new one.
///
/// Only the session read here is raised. One that ended meanwhile is not
/// brought back, and one that was refreshed, demoted, given an end or replaced
/// by a sign-in stays as it is: both are refused as an authentication error.
/// Activity recorded meanwhile is kept. The tokens never outlive the end the
/// session was given.
#[allow(clippy::too_many_arguments)]
pub async fn elevate_session(
    sessions: &KeyspaceHandle,
    jwt_keys: &JwtKeys,
    session_id: &str,
    role: &Role,
    amr: Vec<String>,
    acr: &str,
    access_expiry: u64,
    refresh_expiry: u64,
) -> Result<TokenResponse, AppError> {
    let refused = |reason: &str| AppError::Authentication(reason.into());
    let _row = lock_session(session_id).await;
    let mut raw = sessions
        .get_raw(session_key(session_id))
        .await?
        .ok_or_else(|| refused("session not found"))?;
    let read: Session = serde_json::from_slice(&raw)?;
    if read.state != SessionState::Authenticated {
        return Err(refused("session not authenticated"));
    }
    let now = now_epoch();
    if read.past_end(now) {
        return Err(refused("session has ended"));
    }
    let end = read.not_after.unwrap_or(u64::MAX);

    let mut claims = JwtKeys::new_claims(
        read.did.clone(),
        session_id.to_string(),
        role.to_string(),
        access_expiry,
    );
    claims.amr = amr.clone();
    claims.acr = acr.to_string();
    claims.exp = claims.exp.min(end);
    let access_expires_at = claims.exp;
    let token_id = claims.jti.clone();
    let access_token = jwt_keys.encode(&claims)?;

    let refresh_token = Uuid::new_v4().to_string();
    let refresh_expires_at = (now + refresh_expiry).min(end);

    // Persist the elevated AAL on the session row so subsequent
    // refreshes preserve aal2 (instead of silently dropping back to
    // the pre-step-up aal1).
    let mut session = read.clone();
    session.refresh_token = Some(refresh_token_digest(&refresh_token));
    session.token_id = Some(token_id);
    session.refresh_expires_at = Some(refresh_expires_at);
    session.amr = amr.clone();
    session.acr = acr.to_string();

    // As in `rotate_session`: the new token's index first, so the stored
    // session never lacks the index its client will present. The old token
    // stops redeeming with the row, which no longer issues it.
    store_refresh_index(sessions, &refresh_token, session_id).await?;
    let mut stored = Err(AppError::Internal(format!(
        "session {session_id} kept changing while it was being elevated"
    )));
    for _ in 0..SESSION_UPDATE_ATTEMPTS {
        let new = serde_json::to_vec(&session)?;
        if sessions
            .compare_and_swap_raw(session_key(session_id), Some(raw), new)
            .await?
        {
            stored = Ok(());
            break;
        }
        // Another process wrote the row. Only its activity may differ.
        let changed = match sessions.get_raw(session_key(session_id)).await? {
            Some(now_stored) => {
                let current: Session = serde_json::from_slice(&now_stored)?;
                session.last_seen = current.last_seen;
                raw = now_stored;
                let as_read = Session {
                    last_seen: read.last_seen,
                    ..current
                };
                serde_json::to_vec(&as_read)? != serde_json::to_vec(&read)?
            }
            None => {
                stored = Err(refused("the session ended while it was being elevated"));
                break;
            }
        };
        if changed {
            stored = Err(refused("the session changed while it was being elevated"));
            break;
        }
    }
    let retired = match &stored {
        Ok(()) => read.refresh_token.as_deref().map(row_refresh_key),
        Err(_) => Some(refresh_key(&refresh_token)),
    };
    // Neither token redeems any more, whether or not its index can be removed,
    // so a failure does not decide the answer. The sweep removes what is left.
    if let Some(index) = retired
        && let Err(e) = sessions.remove(index).await
    {
        warn!(session_id, error = %e, "could not remove a retired refresh token index");
    }
    stored?;
    debug!(session_id, "session elevated");

    Ok(TokenResponse {
        session_id: session_id.to_string(),
        subject: session.did.clone(),
        access_token,
        access_expires_at,
        refresh_token,
        refresh_expires_at,
        issued_at: now_epoch(),
        amr,
        acr: acr.to_string(),
    })
}

/// Guards the invariant that [`cleanup_expired_sessions`] silently depends on:
/// **every session did-hosting creates carries a refresh token.**
///
/// The sweeper bounds an `Authenticated` session by `refresh_expires_at`, and
/// treats `None` as *already expired* — so a refresh-less session is deleted on
/// the very next pass, seconds after it is written.
///
/// That is harmless today because nothing here creates one. But vti-common has
/// a second session shape — DID-keyed (`session_id == did`), no refresh token,
/// reaped on an idle TTL via `Session::last_seen` — minted by its
/// `resolve_did_session`. did-hosting does not use it: our DIDComm/TSP callers
/// hold no session at all (trust-task handlers authorise per-message off the
/// envelope's sender DID via the ACL), and the one DIDComm path that *does*
/// authenticate hands back a normal token pair.
///
/// If someone later adopts `resolve_did_session` — say to give TSP callers
/// step-up/AAL state — those sessions will be eaten by the sweeper the moment
/// they are written, which is a baffling bug to debug from the symptom. These
/// tests fail first, and point here.
#[cfg(all(test, feature = "store-fjall"))]
mod refresh_token_invariant {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_SESSIONS, Store};
    use std::path::PathBuf;

    async fn make_ks() -> (KeyspaceHandle, JwtKeys, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        })
        .await
        .unwrap();
        let ks = store.keyspace(KS_SESSIONS).unwrap();
        let keys = JwtKeys::from_ed25519_bytes(&[11u8; 32]).unwrap();
        (ks, keys, dir)
    }

    /// A `MetricsReader` is a counters-only sidecar credential and must never
    /// obtain an interactive session, whatever sign-in path mints it — every
    /// one funnels through here. The call is refused and nothing is stored.
    #[tokio::test]
    async fn metrics_reader_cannot_open_a_session() {
        let (ks, keys, _dir) = make_ks().await;
        let err = create_authenticated_session(
            &ks,
            &keys,
            "did:key:z6MkMetricsReader",
            &Role::MetricsReader,
            60,
            900,
            None,
            None,
        )
        .await
        .expect_err("a MetricsReader must not get a session");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    /// Activity advances the clock the idle timeout is measured against.
    #[tokio::test]
    async fn touching_a_session_advances_last_seen() {
        let (ks, keys, _dir) = make_ks().await;
        let created = create_authenticated_session(
            &ks,
            &keys,
            "did:example:active",
            &Role::Owner,
            60,
            900,
            None,
            None,
        )
        .await
        .expect("create session");

        let mut stored = get_session(&ks, &created.session_id)
            .await
            .unwrap()
            .unwrap();
        // Backdate so the granularity throttle does not swallow the write.
        stored.last_seen = now_epoch() - (LAST_SEEN_GRANULARITY_SECS + 10);
        store_session(&ks, &stored).await.unwrap();
        let before = stored.last_seen;

        let wrote = touch_last_seen(&ks, &stored, now_epoch()).await.unwrap();
        assert!(wrote, "a stale row must be written");

        let after = get_session(&ks, &created.session_id)
            .await
            .unwrap()
            .unwrap();
        assert!(after.last_seen > before);
    }

    /// …but not on every request. The idle timeout is measured in minutes,
    /// so a write per call would buy precision nobody reads.
    #[tokio::test]
    async fn touching_a_fresh_session_writes_nothing() {
        let (ks, keys, _dir) = make_ks().await;
        let created = create_authenticated_session(
            &ks,
            &keys,
            "did:example:busy",
            &Role::Owner,
            60,
            900,
            None,
            None,
        )
        .await
        .expect("create session");

        let stored = get_session(&ks, &created.session_id)
            .await
            .unwrap()
            .unwrap();
        let wrote = touch_last_seen(&ks, &stored, now_epoch()).await.unwrap();
        assert!(
            !wrote,
            "a row touched within the granularity window must not be rewritten"
        );
    }

    /// Both production creators must leave a refresh token on the row.
    #[tokio::test]
    async fn sessions_we_create_carry_a_refresh_token() {
        let (ks, keys, _dir) = make_ks().await;

        let created = create_authenticated_session(
            &ks,
            &keys,
            "did:example:alice",
            &Role::Owner,
            60,
            900,
            None,
            None,
        )
        .await
        .expect("create session");

        let stored = get_session(&ks, &created.session_id)
            .await
            .expect("load")
            .expect("session exists");
        assert!(
            stored.refresh_token.is_some() && stored.refresh_expires_at.is_some(),
            "create_authenticated_session must leave a refresh token: cleanup_expired_sessions \
             reaps refresh-less Authenticated sessions on the next pass"
        );

        // Step-up rotates the tokens; it must not drop the refresh token either.
        elevate_session(
            &ks,
            &keys,
            &created.session_id,
            &Role::Owner,
            vec!["did".to_string(), "passkey".to_string()],
            "aal2",
            60,
            900,
        )
        .await
        .expect("elevate");

        let elevated = get_session(&ks, &created.session_id)
            .await
            .expect("load")
            .expect("session exists");
        assert!(
            elevated.refresh_token.is_some() && elevated.refresh_expires_at.is_some(),
            "elevate_session must leave a refresh token on the row"
        );
    }

    /// Pins *why* the invariant matters: this is the fate of a refresh-less
    /// session under our sweeper. If you are here because you adopted
    /// vti-common's intrinsic (DID-keyed, refresh-less) sessions, this branch
    /// of `cleanup_expired_sessions` is what you must teach about
    /// `Session::last_seen` and an idle TTL first.
    #[tokio::test]
    async fn sweeper_reaps_a_refreshless_authenticated_session_immediately() {
        let (ks, _keys, _dir) = make_ks().await;

        let intrinsic = Session {
            session_id: "did:example:tsp-caller".to_string(),
            did: "did:example:tsp-caller".to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            token_id: None,
            session_pubkey_b58btc: None,
            amr: vec!["did".to_string()],
            acr: "aal1".to_string(),
            acr_expires_at: None,
            not_after: None,
        };
        store_session(&ks, &intrinsic).await.expect("store");

        cleanup_expired_sessions(&ks, 300).await.expect("sweep");

        assert!(
            get_session(&ks, &intrinsic.session_id)
                .await
                .expect("load")
                .is_none(),
            "a refresh-less Authenticated session is reaped on the next sweep, however recently \
             it was seen — teach cleanup_expired_sessions about last_seen before creating one"
        );
    }
}

/// #191: `demote_non_passkey_step_up_sessions` walks the `session-did:`
/// index rather than the whole `session:` table, and that index stays in
/// lockstep with every writer/remover of a session row.
#[cfg(all(test, feature = "store-fjall"))]
mod demotion_index_tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_SESSIONS, Store};
    use std::path::PathBuf;

    async fn make_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        })
        .await
        .unwrap();
        let ks = store.keyspace(KS_SESSIONS).unwrap();
        (ks, dir)
    }

    fn session(did: &str, session_id: &str, acr: &str, amr: Vec<String>) -> Session {
        Session {
            session_id: session_id.to_string(),
            did: did.to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: Some(now_epoch() + 3600),
            tee_attested: false,
            token_id: None,
            session_pubkey_b58btc: None,
            amr,
            acr: acr.to_string(),
            acr_expires_at: None,
            not_after: None,
        }
    }

    /// Demotion touches only the subject's own sessions — reached via the
    /// `session-did:{subject}:` index — never another subject's, and never
    /// one of the subject's own sessions that already carries a passkey
    /// factor.
    #[tokio::test]
    async fn demotion_touches_only_the_subjects_own_sessions_via_the_index() {
        let (ks, _dir) = make_ks().await;

        let alice_elevated = session("did:example:alice", "s-alice-1", "aal2", vec!["did".into()]);
        let alice_passkey = session(
            "did:example:alice",
            "s-alice-2",
            "aal2",
            vec!["did".into(), "passkey".into()],
        );
        let bob_elevated = session("did:example:bob", "s-bob-1", "aal2", vec!["did".into()]);
        for s in [&alice_elevated, &alice_passkey, &bob_elevated] {
            store_session(&ks, s).await.unwrap();
        }

        let demoted = demote_non_passkey_step_up_sessions(&ks, "did:example:alice")
            .await
            .unwrap();
        assert_eq!(
            demoted, 1,
            "only alice's non-passkey aal2 session is demoted"
        );

        let alice1 = get_session(&ks, "s-alice-1").await.unwrap().unwrap();
        assert_eq!(alice1.acr, "aal1");

        let alice2 = get_session(&ks, "s-alice-2").await.unwrap().unwrap();
        assert_eq!(alice2.acr, "aal2", "a passkey-factor session is left alone");

        let bob1 = get_session(&ks, "s-bob-1").await.unwrap().unwrap();
        assert_eq!(
            bob1.acr, "aal2",
            "another subject's session is never touched"
        );
    }

    /// `take_session` is a claim: the first caller gets the row (and its
    /// did-index entry goes with it); every later one gets `None`.
    /// A request loads its session, a refresh rotation then claims (removes)
    /// the row, and the request's activity touch runs last. The touch must
    /// not write the request's copy back — that would resurrect a session
    /// the rotation retired.
    #[tokio::test]
    async fn touch_never_resurrects_a_rotated_session() {
        let (ks, _dir) = make_ks().await;
        let s = session("did:example:frank", "s-frank-1", "aal1", vec!["did".into()]);
        store_session(&ks, &s).await.unwrap();

        let loaded = get_session(&ks, &s.session_id).await.unwrap().unwrap();
        take_session(&ks, &s.session_id).await.unwrap().unwrap();

        let touched = touch_last_seen(&ks, &loaded, loaded.last_seen + 3600)
            .await
            .unwrap();
        assert!(!touched);
        assert!(
            get_session(&ks, &s.session_id).await.unwrap().is_none(),
            "a rotated-away session came back"
        );
        assert!(
            !ks.contains_key(session_did_key(&s.did, &s.session_id))
                .await
                .unwrap()
        );
    }

    /// A request loads an elevated session, a passkey enrolment then demotes
    /// it, and the request's touch runs last. The demotion must stand; only
    /// `last_seen` moves.
    #[tokio::test]
    async fn touch_never_undoes_a_demotion() {
        let (ks, _dir) = make_ks().await;
        let s = session("did:example:gina", "s-gina-1", "aal2", vec!["did".into()]);
        store_session(&ks, &s).await.unwrap();

        let loaded = get_session(&ks, &s.session_id).await.unwrap().unwrap();
        assert_eq!(
            demote_non_passkey_step_up_sessions(&ks, &s.did)
                .await
                .unwrap(),
            1
        );

        let later = loaded.last_seen + 3600;
        assert!(touch_last_seen(&ks, &loaded, later).await.unwrap());
        let row = get_session(&ks, &s.session_id).await.unwrap().unwrap();
        assert_eq!(row.acr, "aal1", "the touch reverted the demotion");
        assert_eq!(row.last_seen, later);
    }

    /// Step-up rotates the refresh token, and the pre-elevation token's index
    /// goes in the same write: it must not stay redeemable alongside the new
    /// one.
    #[tokio::test]
    async fn elevation_retires_the_previous_refresh_index() {
        let (ks, _dir) = make_ks().await;
        let keys = JwtKeys::from_ed25519_bytes(&[12u8; 32]).unwrap();
        let created = create_authenticated_session(
            &ks,
            &keys,
            "did:example:hank",
            &Role::Owner,
            60,
            900,
            None,
            None,
        )
        .await
        .unwrap();
        let elevated = elevate_session(
            &ks,
            &keys,
            &created.session_id,
            &Role::Owner,
            vec!["did".into(), "passkey".into()],
            "aal2",
            60,
            900,
        )
        .await
        .unwrap();
        assert!(
            get_session_by_refresh(&ks, &created.refresh_token)
                .await
                .unwrap()
                .is_none(),
            "the pre-elevation refresh token still maps to the session"
        );
        assert_eq!(
            get_session_by_refresh(&ks, &elevated.refresh_token)
                .await
                .unwrap(),
            Some(created.session_id.clone())
        );
    }

    #[tokio::test]
    async fn take_session_claims_the_row_exactly_once() {
        let (ks, _dir) = make_ks().await;

        let s = session("did:example:erin", "s-erin-1", "aal1", vec!["did".into()]);
        store_session(&ks, &s).await.unwrap();

        let taken = take_session(&ks, &s.session_id).await.unwrap();
        assert_eq!(taken.map(|t| t.session_id), Some(s.session_id.clone()));
        assert!(get_session(&ks, &s.session_id).await.unwrap().is_none());
        assert!(
            !ks.contains_key(session_did_key(&s.did, &s.session_id))
                .await
                .unwrap(),
            "take_session must remove the did-index entry too"
        );
        assert!(take_session(&ks, &s.session_id).await.unwrap().is_none());
    }

    /// The `session-did:` index entry is removed exactly when the session
    /// row it points to is — on delete, and on the expiry sweep — so it
    /// never grows stale pointers to sessions that no longer exist.
    #[tokio::test]
    async fn the_did_index_is_removed_on_delete_and_on_cleanup() {
        let (ks, _dir) = make_ks().await;

        let deleted = session("did:example:carol", "s-carol-1", "aal1", vec!["did".into()]);
        store_session(&ks, &deleted).await.unwrap();
        assert!(
            ks.contains_key(session_did_key(&deleted.did, &deleted.session_id))
                .await
                .unwrap(),
            "store_session must write the index"
        );
        delete_session(&ks, &deleted.session_id, Cause::service("test"))
            .await
            .unwrap();
        assert!(
            !ks.contains_key(session_did_key(&deleted.did, &deleted.session_id))
                .await
                .unwrap(),
            "delete_session must remove the did-index entry too"
        );

        let mut expired = session("did:example:dana", "s-dana-1", "aal1", vec!["did".into()]);
        expired.refresh_expires_at = Some(0); // already in the past
        store_session(&ks, &expired).await.unwrap();
        assert!(
            ks.contains_key(session_did_key(&expired.did, &expired.session_id))
                .await
                .unwrap()
        );
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(
            !ks.contains_key(session_did_key(&expired.did, &expired.session_id))
                .await
                .unwrap(),
            "cleanup_expired_sessions must remove the did-index entry too"
        );
    }

    /// An index entry without its session, or that names a subject the session
    /// does not have, goes with the sweep; those of live sessions stay.
    #[tokio::test]
    async fn the_sweep_removes_did_index_entries_without_their_session() {
        let (ks, _dir) = make_ks().await;
        let mut live = session("did:example:carol", "s-carol-1", "aal1", vec!["did".into()]);
        live.refresh_expires_at = Some(now_epoch() + 3600);
        store_session(&ks, &live).await.unwrap();
        let challenge = Session {
            state: SessionState::ChallengeSent,
            created_at: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            ..session("did:example:erin", "s-erin-1", "aal1", vec![])
        };
        store_session(&ks, &challenge).await.unwrap();
        for (key, id) in [
            (session_did_key("did:example:dana", "s-gone"), "s-gone"),
            (
                session_did_key("did:example:dana", "s-carol-1"),
                "s-carol-1",
            ),
        ] {
            ks.insert_raw(key, id.as_bytes().to_vec()).await.unwrap();
        }
        ks.insert_raw(session_did_key("did:example:dana", "odd"), vec![0xff])
            .await
            .unwrap();
        // A session that lost its entry gets it back, with no other entry
        // pointing at it.
        let mut lost = session("did:example:gina", "s-gina-1", "aal1", vec!["did".into()]);
        lost.refresh_expires_at = Some(now_epoch() + 3600);
        store_session(&ks, &lost).await.unwrap();
        ks.remove(session_did_key(&lost.did, &lost.session_id))
            .await
            .unwrap();
        // One that cannot be read keeps its entries, and the sweep goes on.
        ks.insert_raw(session_key("s-bad"), b"{".to_vec())
            .await
            .unwrap();
        let unreadable = [
            session_did_key("did:example:frank", "s-bad"),
            session_pubkey_key("z6Mkfrank", "did:example:frank", "s-bad"),
            refresh_key("frank"),
        ];
        for key in &unreadable {
            ks.insert_raw(key.clone(), b"s-bad".to_vec()).await.unwrap();
        }
        ks.insert_raw(refresh_key("gone"), b"s-gone".to_vec())
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        for key in unreadable {
            assert!(ks.contains_key(key.clone()).await.unwrap(), "{key}");
        }
        assert!(!ks.contains_key(refresh_key("gone")).await.unwrap());

        let mut left = ks.prefix_keys_raw(SESSION_DID_INDEX_PREFIX).await.unwrap();
        left.sort();
        assert_eq!(
            left,
            [
                session_did_key(&live.did, &live.session_id),
                session_did_key(&challenge.did, &challenge.session_id),
                session_did_key("did:example:frank", "s-bad"),
                session_did_key(&lost.did, &lost.session_id),
            ]
            .map(String::into_bytes)
        );
    }

    /// Another process that stores the session while the sweep removes its
    /// entry: whenever that lands, a stored session can be found by subject.
    #[tokio::test]
    async fn the_sweep_leaves_a_session_stored_meanwhile_its_did_index() {
        use crate::server::store::test_support::Turns;
        let mut met = false;
        for pause in 0.. {
            let (ks, _dir) = make_ks().await;
            let mut stored = session("did:example:dana", "s-1", "aal1", vec!["did".into()]);
            stored.refresh_expires_at = Some(now_epoch() + 3600);
            let key = session_did_key(&stored.did, &stored.session_id);
            ks.insert_raw(key.clone(), b"s-1".to_vec()).await.unwrap();
            let mut sweep = Turns::new(cleanup_expired_sessions(&ks, 300));
            let done = sweep.pause(pause).await;
            if let Some(result) = done {
                result.unwrap();
                break;
            }
            met = true;
            let mut batch = ks.batch();
            batch.insert_raw(
                &ks,
                session_key(&stored.session_id),
                serde_json::to_vec(&stored).unwrap(),
            );
            batch.insert_raw(&ks, key.clone(), b"s-1".to_vec());
            batch.commit().await.unwrap();
            sweep.finish().await.unwrap();
            assert!(ks.contains_key(key).await.unwrap(), "pause {pause}");
        }
        assert!(met, "the sweep never paused");
    }
}

#[cfg(test)]
mod session_key_tests {
    use super::is_ed25519_multikey;

    fn multikey(prefix: [u8; 2], key_len: usize) -> String {
        let mut bytes = prefix.to_vec();
        bytes.extend(std::iter::repeat_n(7u8, key_len));
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    #[test]
    fn an_ed25519_multikey_is_accepted() {
        let pk = multikey([0xed, 0x01], 32);
        assert!(pk.starts_with("z6Mk"));
        assert!(is_ed25519_multikey(&pk));
    }

    /// Every one of these passed the `starts_with("z6Mk")` check it replaces.
    #[test]
    fn a_value_that_only_looks_like_one_is_refused() {
        let pk = multikey([0xed, 0x01], 32);
        let truncated = &pk[..pk.len() - 4];
        let over_long = format!("{pk}zz");
        let not_base58 = format!("z6Mk{}", "0OIl".repeat(10));
        // At the length that is still decoded, one above it, and a document's
        // worth.
        let long = |length: usize| format!("z6Mk{}", "2".repeat(length - 4));
        let (at_limit, above, document) = (long(64), long(65), long(1024 * 1024));
        for bad in [
            truncated,
            over_long.as_str(),
            not_base58.as_str(),
            "z6Mk",
            at_limit.as_str(),
            above.as_str(),
            document.as_str(),
        ] {
            assert!(bad.starts_with("z6Mk"), "{} characters", bad.len());
            assert!(!is_ed25519_multikey(bad), "{} characters", bad.len());
        }
    }

    #[test]
    fn another_curve_or_encoding_is_refused() {
        // secp256k1 (0xe7 0x01), and an Ed25519 key in base64 rather than base58btc.
        assert!(!is_ed25519_multikey(&multikey([0xe7, 0x01], 33)));
        let mut ed = vec![0xed, 0x01];
        ed.extend([7u8; 32]);
        assert!(!is_ed25519_multikey(&multibase::encode(
            multibase::Base::Base64,
            ed
        )));
    }

    #[test]
    fn non_ascii_input_is_refused_not_a_panic() {
        assert!(!is_ed25519_multikey("z6Mk\u{00e9}\u{1f600}"));
        assert!(!is_ed25519_multikey(""));
    }
}

/// `settle_subject_sessions` and `settle_after_refresh`: a settlement reaches
/// every reference to the subject, and a refresh in flight across it does not
/// undo it.
#[cfg(all(test, feature = "store-fjall"))]
mod settlement_tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_SESSIONS, Store};
    use std::path::PathBuf;

    async fn make_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        })
        .await
        .unwrap();
        (store.keyspace(KS_SESSIONS).unwrap(), dir)
    }

    fn session(did: &str, session_id: &str, refresh: &str, amr: &[&str], acr: &str) -> Session {
        Session {
            session_id: session_id.to_string(),
            did: did.to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: Some(refresh.to_string()),
            refresh_expires_at: Some(now_epoch() + 3600),
            tee_attested: false,
            token_id: Some("jti-1".into()),
            session_pubkey_b58btc: None,
            amr: amr.iter().map(|m| m.to_string()).collect(),
            acr: acr.to_string(),
            acr_expires_at: None,
            not_after: None,
        }
    }

    /// Each way to end or demote a session before its time leaves one line on
    /// the audit log; a challenge that is dropped leaves none.
    #[tokio::test]
    async fn an_ended_or_demoted_session_is_audited() {
        use crate::server::test_log::CapturedLog;
        const SUBJECT: &str = "did:example:alice";
        let (ks, _dir) = make_ks().await;
        let seed = async |id: &str, amr: &[&str], acr: &str| {
            let token = format!("{id}-r1");
            let s = session(SUBJECT, id, &token, amr, acr);
            store_session_with_refresh(&ks, &s, &token, None)
                .await
                .unwrap();
            s
        };
        let (log, _guard) = CapturedLog::start(tracing::Level::INFO);
        let lines = || -> Vec<String> {
            let text = log.text();
            let audit = text.lines().filter(|line| line.contains(" audit: "));
            audit.map(str::to_string).collect()
        };
        let expect = |n: usize, event: &str, id: &str, actor: &str, reason: &str| {
            let lines = lines();
            assert_eq!(lines.len(), n, "{lines:#?}");
            let wanted = format!(
                "event=\"{event}\" session_id={id} subject={SUBJECT} actor={actor} reason=\"{reason}\""
            );
            assert!(lines[n - 1].contains(&wanted), "{}", lines[n - 1]);
        };

        seed("s1", &["did"], "aal1").await;
        delete_session(&ks, "s1", Cause::operator("one"))
            .await
            .unwrap();
        expect(1, "session.ended", "s1", "operator", "one");
        delete_session(&ks, "s1", Cause::operator("again"))
            .await
            .unwrap();

        seed("s2", &["did"], "aal1").await;
        let held = |jti| HeldToken::Access(jti);
        let signed_out = Cause::subject("two");
        for (token, ended) in [("another", false), ("jti-1", true)] {
            let done = end_session_holding(&ks, "s2", held(token), signed_out).await;
            assert_eq!(done.unwrap(), ended);
        }
        expect(2, "session.ended", "s2", SUBJECT, "two");

        seed("s3", &["did"], "aal2").await;
        demote_non_passkey_step_up_sessions(&ks, SUBJECT)
            .await
            .unwrap();
        expect(
            3,
            "session.demoted",
            "s3",
            SUBJECT,
            "a step-up passkey was enrolled",
        );

        // Settled while a refresh is under way, and again once it has written.
        let old = get_session(&ks, "s3").await.unwrap().unwrap();
        let admin = Cause::did("did:example:admin", "four");
        settle_subject_sessions(&ks, SUBJECT, admin, |_| SessionFate::End)
            .await
            .unwrap();
        expect(4, "session.ended", "s3", "did:example:admin", "four");
        let mut rotated = old.clone();
        rotated.refresh_token = Some("s3-r2".into());
        rotated.token_id = Some("jti-2".into());
        store_session_with_refresh(&ks, &rotated, "s3-r2", None)
            .await
            .unwrap();
        settle_after_refresh(&ks, "s3-r1", "s3", "s3-r2", "jti-2")
            .await
            .unwrap()
            .expect("settled");
        expect(5, "session.ended", "s3", "did:example:admin", "four");

        let mut challenge = session(SUBJECT, "s5", "r", &["did"], "aal1");
        challenge.state = SessionState::ChallengeSent;
        store_session(&ks, &challenge).await.unwrap();
        delete_session(&ks, "s5", Cause::service("five"))
            .await
            .unwrap();
        assert_eq!(lines().len(), 5);
    }

    /// A session recorded under a `did:scid` with its `src` locator is found
    /// when the subject is named without it, and the reverse; a DID that only
    /// shares a prefix is not.
    #[tokio::test]
    async fn a_settlement_reaches_every_reference_to_the_subject() {
        let (ks, _dir) = make_ks().await;
        let bare = "did:scid:vh:1:QmSubject";
        let located = "did:scid:vh:1:QmSubject?src=hosting.example";
        let other = "did:scid:vh:1:QmSubjectOther";
        let with_src = session(located, "s-located", "r-located", &["did"], "aal1");
        let without = session(bare, "s-bare", "r-bare", &["did"], "aal1");
        let unrelated = session(other, "s-other", "r-other", &["did"], "aal1");
        for s in [&with_src, &without, &unrelated] {
            store_session_with_refresh(&ks, s, s.refresh_token.as_deref().unwrap(), None)
                .await
                .unwrap();
        }

        let settled =
            settle_subject_sessions(&ks, bare, Cause::service("test"), |_| SessionFate::End)
                .await
                .unwrap();
        let mut ended = settled.ended.clone();
        ended.sort();
        assert_eq!(ended, vec!["s-bare".to_string(), "s-located".to_string()]);
        assert!(get_session(&ks, "s-located").await.unwrap().is_none());
        assert!(
            get_session_by_refresh(&ks, "r-located")
                .await
                .unwrap()
                .is_none()
        );
        assert!(get_session(&ks, "s-other").await.unwrap().is_some());

        let again = session(located, "s-located-2", "r-2", &["did"], "aal1");
        store_session_with_refresh(&ks, &again, "r-2", None)
            .await
            .unwrap();
        let settled =
            settle_subject_sessions(&ks, located, Cause::service("test"), |_| SessionFate::End)
                .await
                .unwrap();
        assert_eq!(settled.ended, vec!["s-located-2".to_string()]);
    }

    /// A refresh that read the row before a settlement and wrote its rotation
    /// after: the rotation is ended (or demoted) again, its new refresh token
    /// with it.
    #[tokio::test]
    async fn a_refresh_in_flight_does_not_undo_a_settlement() {
        let (ks, _dir) = make_ks().await;
        for (fate, id) in [
            (SessionFate::End, "s-end"),
            (SessionFate::Demote, "s-demote"),
        ] {
            let old = session(
                "did:example:alice",
                id,
                &format!("{id}-r1"),
                &["did", "passkey"],
                "aal2",
            );
            store_session_with_refresh(&ks, &old, &format!("{id}-r1"), None)
                .await
                .unwrap();

            // The refresh redeems r1 and reads the row.
            take_session_id_by_refresh(&ks, &format!("{id}-r1"))
                .await
                .unwrap()
                .unwrap();
            let read = get_session(&ks, id).await.unwrap().unwrap();

            // The settlement lands.
            settle_subject_sessions(&ks, "did:example:alice", Cause::service("test"), |s| {
                if s.session_id == id {
                    fate
                } else {
                    SessionFate::Keep
                }
            })
            .await
            .unwrap();

            // The refresh writes its rotation from what it read.
            let mut rotated = read.clone();
            rotated.refresh_token = Some(format!("{id}-r2"));
            rotated.token_id = Some("jti-2".into());
            store_session_with_refresh(&ks, &rotated, &format!("{id}-r2"), None)
                .await
                .unwrap();
            assert!(get_session(&ks, id).await.unwrap().is_some());

            let applied =
                settle_after_refresh(&ks, &format!("{id}-r1"), id, &format!("{id}-r2"), "jti-2")
                    .await
                    .unwrap();
            assert_eq!(applied, Some(fate));
            match fate {
                SessionFate::End => {
                    assert!(get_session(&ks, id).await.unwrap().is_none());
                    assert!(
                        get_session_by_refresh(&ks, &format!("{id}-r2"))
                            .await
                            .unwrap()
                            .is_none()
                    );
                }
                _ => {
                    let row = get_session(&ks, id).await.unwrap().unwrap();
                    assert_eq!(row.acr, "aal1");
                    assert_eq!(row.amr, vec!["did".to_string()]);
                }
            }
            // A later refresh of an unsettled session finds no marker.
            assert_eq!(
                settle_after_refresh(&ks, "never-settled", id, "r", "j")
                    .await
                    .unwrap(),
                None
            );
        }
    }

    /// A row that moved on after the refresh wrote it (here a step-up that
    /// elevated it again) is not demoted by that refresh's settle.
    #[tokio::test]
    async fn a_step_up_after_a_settled_refresh_is_kept() {
        let (ks, _dir) = make_ks().await;
        let id = "s-step-up";
        let old = session("did:example:alice", id, "r1", &["did", "passkey"], "aal2");
        store_session_with_refresh(&ks, &old, "r1", None)
            .await
            .unwrap();
        take_session_id_by_refresh(&ks, "r1")
            .await
            .unwrap()
            .unwrap();
        let read = get_session(&ks, id).await.unwrap().unwrap();
        settle_subject_sessions(&ks, "did:example:alice", Cause::service("test"), |_| {
            SessionFate::Demote
        })
        .await
        .unwrap();
        let mut rotated = read.clone();
        rotated.refresh_token = Some("r2".into());
        rotated.token_id = Some("jti-2".into());
        store_session_with_refresh(&ks, &rotated, "r2", None)
            .await
            .unwrap();
        // A step-up lands before the refresh's settle: a new token id.
        let mut stepped = rotated.clone();
        stepped.token_id = Some("jti-3".into());
        stepped.amr = vec!["did".into(), "passkey".into()];
        stepped.acr = "aal2".into();
        store_session(&ks, &stepped).await.unwrap();

        let applied = settle_after_refresh(&ks, "r1", id, "r2", "jti-2")
            .await
            .unwrap();
        assert_eq!(applied, None);
        let row = get_session(&ks, id).await.unwrap().unwrap();
        assert_eq!(row.acr, "aal2", "the step-up was undone");
        // No fresh marker was left for the rotated token.
        assert!(
            ks.get_raw(settled_marker_key("r2"))
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Neither the session row nor any key holds a refresh token as issued;
    /// the token still finds its session, and the stored digest does not.
    #[tokio::test]
    async fn the_store_keeps_refresh_tokens_as_digests() {
        let (ks, _dir) = make_ks().await;
        let token = Uuid::new_v4().to_string();
        let row = session("did:example:alice", "s-digest", &token, &["did"], "aal1");
        store_session_with_refresh(&ks, &row, &token, None)
            .await
            .unwrap();

        for (key, value) in ks.prefix_iter_raw("").await.unwrap() {
            let key = String::from_utf8_lossy(&key);
            let value = String::from_utf8_lossy(&value);
            assert!(!key.contains(&token), "token in key {key}");
            assert!(!value.contains(&token), "token in the value of {key}");
        }
        let stored = get_session(&ks, "s-digest")
            .await
            .unwrap()
            .unwrap()
            .refresh_token
            .unwrap();
        assert_eq!(stored, refresh_token_digest(&token));
        assert_eq!(
            refresh_hash_of_stored(&stored),
            ::vti_common::auth::session::refresh_token_hash(&token)
        );

        assert!(
            get_session_by_refresh(&ks, &stored)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            take_session_id_by_refresh(&ks, &stored)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            take_session_id_by_refresh(&ks, &token)
                .await
                .unwrap()
                .as_deref(),
            Some("s-digest")
        );
    }

    /// A session an earlier release stored, with the token itself in the row
    /// and the index key, still refreshes, and its index goes with the row.
    #[tokio::test]
    async fn a_token_stored_by_an_earlier_release_still_redeems() {
        let (ks, _dir) = make_ks().await;
        let token = Uuid::new_v4().to_string();
        let row = session("did:example:alice", "s-legacy", &token, &["did"], "aal1");
        ks.insert(session_key("s-legacy"), &row).await.unwrap();
        ks.insert_raw(format!("refresh:{token}"), b"s-legacy".to_vec())
            .await
            .unwrap();

        assert_eq!(
            get_session_by_refresh(&ks, &token)
                .await
                .unwrap()
                .as_deref(),
            Some("s-legacy")
        );
        assert_eq!(
            refresh_hash_of_stored(&token),
            ::vti_common::auth::session::refresh_token_hash(&token)
        );
        // The sweep keeps it: the row still issues that token.
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(get_session_by_refresh(&ks, &token).await.unwrap().is_some());

        delete_session(&ks, "s-legacy", Cause::service("test"))
            .await
            .unwrap();
        assert!(get_session_by_refresh(&ks, &token).await.unwrap().is_none());
    }

    /// The sweep removes index entries no session issues: one whose session
    /// has gone, and one a later sign-in replaced. The current one stays.
    #[tokio::test]
    async fn the_sweep_removes_refresh_entries_no_session_issues() {
        let (ks, _dir) = make_ks().await;
        let row = session("did:example:alice", "s-live", "r-current", &["did"], "aal1");
        store_session_with_refresh(&ks, &row, "r-current", None)
            .await
            .unwrap();
        store_refresh_index(&ks, "r-replaced", "s-live")
            .await
            .unwrap();
        store_refresh_index(&ks, "r-orphan", "s-gone")
            .await
            .unwrap();

        cleanup_expired_sessions(&ks, 300).await.unwrap();

        assert_eq!(
            get_session_by_refresh(&ks, "r-current")
                .await
                .unwrap()
                .as_deref(),
            Some("s-live")
        );
        assert!(
            get_session_by_refresh(&ks, "r-replaced")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            get_session_by_refresh(&ks, "r-orphan")
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// The session-key index behind [`is_session_key_of`] (VTI-KEY-235): kept
/// with every writer and remover of a session row, answering only for the
/// approver's own sessions, by the key in either key-only DID form, and never
/// from an index the sweep has not finished building.
#[cfg(all(test, feature = "store-fjall"))]
mod session_key_index_tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::{KS_SESSIONS, Store};
    use std::path::PathBuf;

    const KEY: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    async fn make_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        })
        .await
        .unwrap();
        (store.keyspace(KS_SESSIONS).unwrap(), dir)
    }

    fn session(did: &str, session_id: &str, key: Option<&str>) -> Session {
        Session {
            session_id: session_id.to_string(),
            did: did.to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: Some(now_epoch() + 3600),
            tee_attested: false,
            token_id: None,
            session_pubkey_b58btc: key.map(str::to_string),
            amr: vec!["did".into()],
            acr: "aal1".into(),
            acr_expires_at: None,
            not_after: None,
        }
    }

    async fn marked(ks: &KeyspaceHandle) {
        ks.insert_raw(SESSION_KEY_INDEX_MARKER, b"1".to_vec())
            .await
            .unwrap();
    }

    #[test]
    fn a_key_only_did_names_its_multikey_in_either_form() {
        let did_key = format!("did:key:{KEY}");
        assert_eq!(ed25519_multikey_of_did(&did_key), Some(KEY));
        assert_eq!(
            ed25519_multikey_of_did(&format!("{did_key}#{KEY}")),
            Some(KEY)
        );
        assert_eq!(
            ed25519_multikey_of_did(&format!("did:peer:0{KEY}")),
            Some(KEY)
        );
        assert_eq!(ed25519_multikey_of_did("did:webvh:Qm:example.com"), None);
        assert_eq!(ed25519_multikey_of_did("did:key:zNotAKey"), None);
    }

    /// Only a session of the approver itself counts, in any form of its DID
    /// and of the signer's; the index row goes with the session.
    #[tokio::test]
    async fn only_the_approvers_own_session_counts() {
        let (ks, _dir) = make_ks().await;
        marked(&ks).await;
        let approver = format!("did:key:{KEY}");
        let peer = format!("did:peer:0{KEY}");
        // Another subject naming the approver's key as its session key.
        store_session(&ks, &session("did:example:other", "s-other", Some(KEY)))
            .await
            .unwrap();
        assert!(!is_session_key_of(&ks, &approver, &approver).await.unwrap());
        // The approver's own session bound to that key.
        store_session(&ks, &session(&approver, "s-own", Some(KEY)))
            .await
            .unwrap();
        assert!(
            ks.contains_key(session_pubkey_key(KEY, &approver, "s-own"))
                .await
                .unwrap()
        );
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
        assert!(is_session_key_of(&ks, &peer, &peer).await.unwrap());
        assert!(is_session_key_of(&ks, &approver, &peer).await.unwrap());
        // Not a key-only DID: never a session key.
        assert!(
            !is_session_key_of(&ks, "did:webvh:Qm:example.com", "did:webvh:Qm:example.com")
                .await
                .unwrap()
        );
        delete_session(&ks, "s-own", Cause::service("test"))
            .await
            .unwrap();
        assert!(
            !ks.contains_key(session_pubkey_key(KEY, &approver, "s-own"))
                .await
                .unwrap()
        );
        assert!(!is_session_key_of(&ks, &approver, &approver).await.unwrap());
    }

    /// With the marker already set, a session row that arrives without its
    /// index row (an older release sharing the store, a restore) is indexed
    /// by the next sweep; a restore clears the marker so the walk finds it
    /// before then.
    #[tokio::test]
    async fn every_sweep_indexes_a_row_that_came_without_its_index_row() {
        let (ks, _dir) = make_ks().await;
        marked(&ks).await;
        let approver = format!("did:key:{KEY}");
        ks.insert(
            session_key("s-late"),
            &session(&approver, "s-late", Some(KEY)),
        )
        .await
        .unwrap();
        // The index alone does not know it yet.
        assert!(!is_session_key_of(&ks, &approver, &approver).await.unwrap());
        // A restore clears the marker: the walk finds it.
        invalidate_session_key_index(&ks).await.unwrap();
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
        // The next sweep indexes it and sets the marker again.
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(ks.contains_key(SESSION_KEY_INDEX_MARKER).await.unwrap());
        assert!(
            ks.contains_key(session_pubkey_key(KEY, &approver, "s-late"))
                .await
                .unwrap()
        );
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());

        // And so with the marker set throughout.
        ks.insert(
            session_key("s-later"),
            &session(&approver, "s-later", Some(KEY)),
        )
        .await
        .unwrap();
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(
            ks.contains_key(session_pubkey_key(KEY, &approver, "s-later"))
                .await
                .unwrap()
        );
    }

    /// More of the approver's own sessions on one key than any session key
    /// has are refused, not read.
    #[tokio::test]
    async fn the_approvers_own_sessions_past_the_cap_are_refused() {
        let (ks, _dir) = make_ks().await;
        marked(&ks).await;
        let approver = format!("did:key:{KEY}");
        for i in 0..=MAX_SESSIONS_PER_KEY {
            store_session(&ks, &session(&approver, &format!("s-{i}"), Some(KEY)))
                .await
                .unwrap();
        }
        assert!(is_session_key_of(&ks, &approver, &approver).await.is_err());
        // In its `did:peer:0` form too: the same subject.
        let peer = format!("did:peer:0{KEY}");
        assert!(is_session_key_of(&ks, &peer, &peer).await.is_err());
    }

    /// Another member's sessions naming the approver's key, however many,
    /// are not the approver's: they neither count nor push it past the cap.
    #[tokio::test]
    async fn another_members_sessions_naming_the_key_do_not_block_the_approver() {
        let (ks, _dir) = make_ks().await;
        marked(&ks).await;
        let approver = format!("did:key:{KEY}");
        for i in 0..=MAX_SESSIONS_PER_KEY {
            store_session(
                &ks,
                &session(
                    "did:webvh:QmOther:example.com",
                    &format!("s-{i}"),
                    Some(KEY),
                ),
            )
            .await
            .unwrap();
        }
        assert!(!is_session_key_of(&ks, &approver, &approver).await.unwrap());
        // And a subject that extends the approver's DID is another subject.
        store_session(
            &ks,
            &session("did:webvh:QmOther:example.com:more", "s-more", Some(KEY)),
        )
        .await
        .unwrap();
        assert!(
            !is_session_key_of(&ks, "did:webvh:QmOther:example.co", &approver)
                .await
                .unwrap()
        );
    }

    /// A store marked only with the first index shape's marker walks: its
    /// rows carry no subject, so they are not the index. The next sweep
    /// drops them, builds the keyed index and marks it.
    #[tokio::test]
    async fn the_first_shapes_marker_alone_means_walk() {
        let (ks, _dir) = make_ks().await;
        let approver = format!("did:key:{KEY}");
        ks.insert_raw(LEGACY_SESSION_KEY_INDEX_MARKER, b"1".to_vec())
            .await
            .unwrap();
        ks.insert(session_key("s-v1"), &session(&approver, "s-v1", Some(KEY)))
            .await
            .unwrap();
        let legacy_row = format!("{LEGACY_SESSION_KEY_INDEX_PREFIX}{KEY}:s-v1");
        ks.insert_raw(legacy_row.clone(), b"s-v1".to_vec())
            .await
            .unwrap();
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(ks.contains_key(SESSION_KEY_INDEX_MARKER).await.unwrap());
        assert!(
            !ks.contains_key(LEGACY_SESSION_KEY_INDEX_MARKER)
                .await
                .unwrap()
        );
        assert!(!ks.contains_key(legacy_row).await.unwrap());
        assert!(
            ks.contains_key(session_pubkey_key(KEY, &approver, "s-v1"))
                .await
                .unwrap()
        );
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
    }

    /// A session row written before the index existed is found by the walk
    /// until the sweep has indexed it and set the marker, and by the index
    /// after; the sweep also drops index rows whose session has gone.
    #[tokio::test]
    async fn rows_from_before_the_index_are_found_and_backfilled() {
        let (ks, _dir) = make_ks().await;
        let approver = format!("did:key:{KEY}");
        // As an earlier release wrote it: the row alone.
        ks.insert(
            session_key("s-legacy"),
            &session(&approver, "s-legacy", Some(KEY)),
        )
        .await
        .unwrap();
        ks.insert_raw(
            session_pubkey_key(KEY, &approver, "s-gone"),
            b"s-gone".to_vec(),
        )
        .await
        .unwrap();
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
        cleanup_expired_sessions(&ks, 300).await.unwrap();
        assert!(ks.contains_key(SESSION_KEY_INDEX_MARKER).await.unwrap());
        assert!(
            ks.contains_key(session_pubkey_key(KEY, &approver, "s-legacy"))
                .await
                .unwrap()
        );
        assert!(
            !ks.contains_key(session_pubkey_key(KEY, &approver, "s-gone"))
                .await
                .unwrap()
        );
        assert!(is_session_key_of(&ks, &approver, &approver).await.unwrap());
    }
}

/// [`update_session_with`]: the one way to change a session outside this
/// module.
#[cfg(all(test, feature = "store-fjall"))]
mod update_tests {
    use super::*;
    use crate::server::config::StoreConfig;
    use crate::server::store::test_support::Turns;
    use crate::server::store::{KS_SESSIONS, Store};
    use std::path::PathBuf;

    const ID: &str = "s-1";
    /// An end no session here is given otherwise.
    const END: u64 = 4_000_000_000;

    async fn seeded() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: PathBuf::from(dir.path()),
            ..StoreConfig::default()
        })
        .await
        .unwrap();
        let ks = store.keyspace(KS_SESSIONS).unwrap();
        let session = Session {
            session_id: ID.into(),
            did: "did:example:dana".into(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: 0,
            refresh_token: Some("refresh-1".into()),
            refresh_expires_at: Some(now_epoch() + 3600),
            tee_attested: false,
            token_id: Some("jti-1".into()),
            session_pubkey_b58btc: None,
            amr: vec!["did".into()],
            acr: "aal1".into(),
            acr_expires_at: None,
            not_after: None,
        };
        store_session(&ks, &session).await.unwrap();
        store_refresh_index(&ks, "refresh-1", ID).await.unwrap();
        (ks, dir)
    }

    fn elevate(s: &mut Session) -> bool {
        s.acr = "aal2".into();
        true
    }

    /// The change is made to the row as stored, and its indexes still name it.
    #[tokio::test]
    async fn an_update_changes_the_stored_session() {
        let (ks, _dir) = seeded().await;
        let updated = update_session_with(&ks, ID, elevate).await.unwrap();
        assert!(matches!(updated, SessionUpdate::Updated(s) if s.acr == "aal2"));
        assert_eq!(get_session(&ks, ID).await.unwrap().unwrap().acr, "aal2");
        assert_eq!(
            get_session_by_refresh(&ks, "refresh-1").await.unwrap(),
            Some(ID.into())
        );
        delete_session(&ks, ID, Cause::service("test"))
            .await
            .unwrap();
        assert_eq!(
            get_session_by_refresh(&ks, "refresh-1").await.unwrap(),
            None
        );
    }

    /// An ended session is reported and not written, whatever the caller asks.
    #[tokio::test]
    async fn an_ended_session_is_gone_and_no_row_is_made() {
        let (ks, _dir) = seeded().await;
        delete_session(&ks, ID, Cause::service("test"))
            .await
            .unwrap();
        let updated = update_session_with(&ks, ID, elevate).await.unwrap();
        assert!(matches!(updated, SessionUpdate::Gone));
        assert!(get_session(&ks, ID).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_refused_session_is_left_as_it_is() {
        let (ks, _dir) = seeded().await;
        let updated = update_session_with(&ks, ID, |s| {
            s.acr = "aal2".into();
            s.token_id.as_deref() == Some("another")
        })
        .await
        .unwrap();
        assert!(matches!(updated, SessionUpdate::Refused));
        assert_eq!(get_session(&ks, ID).await.unwrap().unwrap().acr, "aal1");
    }

    #[tokio::test]
    async fn an_indexed_member_cannot_be_changed() {
        let (ks, _dir) = seeded().await;
        for change in [
            |s: &mut Session| s.session_id = "s-2".into(),
            |s: &mut Session| s.did = "did:example:erin".into(),
            |s: &mut Session| s.session_pubkey_b58btc = Some("z6Mk".into()),
            |s: &mut Session| s.refresh_token = None,
        ] {
            let result = update_session_with(&ks, ID, |s| {
                change(s);
                true
            })
            .await;
            assert!(result.is_err());
        }
    }

    /// Another process, which does not share the row lock, ends or changes
    /// the session between the read and the write. `change` is where the test
    /// can act in that moment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_from_another_process_is_seen_before_the_update_lands() {
        for end in [true, false] {
            let (ks, _dir) = seeded().await;
            let handle = tokio::runtime::Handle::current();
            let mut runs = 0;
            let updated = update_session_with(&ks, ID, |s| {
                runs += 1;
                if runs == 1 {
                    let (ks, mut row) = (ks.clone(), s.clone());
                    tokio::task::block_in_place(|| {
                        handle.block_on(async {
                            if end {
                                ks.remove(session_key(ID)).await.unwrap();
                            } else {
                                row.last_seen = 77;
                                ks.insert(session_key(ID), &row).await.unwrap();
                            }
                        })
                    });
                }
                elevate(s)
            })
            .await
            .unwrap();
            let stored = get_session(&ks, ID).await.unwrap();
            if end {
                assert!(matches!(updated, SessionUpdate::Gone));
                assert!(stored.is_none(), "an ended session came back");
            } else {
                assert!(matches!(updated, SessionUpdate::Updated(_)));
                let stored = stored.unwrap();
                assert_eq!((stored.last_seen, stored.acr.as_str()), (77, "aal2"));
            }
        }
    }

    /// Updates and activity touches at once: none is lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn updates_and_touches_at_once_lose_nothing() {
        let (ks, _dir) = seeded().await;
        let read = get_session(&ks, ID).await.unwrap().unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..16 {
            let (ks, read) = (ks.clone(), read.clone());
            tasks.spawn(async move {
                let updated = update_session_with(&ks, ID, |s| {
                    s.amr.push(format!("m{i}"));
                    true
                })
                .await
                .unwrap();
                assert!(matches!(updated, SessionUpdate::Updated(_)));
                touch_last_seen(&ks, &read, now_epoch()).await.unwrap();
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        let stored = get_session(&ks, ID).await.unwrap().unwrap();
        assert_eq!(stored.amr.len(), 17, "{:?}", stored.amr);
        assert!(stored.last_seen > 0);
    }

    /// Run `writer`, and let `other`, another process that does not share the
    /// row lock, run once `writer` has made `pause` store calls and one more.
    /// What `writer` returned, and whether it was still running then.
    async fn with_other_at<W: std::future::Future>(
        pause: usize,
        writer: W,
        other: impl std::future::Future<Output = ()>,
    ) -> (W::Output, bool) {
        let mut writer = Turns::new(writer);
        if let Some(out) = writer.pause(pause + 1).await {
            return (out, false);
        }
        // `other` acts before `writer` goes on. If `writer` holds what `other`
        // waits for, they go on together.
        let mut other = Turns::new(other);
        if other.run().await.is_some() {
            return (writer.finish().await, true);
        }
        let (out, ()) = tokio::join!(writer.finish(), other.finish());
        (out, true)
    }

    /// [`with_other_at`], where the other process sets the session's end.
    async fn end_set_at<W: std::future::Future>(
        ks: &KeyspaceHandle,
        pause: usize,
        writer: W,
    ) -> (W::Output, bool) {
        with_other_at(pause, writer, async {
            loop {
                let raw = ks.get_raw(session_key(ID)).await.unwrap().unwrap();
                let mut row: Session = serde_json::from_slice(&raw).unwrap();
                row.not_after = Some(END);
                let new = serde_json::to_vec(&row).unwrap();
                let key = session_key(ID);
                if ks.compare_and_swap_raw(key, Some(raw), new).await.unwrap() {
                    break;
                }
            }
        })
        .await
    }

    /// Another process ends the session: the row, then the indexes it names.
    async fn signed_out_elsewhere(ks: &KeyspaceHandle) {
        let row: Option<Session> = ks.take(session_key(ID)).await.unwrap();
        if let Some(token) = row.and_then(|r| r.refresh_token) {
            ks.remove(row_refresh_key(&token)).await.unwrap();
        }
    }

    async fn refresh_tokens(ks: &KeyspaceHandle) -> Vec<Vec<u8>> {
        ks.prefix_keys_raw("refresh:").await.unwrap()
    }

    async fn step_up(ks: &KeyspaceHandle) -> Result<TokenResponse, AppError> {
        elevate_session(
            ks,
            &JwtKeys::from_ed25519_bytes(&[42u8; 32]).unwrap(),
            ID,
            &Role::Owner,
            vec!["did".into(), "passkey".into()],
            "aal2",
            900,
            86_400,
        )
        .await
    }

    /// A session signed out by another process, at any point of its step-up,
    /// stays ended, and nothing that would redeem is left of it.
    #[tokio::test]
    async fn a_step_up_never_brings_back_a_session_that_ended() {
        let mut refused = 0;
        for pause in 0.. {
            let (ks, _dir) = seeded().await;
            let (stepped, met) =
                with_other_at(pause, step_up(&ks), signed_out_elsewhere(&ks)).await;
            if !met {
                stepped.unwrap();
                break;
            }
            refused += usize::from(matches!(stepped, Err(AppError::Authentication(_))));
            assert!(
                get_session(&ks, ID).await.unwrap().is_none(),
                "the session came back (sign-out at pause {pause})"
            );
            assert!(refresh_tokens(&ks).await.is_empty(), "pause {pause}");
        }
        assert!(refused > 0, "no sign-out landed before the write");
    }

    /// A step-up of a session that another process refreshed, bounded or
    /// demoted meanwhile leaves it as that process wrote it. Activity alone
    /// does not refuse it.
    #[tokio::test]
    async fn a_step_up_leaves_a_session_that_changed_as_it_is() {
        type Change = fn(&mut Session);
        let changes: [(&str, Change); 4] = [
            ("refresh", |s| {
                s.refresh_token = Some(refresh_token_digest("refresh-2"));
                s.token_id = Some("jti-2".into());
            }),
            ("end", |s| s.not_after = Some(END)),
            ("demotion", demote),
            ("activity", |_| ()),
        ];
        for (name, change) in changes {
            let mut stepped_up = 0;
            let mut refused = 0;
            for pause in 0.. {
                let (ks, _dir) = seeded().await;
                let _ = update_session_with(&ks, ID, |s| {
                    s.acr = "aal2".into();
                    true
                })
                .await
                .unwrap();
                let wrote = std::sync::Mutex::new(None);
                let other = async {
                    loop {
                        let raw = ks.get_raw(session_key(ID)).await.unwrap().unwrap();
                        let mut row: Session = serde_json::from_slice(&raw).unwrap();
                        change(&mut row);
                        // The mark by which this write is known.
                        row.last_seen = 77;
                        let new = serde_json::to_vec(&row).unwrap();
                        let key = session_key(ID);
                        if ks
                            .compare_and_swap_raw(key, Some(raw), new.clone())
                            .await
                            .unwrap()
                        {
                            *wrote.lock().unwrap() = Some(new);
                            break;
                        }
                    }
                };
                let (stepped, met) = with_other_at(pause, step_up(&ks), other).await;
                if !met {
                    break;
                }
                let stored = ks.get_raw(session_key(ID)).await.unwrap();
                match stepped {
                    Err(AppError::Authentication(_)) => {
                        refused += 1;
                        assert_eq!(stored, *wrote.lock().unwrap(), "{name} at {pause}");
                    }
                    Err(e) => panic!("{name} at {pause}: {e}"),
                    // It read the session after the change, or stored it before:
                    // either way the change is there.
                    Ok(tokens) => {
                        stepped_up += 1;
                        let row = get_session(&ks, ID).await.unwrap().unwrap();
                        assert_eq!(row.last_seen, 77, "{name} at {pause} was undone");
                        assert_eq!(name == "end", row.not_after.is_some(), "at {pause}");
                        if name == "activity" {
                            assert_eq!(row.acr, "aal2");
                            assert_eq!(
                                get_session_by_refresh(&ks, &tokens.refresh_token)
                                    .await
                                    .unwrap(),
                                Some(ID.into())
                            );
                        }
                    }
                }
            }
            if name == "activity" {
                assert_eq!(refused, 0);
                assert!(stepped_up > 0);
            } else {
                assert!(refused > 0, "{name} never landed before the write");
            }
        }
    }

    /// A step-up never carries a session past the end it was given.
    #[tokio::test]
    async fn a_step_up_keeps_the_sessions_end() {
        let (ks, _dir) = seeded().await;
        let end = now_epoch() + 60;
        for (not_after, allowed) in [(end, true), (now_epoch(), false)] {
            let _ = update_session_with(&ks, ID, |s| {
                s.not_after = Some(not_after);
                true
            })
            .await
            .unwrap();
            let stepped = step_up(&ks).await;
            assert_eq!(stepped.is_ok(), allowed);
            if let Ok(tokens) = stepped {
                assert_eq!(tokens.refresh_expires_at, end);
                assert!(tokens.access_expires_at <= end);
            }
        }
    }

    /// The sweep removes only what it read. A session renewed, or replaced by
    /// a sign-in with the same id, at any point of the sweep survives with its
    /// refresh token; one nobody touched goes with all its indexes.
    #[tokio::test]
    async fn the_sweep_leaves_a_session_renewed_meanwhile() {
        let mut survived = 0;
        for state in [SessionState::Authenticated, SessionState::ChallengeSent] {
            for pause in 0.. {
                let (ks, _dir) = seeded().await;
                let mut row = get_session(&ks, ID).await.unwrap().unwrap();
                row.state = state.clone();
                row.refresh_expires_at = Some(0);
                row.created_at = 0;
                store_session(&ks, &row).await.unwrap();

                let mut login = row.clone();
                login.state = SessionState::Authenticated;
                login.refresh_token = Some("refresh-login".into());
                login.token_id = Some("jti-login".into());
                login.refresh_expires_at = Some(now_epoch() + 3600);
                let other = async {
                    store_session_with_refresh(&ks, &login, "refresh-login", None)
                        .await
                        .unwrap();
                };
                let (swept, met) =
                    with_other_at(pause, cleanup_expired_sessions(&ks, 300), other).await;
                swept.unwrap();
                let row = get_session(&ks, ID).await.unwrap();
                if !met {
                    assert!(row.is_none());
                    assert!(refresh_tokens(&ks).await.is_empty());
                    assert!(ks.prefix_keys_raw("session-did:").await.unwrap().is_empty());
                    break;
                }
                survived += 1;
                assert_eq!(
                    row.and_then(|r| r.token_id).as_deref(),
                    Some("jti-login"),
                    "the sweep removed a sign-in made at pause {pause}"
                );
                assert_eq!(
                    get_session_by_refresh(&ks, "refresh-login").await.unwrap(),
                    Some(ID.into()),
                    "pause {pause}"
                );
                assert_eq!(
                    ks.prefix_keys_raw("session-did:").await.unwrap().len(),
                    1,
                    "pause {pause}"
                );
            }
        }
        assert!(survived > 0);
    }

    /// A sign-in with the same id, stored after a sign-out took the row and
    /// before it removed the indexes, can still be found, and ended, by its
    /// subject.
    #[tokio::test]
    async fn a_sign_in_during_a_sign_out_can_still_be_ended() {
        for _ in 0..5 {
            let (ks, _dir) = seeded().await;
            let mut login = get_session(&ks, ID).await.unwrap().unwrap();
            login.token_id = Some("jti-login".into());
            login.refresh_token = Some("refresh-login".into());

            // Step the sign-out until the row is gone, and hold it there.
            let mut signing_out = Turns::new(delete_session(&ks, ID, Cause::service("test")));
            while get_session(&ks, ID).await.unwrap().is_some() {
                let done = signing_out.turn().await;
                assert!(done.is_none(), "the sign-out was not caught in between");
            }
            store_session_with_refresh(&ks, &login, "refresh-login", None)
                .await
                .unwrap();
            signing_out.finish().await.unwrap();

            let settled = settle_subject_sessions(&ks, &login.did, Cause::service("test"), |_| {
                SessionFate::End
            })
            .await
            .unwrap();
            assert_eq!(settled.ended, [ID]);
            assert!(get_session(&ks, ID).await.unwrap().is_none());
        }
    }

    /// Sign-out while another process refreshes the session: whichever comes
    /// first, no session and no refresh token is left.
    #[tokio::test]
    async fn a_sign_out_leaves_no_refresh_token_of_a_refresh_meanwhile() {
        for pause in 0.. {
            let (ks, _dir) = seeded().await;
            let other = async {
                // As `rotate_session` does it: the index, then the row.
                ks.insert_raw(refresh_key("refresh-2"), ID).await.unwrap();
                let raw = ks.get_raw(session_key(ID)).await.unwrap();
                let swapped = match raw {
                    Some(raw) => {
                        let mut row: Session = serde_json::from_slice(&raw).unwrap();
                        row.refresh_token = Some(refresh_token_digest("refresh-2"));
                        let new = serde_json::to_vec(&row).unwrap();
                        ks.compare_and_swap_raw(session_key(ID), Some(raw), new)
                            .await
                            .unwrap()
                    }
                    None => false,
                };
                if !swapped {
                    ks.remove(refresh_key("refresh-2")).await.unwrap();
                }
            };
            let (deleted, met) = with_other_at(
                pause,
                delete_session(&ks, ID, Cause::service("test")),
                other,
            )
            .await;
            deleted.unwrap();
            assert!(get_session(&ks, ID).await.unwrap().is_none());
            if !met {
                break;
            }
            // The refresh token it was given is retired by the refresh.
            ks.remove(refresh_key("refresh-1")).await.unwrap();
            assert!(refresh_tokens(&ks).await.is_empty(), "pause {pause}");
        }
    }

    /// The activity touch, both demotions and a refresh's rotation, on a
    /// session another process changes meanwhile.
    #[tokio::test]
    async fn no_writer_undoes_what_another_process_changed() {
        for writer in ["touch", "demote", "settle", "rotate"] {
            let mut changed_meanwhile = false;
            for pause in 0.. {
                let (ks, _dir) = seeded().await;
                let _ = update_session_with(&ks, ID, elevate).await.unwrap();
                let read = get_session(&ks, ID).await.unwrap().unwrap();
                let rotated = rotation_of(&read);
                let write = async {
                    match writer {
                        "touch" => {
                            touch_last_seen(&ks, &read, now_epoch()).await.unwrap();
                        }
                        "demote" => {
                            demote_non_passkey_step_up_sessions(&ks, &read.did)
                                .await
                                .unwrap();
                        }
                        "settle" => {
                            settle_subject_sessions(&ks, &read.did, Cause::service("test"), |_| {
                                SessionFate::Demote
                            })
                            .await
                            .unwrap();
                        }
                        _ => {
                            rotate_session(&ks, &read, &rotated, "refresh-2")
                                .await
                                .unwrap();
                        }
                    }
                };
                let ((), changed) = end_set_at(&ks, pause, write).await;
                if !changed {
                    break;
                }
                changed_meanwhile = true;
                let row = get_session(&ks, ID).await.unwrap().unwrap();
                assert_eq!(
                    row.not_after,
                    Some(END),
                    "{writer} undid a change made at pause {pause}"
                );
            }
            assert!(changed_meanwhile, "{writer} never waited");
        }
    }

    /// `read` as a refresh rotates it, to `refresh-2`.
    fn rotation_of(read: &Session) -> Session {
        Session {
            refresh_token: Some("refresh-2".into()),
            token_id: Some("jti-2".into()),
            ..read.clone()
        }
    }

    /// A rotation replaces the row and hands out the new token's index with
    /// it.
    #[tokio::test]
    async fn a_rotation_issues_its_refresh_token() {
        let (ks, _dir) = seeded().await;
        let read = get_session(&ks, ID).await.unwrap().unwrap();
        assert!(
            rotate_session(&ks, &read, &rotation_of(&read), "refresh-2")
                .await
                .unwrap()
        );
        let row = get_session(&ks, ID).await.unwrap().unwrap();
        assert_eq!(row.token_id.as_deref(), Some("jti-2"));
        assert_eq!(row.refresh_token, Some(refresh_token_digest("refresh-2")));
        assert_eq!(
            get_session_by_refresh(&ks, "refresh-2").await.unwrap(),
            Some(ID.into())
        );
    }

    /// An ended session, and one a later sign-in replaced, are left as they
    /// are, and the refused rotation leaves no index behind.
    #[tokio::test]
    async fn a_rotation_of_a_session_that_ended_or_was_replaced_writes_nothing() {
        for replaced in [false, true] {
            let (ks, _dir) = seeded().await;
            let read = get_session(&ks, ID).await.unwrap().unwrap();
            delete_session(&ks, ID, Cause::service("test"))
                .await
                .unwrap();
            if replaced {
                let mut login = read.clone();
                login.refresh_token = Some("refresh-login".into());
                login.token_id = Some("jti-login".into());
                store_session(&ks, &login).await.unwrap();
            }
            assert!(
                !rotate_session(&ks, &read, &rotation_of(&read), "refresh-2")
                    .await
                    .unwrap()
            );
            let row = get_session(&ks, ID).await.unwrap();
            assert_eq!(
                row.and_then(|r| r.token_id).as_deref(),
                replaced.then_some("jti-login")
            );
            assert_eq!(
                get_session_by_refresh(&ks, "refresh-2").await.unwrap(),
                None
            );
        }
    }

    /// A session changed since it was read is left as it is, and the refused
    /// rotation leaves no index behind. Read again, it is rotated with the
    /// change in it.
    #[tokio::test]
    async fn a_rotation_of_a_session_that_changed_writes_nothing() {
        for change in ["touch", "elevate", "demote"] {
            let (ks, _dir) = seeded().await;
            if change == "demote" {
                let _ = update_session_with(&ks, ID, elevate).await.unwrap();
            }
            let read = get_session(&ks, ID).await.unwrap().unwrap();
            match change {
                "touch" => {
                    touch_last_seen(&ks, &read, now_epoch()).await.unwrap();
                }
                "elevate" => {
                    let _ = update_session_with(&ks, ID, elevate).await.unwrap();
                }
                _ => {
                    demote_non_passkey_step_up_sessions(&ks, &read.did)
                        .await
                        .unwrap();
                }
            }
            let changed = get_session(&ks, ID).await.unwrap().unwrap();
            assert_ne!(changed, read, "{change}");
            assert!(
                !rotate_session(&ks, &read, &rotation_of(&read), "refresh-2")
                    .await
                    .unwrap(),
                "{change}"
            );
            assert_eq!(get_session(&ks, ID).await.unwrap().unwrap(), changed);
            assert_eq!(
                get_session_by_refresh(&ks, "refresh-2").await.unwrap(),
                None
            );

            assert!(
                rotate_session(&ks, &changed, &rotation_of(&changed), "refresh-2")
                    .await
                    .unwrap(),
                "{change}"
            );
            let row = get_session(&ks, ID).await.unwrap().unwrap();
            assert_eq!(
                (row.last_seen, &row.acr, row.token_id.as_deref()),
                (changed.last_seen, &changed.acr, Some("jti-2")),
                "{change}"
            );
        }
    }

    /// A store that then also fails to take the unused index away does not fail
    /// the refresh: the session is read again, and rotated.
    #[tokio::test]
    async fn a_refused_rotation_survives_a_failed_clean_up() {
        let mut refused = 0;
        for pause in 0.. {
            let (ks, _dir) = seeded().await;
            let read = get_session(&ks, ID).await.unwrap().unwrap();
            let rotated = rotation_of(&read);
            // The conditional write goes through, the removal after it fails.
            let failing = ks.failing_writes_after(std::sync::Arc::new(1.into()));
            let rotation = rotate_session(&failing, &read, &rotated, "refresh-2");
            let (written, changed) = end_set_at(&ks, pause, rotation).await;
            if !changed {
                break;
            }
            if written.unwrap()
                || !refresh_tokens(&ks)
                    .await
                    .contains(&refresh_key("refresh-2").into_bytes())
            {
                continue;
            }
            refused += 1;
            let read = get_session(&ks, ID).await.unwrap().unwrap();
            let issues = read.refresh_token.as_deref().unwrap();
            assert!(row_holds_refresh(issues, "refresh-1"));
            assert_eq!(read.not_after, Some(END));
            assert!(
                rotate_session(&ks, &read, &rotation_of(&read), "refresh-3")
                    .await
                    .unwrap()
            );
        }
        assert!(refused > 0, "no rotation was refused after its index");
    }

    /// A login replaces the subject's session, and takes no row lock. Landing
    /// at any point of another change to the session, it stands: the change
    /// neither puts the old session back nor rotates it.
    #[tokio::test]
    async fn a_login_during_another_change_is_kept() {
        for change in ["touch", "demote", "settle", "rotate"] {
            for pauses in 1..40 {
                let (ks, _dir) = seeded().await;
                let _ = update_session_with(&ks, ID, elevate).await.unwrap();
                let read = get_session(&ks, ID).await.unwrap().unwrap();
                let rotated = rotation_of(&read);
                let mut login = read.clone();
                login.refresh_token = Some("refresh-login".into());
                login.token_id = Some("jti-login".into());
                login.acr = "aal1".into();

                let mut op = Turns::new(async {
                    match change {
                        "touch" => {
                            let _ = touch_last_seen(&ks, &read, now_epoch()).await.unwrap();
                        }
                        "demote" => {
                            let _ = demote_non_passkey_step_up_sessions(&ks, &read.did)
                                .await
                                .unwrap();
                        }
                        "settle" => {
                            let _ = settle_subject_sessions(
                                &ks,
                                &read.did,
                                Cause::service("test"),
                                |_| SessionFate::Demote,
                            )
                            .await
                            .unwrap();
                        }
                        _ => {
                            let _ = rotate_session(&ks, &read, &rotated, "refresh-2")
                                .await
                                .unwrap();
                        }
                    }
                });
                if op.pause(pauses).await.is_some() {
                    break;
                }
                store_session_with_refresh(&ks, &login, "refresh-login", None)
                    .await
                    .unwrap();
                op.finish().await;

                let row = get_session(&ks, ID).await.unwrap().unwrap();
                assert_eq!(
                    (row.token_id.as_deref(), row.acr.as_str()),
                    (Some("jti-login"), "aal1"),
                    "login during {change}, pause {pauses}"
                );
            }
        }
    }
}
