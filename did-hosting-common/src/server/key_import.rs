//! What `import-secrets --vta-bundle` and `import-sealed` store from a VTA
//! secrets bundle, decided without I/O so every rule is tested on its own.
//!
//! - **Whose keys.** A bundle for another DID than the configured
//!   `server_did` is refused unless the operator says the service is taking
//!   a new identity (`--new-identity`).
//! - **Which keys** (VTI-VTA-033, VTI-KEY-114). Only operational and
//!   messaging keys are stored. The whole bundle is refused if it carries a
//!   key the identity's document binds to `attestation` or `update`, a key
//!   the hosted log commits to by a next-key hash, or a key the hosted log
//!   lists in `updateKeys` (at level 1, the document's own signing key is
//!   the update key by design and is the one exception). At level 2 the
//!   hosted log must be readable for that check, or nothing is stored. A
//!   bundle staged ahead of its document cannot be checked against roles the
//!   local document does not show yet; `identity-import-log` checks every
//!   held key, retired ones included, against the new log before publishing
//!   it.
//! - **The pair.** The signing and key-agreement keys, by role and kid
//!   against the document (VTI-KEY-081); for a raise staged ahead of its
//!   document, the held pair the current document lists.
//! - **Key-agreement keys are retired, not dropped.** The identity's
//!   previous key-agreement keys go into `retired` (retired material is for
//!   decryption only, so signing keys are not kept), under the kids the
//!   current document gives them, with an expiry: the generation they
//!   belonged to is reconciled in place at the next start, so no generation
//!   names them. The service loads them as decrypt-only keys until the
//!   expiry, then the identity sweep drops them.
//!   A new key may not reuse a retired key-agreement kid with other
//!   material.
//! - **Another identity's retired keys.** An import that does not continue
//!   the held identity (`--new-identity`, a bare pair) carries the retired
//!   key-agreement keys over, so a message in flight to the previous DID
//!   still decrypts. Each has an expiry, its own or its generation's: none
//!   outlives the grace period it was given.
//! - **Not keys of the identity.** The JWT signing key and the VTA
//!   credential are kept when the bundle is the held identity's — unless
//!   `--rotate-jwt-key` — and otherwise replaced (a fresh JWT key, no
//!   credential), as before.

use super::identity::{
    IdentityGeneration, identity_keys_from_bundle, kids_from_document, operating_keys_from_bundle,
    separates_keys_by_role, signing_secret_matches,
};
use super::identity_import_log::UpdateKeyMaterial;
use super::secret_store::{OperatingKey, OperatingKeys, RetiredKeys, SecretStore, ServerSecrets};
use super::store::Store;
use crate::server::revocation::{self, RevokedSet};

/// What the operator asked of an import.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ImportFlags {
    /// The JWT signing key to store (`--jwt-key`).
    pub jwt_key: Option<String>,
    /// Replace the held JWT signing key with a fresh one
    /// (`--rotate-jwt-key`).
    pub rotate_jwt_key: bool,
    /// The VTA credential to store (`--vta-credential`).
    pub vta_credential: Option<String>,
    /// The bundle is a new identity for this service (`--new-identity`).
    pub new_identity: bool,
    /// Replace held secrets that cannot be read (`--discard-unreadable`).
    pub discard_unreadable: bool,
    /// The identity's current DID document may be unreadable (`--offline`):
    /// only the revocations the service remembers are checked, with a
    /// warning. Without it, an import for a DID whose log this store does
    /// not host refuses when the document does not resolve.
    pub offline: bool,
}

/// What is known about the identity the bundle is imported into.
#[derive(Debug, Clone)]
pub struct ImportContext<'a> {
    /// The configured `server_did`, if any.
    pub server_did: Option<&'a str>,
    /// The identity's current DID document, when it resolves.
    pub document: Option<&'a serde_json::Value>,
    /// The update-key material of the identity's hosted log, or why it could
    /// not be read.
    pub hosted_log: Result<UpdateKeyMaterial, String>,
    /// The current Unix second.
    pub now: u64,
    /// How long keys this import retires are kept (`[identity]
    /// rotation_grace_period`).
    pub retain_secs: u64,
    /// The public keys the service has seen marked revoked
    /// ([`crate::server::revocation::remembered`]): never stored, held
    /// over or kept retired, though the document has since dropped them.
    /// The caller refuses the import when they cannot be read.
    pub revoked_seen: RevokedSet,
    /// The identity generations the store records ([`live_generations`]), or
    /// `None` when they cannot be read.
    pub generations: Option<Vec<IdentityGeneration>>,
}

/// The identity generations `store` records and still honours at `now`, for
/// `expire_carried`; `None` when they cannot be read.
pub async fn live_generations(store: &Store, now: u64) -> Option<Vec<IdentityGeneration>> {
    let ks = store.keyspace(super::store::KS_IDENTITY).ok()?;
    super::identity::load_generations(&ks, now).await.ok()
}

/// Give every entry of `retired` without an expiry one, for an import that
/// does not continue the held identity. Such an entry was filed by a rotation
/// and ends with the generation that names it, but the new identity need never
/// rotate, and only a rotation prunes an entry whose generation is gone. It
/// expires when its generation would, so a message in flight to the previous
/// DID still decrypts for the grace period it was given: no key is cut short.
/// One whose generation is over has had that time, and is loaded no more. When
/// that cannot be told, `grace_ends`.
fn expire_carried(
    retired: &mut [RetiredKeys],
    generations: Option<&[IdentityGeneration]>,
    now: u64,
    grace_ends: u64,
) {
    for entry in retired.iter_mut().filter(|r| r.expires_at.is_none()) {
        entry.expires_at = Some(match generations {
            None => grace_ends,
            Some(generations) => generations
                .iter()
                .filter(|g| g.ka_kid == entry.ka_kid)
                .map(|g| g.expires_at.unwrap_or(grace_ends))
                .max()
                .unwrap_or(now),
        });
    }
}

/// The secrets to store, and what to tell the operator about them.
pub struct ImportPlan {
    pub secrets: ServerSecrets,
    pub notes: Vec<String>,
}

/// The update-key material of the log `store` hosts for `did`, or why it
/// cannot be read.
pub async fn hosted_update_keys(store: &Store, did: &str) -> Result<UpdateKeyMaterial, String> {
    let mnemonic = super::identity::mnemonic_from_did(did)
        .ok_or_else(|| format!("{did} is not a did:webvh identifier this service hosts"))?;
    let bytes = store
        .keyspace(super::store::KS_DIDS)
        .map_err(|e| format!("the DID keyspace: {e}"))?
        .get_raw(crate::did_ops::content_log_key(&mnemonic))
        .await
        .map_err(|e| format!("the hosted DID log: {e}"))?
        .ok_or_else(|| "this store hosts no DID log for it".to_string())?;
    let log =
        String::from_utf8(bytes).map_err(|_| "the hosted DID log is not UTF-8".to_string())?;
    UpdateKeyMaterial::of_log(&log)
}

/// What [`install_bundle`] checks a bundle against, besides the store.
#[derive(Debug, Clone, Copy)]
pub struct InstallTarget<'a> {
    /// The identity's current DID document, when read.
    pub document: Option<&'a serde_json::Value>,
    /// The configured `server_did`, if any.
    pub server_did: Option<&'a str>,
    /// The current Unix second.
    pub now: u64,
    /// How long keys this import retires are kept.
    pub retain_secs: u64,
}

/// Install `bundle` over `existing` (the secrets held now): the context read
/// from `store` (the revocations it remembers and the hosted log's update
/// keys), the plan ([`plan_bundle_import`]:
/// whose keys, which keys, the revocation gate), then one write of the whole
/// blob. Returns the plan written, for its notes.
///
/// The one install path for a VTA secrets bundle: `import-secrets
/// --vta-bundle`, `import-sealed` and the runtime pull
/// ([`crate::server::key_pull`]) differ only in where the bundle and the
/// document come from. A caller that runs beside a live identity holds its
/// rotation lock across this ([`super::identity::ServiceIdentity::rotation_guard`]),
/// since the secret store has no compare-and-swap.
pub async fn install_bundle(
    store: &Store,
    secret_store: &dyn SecretStore,
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    target: InstallTarget<'_>,
    existing: Option<&ServerSecrets>,
    flags: &ImportFlags,
) -> Result<ImportPlan, String> {
    let plan = plan_install(
        store,
        bundle,
        target,
        existing,
        flags,
        &RevokedSet::default(),
    )
    .await?;
    secret_store
        .set(&plan.secrets)
        .await
        .map_err(|e| format!("the secret store could not be written: {e}"))?;
    Ok(plan)
}

/// [`install_bundle`] up to its write: every check, and the secrets to store.
/// Writes nothing, so a caller that must record something first (the runtime
/// pull's withdrawn keys) does so only for a bundle that can be installed.
///
/// `withdrawn` names keys refused besides those the service remembers: ones
/// the caller is about to remember.
pub async fn plan_install(
    store: &Store,
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    target: InstallTarget<'_>,
    existing: Option<&ServerSecrets>,
    flags: &ImportFlags,
    withdrawn: &RevokedSet,
) -> Result<ImportPlan, String> {
    // Everything known revoked for the bundle's identity: every revocation
    // the service remembers, what its hosted log and `document` state, and —
    // when the configured `server_did` names another DID — that one's too. A
    // remembered set that cannot be read, or a hosted log that does not
    // validate, refuses: an import could otherwise store a key revoked
    // before.
    let mut revoked_seen = RevokedSet::load_for_import(
        store,
        &bundle.did,
        target.document,
        target.server_did,
        flags.offline,
    )
    .await
    .map_err(|e| {
        format!(
            "the revoked keys this service has seen cannot be read ({e}). Nothing was \
             written: an import could otherwise store a key revoked before"
        )
    })?;
    revoked_seen.union(withdrawn);
    let ctx = ImportContext {
        server_did: target.server_did,
        document: target.document,
        hosted_log: hosted_update_keys(store, &bundle.did).await,
        now: target.now,
        retain_secs: target.retain_secs,
        revoked_seen,
        generations: live_generations(store, target.now).await,
    };
    plan_bundle_import(bundle, &ctx, existing, flags)
}

/// Whether `held` already holds every key `bundle` carries, under any kid:
/// a fetch that would install nothing new (the runtime pull's interval, or
/// a VTA that has not released the missing key yet). Compares key material
/// only, and uses none.
pub fn holds_every_key(
    held: &ServerSecrets,
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
) -> bool {
    let held_privates: Vec<&str> = [held.signing_key.as_str(), held.key_agreement_key.as_str()]
        .into_iter()
        .chain(held.operating_keys.iter().map(|k| k.private.as_str()))
        .collect();
    bundle
        .secrets
        .iter()
        .all(|e| held_privates.contains(&e.private_key_multibase.as_str()))
}

/// Plan the import of `bundle` over `existing` (the secrets held now).
pub fn plan_bundle_import(
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    ctx: &ImportContext<'_>,
    existing: Option<&ServerSecrets>,
    flags: &ImportFlags,
) -> Result<ImportPlan, String> {
    let mut notes = Vec::new();
    if let Some(server_did) = ctx.server_did
        && server_did != bundle.did
        && !flags.new_identity
    {
        return Err(format!(
            "the bundle is for {}, and this service's DID (server_did) is {server_did}. If the \
             service is taking that identity, set server_did to it and run again with \
             --new-identity",
            bundle.did
        ));
    }
    let same_identity = !flags.new_identity
        && ctx.server_did == Some(bundle.did.as_str())
        && existing.is_some_and(|held| holds_identity(&bundle.did, ctx.document, held, bundle));

    let operating_keys = operating_keys_from_bundle(bundle, ctx.document)?;
    refuse_update_keys(bundle, ctx, &operating_keys, &mut notes)?;

    let (signing, ka) = match identity_keys_from_bundle(bundle, ctx.document) {
        Ok(pair) => pair,
        Err(e) => match same_identity
            .then(|| staged_raise_pair(&bundle.did, ctx.document, existing))
            .flatten()
        {
            Some(pair) => {
                notes.push(format!(
                    "The bundle does not hold the keys {}'s current DID document lists ({e}).",
                    bundle.did
                ));
                notes.push(
                    "Keeping the current keys, and storing the bundle's beside them: publish the \
                     document that names them with `identity-import-log`."
                        .into(),
                );
                pair
            }
            None => return Err(e),
        },
    };
    for (what, key) in [("signing", &signing), ("key-agreement", &ka)] {
        affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(key, None)
            .map_err(|e| format!("invalid {what} key in the bundle: {e}"))?;
    }
    // What the current document and the hosted log mark revoked: never
    // stored, held over or kept retired.
    let mut revoked = RevokedSet::in_document(Some(&bundle.did), ctx.document);
    if let Ok(hosted) = &ctx.hosted_log {
        revoked.add(&hosted.revoked_keys);
    }
    revoked.union(&ctx.revoked_seen);
    refuse_revoked_bundle_keys(&revoked, &signing, &ka, &operating_keys)?;
    let publics = [&signing, &ka]
        .into_iter()
        .filter_map(|key| {
            affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(key, None).ok()
        })
        .chain(operating_keys.iter().filter_map(|k| k.to_secret().ok()))
        .filter_map(|secret| secret.get_public_keymultibase().ok());
    note_uncleared(&revoked, publics, &mut notes);

    let mut retired = existing.map(|e| e.retired.clone()).unwrap_or_default();
    // Retired material an import filed, whose expiry has passed: pruned by
    // this write (the service's sweep never writes the secret store).
    retired.retain(|r| r.expires_at.is_none_or(|at| at > ctx.now));
    if !same_identity {
        expire_carried(
            &mut retired,
            ctx.generations.as_deref(),
            ctx.now,
            ctx.now.saturating_add(ctx.retain_secs),
        );
    }
    refuse_retired_kid_reuse(&retired, &operating_keys)?;
    if same_identity && let Some(held) = existing {
        retire_replaced(
            &bundle.did,
            ctx.document,
            held,
            &ka,
            &operating_keys,
            &RevokedSet::from_keys(ctx.revoked_seen.halted()),
            ctx.now.saturating_add(ctx.retain_secs),
            &mut retired,
            &mut notes,
        );
    }

    let (jwt_signing_key, vta_credential) = non_identity_secrets(
        same_identity.then_some(existing).flatten(),
        flags,
        &mut notes,
    )?;
    let mut secrets = ServerSecrets {
        signing_key: signing,
        key_agreement_key: ka,
        jwt_signing_key,
        vta_credential,
        retired,
        operating_keys: operating_keys.into(),
    };
    // A revoked key never decrypts, grace period or not: not held over.
    let stripped = revocation::purge(&mut secrets, &revoked).stripped;
    if stripped > 0 {
        notes.push(format!(
            "{stripped} held key(s) the DID document marks revoked are dropped, not kept \
             for the grace period: a revoked key never decrypts."
        ));
    }
    Ok(ImportPlan { secrets, notes })
}

/// Tell the operator of each key in `publics` stored suspended: the DID's own
/// history revokes a key that cannot be read, and no entry publishes this one
/// yet. It must be held before the log naming it is published.
pub(crate) fn note_uncleared(
    revoked: &RevokedSet,
    publics: impl Iterator<Item = String>,
    notes: &mut Vec<String>,
) {
    let mut uncleared: Vec<String> = publics.filter(|p| revoked.is_uncleared_only(p)).collect();
    uncleared.dedup();
    if !uncleared.is_empty() {
        notes.push(format!(
            "Stored but suspended until the DID log's latest entry publishes them ({}): the \
             DID's own history revokes a key that cannot be read, so only keys that entry \
             publishes are used. Publish it with `identity-import-log`.",
            uncleared.join(", ")
        ));
    }
}

/// Refuse a bundle carrying a key the DID document or its hosted log marks
/// `revoked`: a revoked key is never used, so never stored to be. A key that
/// is only uncleared is stored, suspended ([`note_uncleared`]).
fn refuse_revoked_bundle_keys(
    revoked: &RevokedSet,
    signing: &str,
    ka: &str,
    operating_keys: &[OperatingKey],
) -> Result<(), String> {
    if revoked.is_empty() {
        return Ok(());
    }
    let refused = |what: &str, public: Option<String>| {
        if public.as_deref().is_some_and(|p| revoked.is_halted_only(p)) {
            format!(
                "the bundle carries {what}, which this service refused for good when it halted \
                 (its VTA context refused its keys); a refused key is never used"
            )
        } else if public.is_some_and(|p| revoked.is_suspended_only(&p)) {
            format!(
                "the bundle carries {what}, which is suspended: a DID document this service \
                 cannot verify marks it revoked. If that is false, correct the document and run \
                 `identity-lift-suspension` first"
            )
        } else {
            format!(
                "the bundle carries {what}, which the DID document marks revoked; a revoked key \
                 is never used"
            )
        }
    };
    let public_of = |secret: &affinidi_tdk::secrets_resolver::secrets::Secret| {
        secret.get_public_keymultibase().ok()
    };
    for (what, private) in [("the signing key", signing), ("the key-agreement key", ka)] {
        if revoked.contains_private(private) {
            let public =
                affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(private, None)
                    .ok()
                    .and_then(|s| public_of(&s));
            if public
                .as_deref()
                .is_some_and(|p| revoked.is_uncleared_only(p))
            {
                continue;
            }
            return Err(refused(what, public));
        }
    }
    for key in operating_keys {
        if let Ok(secret) = key.to_secret()
            && revoked.contains_secret(&secret)
            && !public_of(&secret).is_some_and(|p| revoked.is_uncleared_only(&p))
        {
            return Err(refused(&key.kid, public_of(&secret)));
        }
    }
    Ok(())
}

/// Whether `held` are provably keys of the identity `did`: either the
/// signing and key-agreement pair its current document lists, or a key the
/// bundle (issued for `did`) carries too. A kid alone proves nothing — it is
/// a label anyone can give a key — so keys tied to `did` by neither are
/// treated as another identity's.
fn holds_identity(
    did: &str,
    document: Option<&serde_json::Value>,
    held: &ServerSecrets,
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
) -> bool {
    staged_raise_pair(did, document, Some(held)).is_some()
        || bundle.secrets.iter().any(|e| {
            e.private_key_multibase == held.signing_key
                || e.private_key_multibase == held.key_agreement_key
                || held
                    .operating_keys
                    .iter()
                    .any(|k| k.private == e.private_key_multibase)
        })
}

/// Plan the import of a bare signing / key-agreement pair (`--signing-key`,
/// `--ka-key`): nothing ties it to the held identity, so the JWT key is
/// fresh unless given and the credential is the one given, as before.
///
/// A key in `revoked` (everything the service knows revoked) is refused, and
/// none is carried over from the retired set. The other retired keys are, each
/// with an expiry (`expire_carried`): `generations` is what
/// [`live_generations`] read, `now` the current Unix second and `retain_secs`
/// the rotation grace period.
#[allow(clippy::too_many_arguments)]
pub fn plan_pair_import(
    signing: String,
    ka: String,
    existing: Option<&ServerSecrets>,
    flags: &ImportFlags,
    revoked: &RevokedSet,
    generations: Option<&[IdentityGeneration]>,
    now: u64,
    retain_secs: u64,
) -> Result<ImportPlan, String> {
    let mut publics = Vec::new();
    for (what, key) in [("signing", &signing), ("key-agreement", &ka)] {
        let secret = affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(key, None)
            .map_err(|e| format!("invalid {what} key: {e}"))?;
        revocation::refuse_incoming_if_revoked(&format!("{what} key"), &secret, revoked)
            .map_err(|e| e.to_string())?;
        publics.extend(secret.get_public_keymultibase().ok());
    }
    let mut notes = Vec::new();
    note_uncleared(revoked, publics.into_iter(), &mut notes);
    let (jwt_signing_key, vta_credential) = non_identity_secrets(None, flags, &mut notes)?;
    let mut retired = existing.map(|e| e.retired.clone()).unwrap_or_default();
    retired.retain(|r| r.expires_at.is_none_or(|at| at > now));
    expire_carried(
        &mut retired,
        generations,
        now,
        now.saturating_add(retain_secs),
    );
    let mut secrets = ServerSecrets {
        signing_key: signing,
        key_agreement_key: ka,
        jwt_signing_key,
        vta_credential,
        retired,
        operating_keys: OperatingKeys::default(),
    };
    let stripped = revocation::purge(&mut secrets, revoked).stripped;
    if stripped > 0 {
        notes.push(format!(
            "{stripped} held key(s) the DID document marks revoked are dropped: a revoked key \
             never decrypts."
        ));
    }
    Ok(ImportPlan { secrets, notes })
}

/// VTI-VTA-033: no key of the bundle is one the identity's hosted log
/// commits to by a next-key hash or lists in `updateKeys`, at any level. At
/// level 1 the document's own signing key is the update key by design, and
/// is the one key `updateKeys` may name. At level 2 or 3 the hosted log must
/// have been read: without it the bundle cannot be checked, and is refused.
fn refuse_update_keys(
    bundle: &vta_sdk::did_secrets::DidSecretsBundle,
    ctx: &ImportContext<'_>,
    operating_keys: &[OperatingKey],
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let key_roles = ctx.document.is_some_and(separates_keys_by_role);
    let update = match &ctx.hosted_log {
        Ok(update) => update,
        Err(reason) if key_roles => {
            return Err(format!(
                "{}'s DID document separates keys by role, but its hosted DID log cannot be read \
                 ({reason}), so the bundle cannot be checked against the log's update keys \
                 (VTI-VTA-033). Nothing was stored. Run the import with the service stopped (its \
                 store is locked while it runs), on the node that hosts the DID",
                bundle.did
            ));
        }
        // Level 1, log unread: the document's roles were checked; the
        // update keys are checked again by `identity-import-log`.
        Err(reason) => {
            notes.push(format!(
                "Not checked against the hosted log's updateKeys / nextKeyHashes: it cannot be \
                 read ({reason}). `identity-import-log` checks the held keys against the new \
                 log before publishing it."
            ));
            return Ok(());
        }
    };
    let level1_signing = (!key_roles)
        .then(|| {
            ctx.document
                .and_then(|d| kids_from_document(&bundle.did, d))
        })
        .flatten()
        .and_then(|k| k.signing_public_multibase);
    for key in operating_keys {
        let Ok(public) = key
            .to_secret()
            .and_then(|s| s.get_public_keymultibase().map_err(|e| e.to_string()))
        else {
            continue;
        };
        let committed = update.commits_to(&public);
        let listed = update.lists(&public) && level1_signing.as_deref() != Some(public.as_str());
        if committed || listed {
            return Err(format!(
                "the secrets bundle carries {}, which {}'s DID log {}; update keys never leave \
                 the VTA (VTI-VTA-033). Nothing was stored",
                key.kid,
                bundle.did,
                if committed {
                    "commits to as its next update key (nextKeyHashes)"
                } else {
                    "authorises as an update key"
                }
            ));
        }
    }
    Ok(())
}

/// A new key-agreement key may not take a retired key-agreement key's kid
/// with other material: inbound decryption picks a key by kid, so two keys
/// under one kid would answer for each other.
fn refuse_retired_kid_reuse(
    retired: &[RetiredKeys],
    operating_keys: &[OperatingKey],
) -> Result<(), String> {
    for key in operating_keys.iter().filter(|k| k.is_key_agreement()) {
        for r in retired {
            let clash = (r.ka_kid == key.kid && r.key_agreement_key != key.private)
                || r.operating_keys
                    .iter()
                    .any(|o| o.is_key_agreement() && o.kid == key.kid && o.private != key.private);
            if clash {
                return Err(format!(
                    "the bundle's key {} reuses the kid of a retired key-agreement key with \
                     other key material; refusing it (a kid names one key)",
                    key.kid
                ));
            }
        }
    }
    Ok(())
}

/// File the held identity's key-agreement keys the import replaces into
/// `retired`, under the kids its current document gives them, until
/// `expires_at`. Retired material only ever decrypts, so signing keys are
/// not kept; nor is a key in `halted` (one a halt refused), which never
/// decrypts again and, retired, would be deleted when its grace period
/// expires — the import replacing it is what drops it.
#[allow(clippy::too_many_arguments)]
fn retire_replaced(
    did: &str,
    document: Option<&serde_json::Value>,
    held: &ServerSecrets,
    ka: &str,
    new_keys: &[OperatingKey],
    halted: &RevokedSet,
    expires_at: u64,
    retired: &mut Vec<RetiredKeys>,
    notes: &mut Vec<String>,
) {
    // The kids the held pair is published under: the current document's,
    // when it is the held pair the document lists; else the level-1 kids.
    let (signing_kid, ka_kid) = document
        .filter(|_| staged_raise_pair(did, document, Some(held)).is_some())
        .and_then(|d| kids_from_document(did, d))
        .map(|k| (k.signing_kid, k.ka_kid))
        .unwrap_or_else(|| (format!("{did}#key-0"), format!("{did}#key-1")));
    // A kid names one key: a held key whose kid the import gives to other
    // material is replaced, not kept beside it.
    let reused = |kid: &str| new_keys.iter().any(|n| n.kid == kid);
    let mut lost = held.operating_keys.clone();
    let mut replaced_in_place = 0;
    let mut signing_dropped = 0;
    let mut halted_dropped = 0;
    lost.retain(|k| {
        if new_keys
            .iter()
            .any(|n| n.kid == k.kid && n.private == k.private)
        {
            return false;
        }
        if !k.is_key_agreement() {
            signing_dropped += 1;
            return false;
        }
        if k.to_secret().is_ok_and(|s| halted.contains_secret(&s)) {
            halted_dropped += 1;
            return false;
        }
        if reused(&k.kid) {
            replaced_in_place += 1;
            return false;
        }
        true
    });
    let held_ka = held.key_agreement_key_for(&ka_kid).to_string();
    let ka_changed = held_ka != ka;
    let ka_halted = ka_changed && halted.contains_private(&held_ka);
    let ka_kept = ka_changed && !ka_halted && !reused(&ka_kid);
    if ka_halted {
        halted_dropped += 1;
    } else if ka_changed && !ka_kept {
        replaced_in_place += 1;
    }
    if halted_dropped > 0 {
        notes.push(format!(
            "{halted_dropped} replaced key-agreement key(s) a halt refused are not kept in the \
             retired set: a halted key never decrypts again."
        ));
    }
    if replaced_in_place > 0 {
        notes.push(format!(
            "{replaced_in_place} held key-agreement key(s) are replaced under the same kid and \
             not kept: a kid names one key. Re-key under new kids to keep them decrypting."
        ));
    }
    if signing_dropped > 0 {
        notes.push(format!(
            "{signing_dropped} replaced signing key(s) are not kept: retired keys only decrypt."
        ));
    }
    if lost.is_empty() && !ka_kept {
        return;
    }
    notes.push(format!(
        "Keeping the replaced key-agreement keys of {did} in the retired set (under {ka_kid}) \
         until the rotation grace period passes."
    ));
    match retired.iter_mut().find(|r| r.ka_kid == ka_kid) {
        Some(entry) => {
            if ka_kept && entry.key_agreement_key != held_ka {
                notes.push(format!(
                    "The retired set already holds another key under {ka_kid}; the replaced \
                     key is not kept beside it (a kid names one key)."
                ));
            }
            for key in lost.iter() {
                if !entry.operating_keys.iter().any(|o| o.kid == key.kid) {
                    entry.operating_keys.push(key.clone());
                }
            }
            entry.operating_keys.keep_unreadable_of(&lost);
            if let Some(at) = entry.expires_at.as_mut() {
                *at = (*at).max(expires_at);
            }
        }
        None => retired.push(RetiredKeys {
            key_agreement_key: if ka_kept { held_ka } else { String::new() },
            signing_key: String::new(),
            ka_kid,
            signing_kid,
            operating_keys: lost,
            expires_at: Some(expires_at),
        }),
    }
}

/// The JWT signing key and VTA credential to store. `held` is the held
/// secrets of the same identity, or `None` when the import is not the held
/// identity's (then a fresh JWT key and only a given credential).
fn non_identity_secrets(
    held: Option<&ServerSecrets>,
    flags: &ImportFlags,
    notes: &mut Vec<String>,
) -> Result<(String, Option<String>), String> {
    let jwt = match (&flags.jwt_key, held) {
        (Some(key), _) => {
            affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(key, None)
                .map_err(|e| format!("invalid JWT signing key: {e}"))?;
            key.clone()
        }
        (None, Some(held)) if !flags.rotate_jwt_key && !held.jwt_signing_key.is_empty() => {
            notes.push(
                "Keeping the existing JWT signing key (pass --rotate-jwt-key if it may be \
                 compromised, or --jwt-key to set one)."
                    .into(),
            );
            held.jwt_signing_key.clone()
        }
        (None, _) => {
            notes.push("Generated a JWT signing key (pass --jwt-key to supply one).".into());
            super::vta_setup::generate_ed25519_multibase()
        }
    };
    let credential = match (&flags.vta_credential, held) {
        (Some(given), _) => Some(given.clone()),
        (None, Some(held)) if held.vta_credential.is_some() => {
            notes.push(
                "Keeping the existing VTA credential (`import-secrets --vta-credential` replaces it)."
                    .into(),
            );
            held.vta_credential.clone()
        }
        (None, _) => None,
    };
    Ok((jwt, credential))
}

/// Put the pair the identity now uses (`signing`, `ka`) in the pair slots of
/// `secrets`, once a key held beside them has taken their place (a staged key
/// the DID document now lists). Left there, the replaced key-agreement key
/// would outlive the hold of its retired copy, and the replaced signing key
/// would stay for good. The replaced key-agreement key is taken out of the
/// operating keys too, and only when `retired` holds it, or `dropped` says it
/// is kept no longer; never one of `published`, the public keys the DID
/// document lists. Returns whether anything changed.
pub(crate) fn settle_pair(
    secrets: &mut ServerSecrets,
    signing: String,
    ka: String,
    published: &RevokedSet,
    dropped: bool,
) -> bool {
    use zeroize::Zeroize;
    let mut changed = false;
    if !signing.is_empty() && secrets.signing_key != signing {
        secrets.signing_key.zeroize();
        secrets.signing_key = signing;
        changed = true;
    }
    let filed = |old: &str| {
        secrets.retired.iter().any(|r| {
            r.key_agreement_key == old || r.operating_keys.iter().any(|k| k.private == old)
        })
    };
    if !ka.is_empty()
        && secrets.key_agreement_key != ka
        && !published.contains_private(&secrets.key_agreement_key)
        && (dropped || filed(&secrets.key_agreement_key))
    {
        let mut old = std::mem::replace(&mut secrets.key_agreement_key, ka);
        secrets.operating_keys.retain(|k| k.private != old);
        old.zeroize();
        changed = true;
    }
    changed
}

/// The signing and key-agreement keys already held, when they are the keys
/// `document` (the identity's current DID document) lists for `did`: what an
/// import keeps when a bundle carries only the keys of a later, not yet
/// published, version. `None` when nothing is held, the document is unknown,
/// or the held keys are not the document's — the bundle's refusal stands.
pub fn staged_raise_pair(
    did: &str,
    document: Option<&serde_json::Value>,
    existing: Option<&ServerSecrets>,
) -> Option<(String, String)> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let (document, held) = (document?, existing?);
    let doc = kids_from_document(did, document)?;
    let signing = held.signing_key_for(&doc.signing_kid);
    signing_secret_matches(
        signing,
        &doc.signing_kid,
        doc.signing_public_multibase.as_deref(),
    )
    .ok()?;
    let ka = held.key_agreement_key_for(&doc.ka_kid);
    let advertised = doc.ka_public_multibase.as_deref()?;
    let derived = Secret::from_multibase(ka, None)
        .and_then(|s| s.get_public_keymultibase())
        .ok()?;
    (derived == advertised).then(|| (signing.to_string(), ka.to_string()))
}

#[cfg(test)]
#[path = "key_import_tests.rs"]
mod tests;
