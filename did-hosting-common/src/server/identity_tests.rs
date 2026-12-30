//! Tests for [`super`].

// The tests that open a store are fjall-only (a fresh temp-dir store
// each); what only they use is unused on other backends.
#![cfg_attr(not(feature = "store-fjall"), allow(unused_imports, dead_code))]
use super::*;
use crate::server::config::StoreConfig;
use crate::server::revocation;
use crate::server::secret_store::OperatingKeyRole;
use std::sync::Mutex as StdMutex;

const DID: &str = "did:webvh:example:alpha";

#[cfg(feature = "store-fjall")]
async fn fjall_store() -> Store {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = StoreConfig {
        data_dir: dir.path().to_path_buf(),
        ..StoreConfig::default()
    };
    std::mem::forget(dir);
    Store::open(&cfg).await.expect("open fjall")
}

/// In-memory `SecretStore`. Mirrors the real backends' whole-blob `set`
/// semantics, which is what the retired-key handling has to survive.
/// A clone shares the same secrets, so a boxed copy's writes are seen.
#[derive(Clone)]
struct MockSecretStore(Arc<StdMutex<Option<ServerSecrets>>>);

impl MockSecretStore {
    fn new(secrets: ServerSecrets) -> Self {
        Self(Arc::new(StdMutex::new(Some(secrets))))
    }
    fn snapshot(&self) -> ServerSecrets {
        self.0.lock().unwrap().clone().expect("secrets present")
    }
}

impl SecretStore for MockSecretStore {
    fn get(
        &self,
    ) -> super::super::secret_store::BoxFuture<'_, Result<Option<ServerSecrets>, AppError>> {
        let v = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(v) })
    }
    fn set(
        &self,
        secrets: &ServerSecrets,
    ) -> super::super::secret_store::BoxFuture<'_, Result<(), AppError>> {
        *self.0.lock().unwrap() = Some(secrets.clone());
        Box::pin(async move { Ok(()) })
    }
    fn get_bootstrap_seed(
        &self,
    ) -> super::super::secret_store::BoxFuture<
        '_,
        Result<Option<crate::server::vta_setup::BootstrapSeed>, AppError>,
    > {
        Box::pin(async move { Ok(None) })
    }
    fn set_bootstrap_seed(
        &self,
        _seed: &[u8; 32],
        _suite: crate::server::vta_setup::SealedSuite,
    ) -> super::super::secret_store::BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
    fn clear_bootstrap_seed(
        &self,
    ) -> super::super::secret_store::BoxFuture<'_, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// A generation plus a freshly generated key pair for it.
fn keyed_generation(id: u64, tag: &str) -> (IdentityGeneration, Secret, Secret) {
    let signing_kid = format!("{DID}#z6Mk{tag}");
    let ka_kid = format!("{DID}#z6LS{tag}");
    let signing = Secret::generate_ed25519(Some(&signing_kid), None);
    let ka = Secret::generate_x25519(Some(&ka_kid), None).expect("x25519");

    let mut g = generation(id, &ka_kid);
    g.signing_kid = signing_kid;
    (g, signing, ka)
}

/// Build a `ServiceIdentity` directly, bypassing `load_identity` (which
/// would need a resolvable DID).
async fn identity_with(
    generations: Vec<IdentityGeneration>,
    secrets: Vec<Secret>,
) -> Arc<ServiceIdentity> {
    let did_resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("local DID cache");
    let (secrets_resolver, _handle) = ThreadedSecretsResolver::new(None).await;
    for s in &secrets {
        secrets_resolver.insert(s.clone()).await;
    }
    Arc::new(ServiceIdentity {
        own_messaging: Default::default(),
        proof_set_peers: Default::default(),
        own_posture: Default::default(),
        did: DID.to_string(),
        did_resolver,
        secrets_resolver: Arc::new(secrets_resolver),
        scid_floors: None,
        live: RwLock::new(LiveSet::plain(generations, secrets)),
        rotation: tokio::sync::Mutex::new(()),
        signing_suspended: std::sync::Mutex::new(None),
        signing_state: std::sync::atomic::AtomicU64::new(0),
        listener_built: std::sync::atomic::AtomicU64::new(0),
        ka_missing: std::sync::atomic::AtomicBool::new(false),
        ka_uncleared: std::sync::atomic::AtomicBool::new(false),
        coverage_gaps: std::sync::Mutex::new(Vec::new()),
        advertised: std::sync::Mutex::new(Vec::new()),
        messaging: std::sync::Mutex::new(Default::default()),
        kids_version: std::sync::atomic::AtomicU64::new(0),
        withdrawn: std::sync::atomic::AtomicBool::new(false),
        key_pull: std::sync::OnceLock::new(),
    })
}

fn server_secrets(signing: &Secret, ka: &Secret, retired: Vec<RetiredKeys>) -> ServerSecrets {
    ServerSecrets {
        signing_key: signing.get_private_keymultibase().unwrap(),
        key_agreement_key: ka.get_private_keymultibase().unwrap(),
        jwt_signing_key: Secret::generate_ed25519(None, None)
            .get_private_keymultibase()
            .unwrap(),
        vta_credential: None,
        retired,
        operating_keys: Default::default(),
    }
}

fn generation(id: u64, ka_kid: &str) -> IdentityGeneration {
    IdentityGeneration {
        id,
        did: "did:webvh:example:alpha".into(),
        signing_kid: "did:webvh:example:alpha#key-0".into(),
        ka_kid: ka_kid.into(),
        ka_public_multibase: None,
        signing_public_multibase: None,
        key_roles: false,
        doc_version: None,
        older_log_accepted: None,
        key_agreement_set: Vec::new(),
        pq_signing_set: Vec::new(),
        mediator_did: Some("did:web:mediator.example".into()),
        protocols: ProtocolSet {
            didcomm: true,
            tsp: false,
        },
        created_at: 100,
        retired_at: None,
        expires_at: None,
    }
}

#[test]
fn protocol_union_carries_a_retiring_transport() {
    // The case that motivated this: the service restarts TSP-only while a
    // DIDComm generation is still retiring. The listener must carry both.
    let current = ProtocolSet {
        didcomm: false,
        tsp: true,
    };
    let retiring = ProtocolSet {
        didcomm: true,
        tsp: false,
    };
    let union = current.union(retiring);
    assert!(
        union.didcomm,
        "retiring generation's DIDComm must be carried"
    );
    assert!(union.tsp, "current generation's TSP must be carried");
}

#[test]
fn identical_facts_do_not_read_as_a_rotation() {
    // The publish hook fires on every publish of our own DID. If a
    // no-op publish looked like a rotation we would churn generations.
    let a = generation(0, "did:webvh:example:alpha#z6LSold");
    let mut b = generation(7, "did:webvh:example:alpha#z6LSold");
    b.created_at = 999;
    b.retired_at = Some(1000);
    assert!(!a.differs_from(&b), "id and timestamps are not identity");
}

#[test]
fn new_key_material_under_the_same_kid_is_not_reported_as_unchanged() {
    // The silent-breakage case. Our own `build_did_document` uses fixed
    // `#key-0`/`#key-1` fragments, so a key rotation that reuses them changes
    // no kid at all. A diff on kids alone reports "unchanged" — and the
    // service keeps using the OLD private key while the document advertises
    // the NEW public one. Every peer with a fresh document is locked out, and
    // the log says everything is fine.
    let mut old = generation(0, "did:webvh:example:alpha#key-1");
    old.ka_public_multibase = Some("z6LSoldkey".into());

    let mut new = old.clone();
    new.ka_public_multibase = Some("z6LSnewkey".into());

    assert!(
        old.differs_from(&new),
        "new key material must register as a change even when the kid is identical"
    );
    assert!(old.is_same_kid_rotation(&new));
}

#[test]
fn a_same_kid_rotation_cannot_overlap_but_a_fresh_fragment_can() {
    // Why our tooling must emit a NEW fragment. The secrets resolver is keyed
    // by kid and inbound JWEs name their recipient by kid, so two keys cannot
    // both answer to `#key-1`. Rotating onto a fresh fragment is what makes a
    // grace window expressible at all.
    let mut old = generation(0, "did:webvh:example:alpha#key-1");
    old.ka_public_multibase = Some("z6LSoldkey".into());

    let mut same_kid = old.clone();
    same_kid.ka_public_multibase = Some("z6LSnewkey".into());
    assert!(
        same_kid.is_same_kid_rotation(&old),
        "same fragment + new key = no overlap possible"
    );

    let mut fresh_kid = generation(1, "did:webvh:example:alpha#z6LSnewkey");
    fresh_kid.ka_public_multibase = Some("z6LSnewkey".into());
    assert!(old.differs_from(&fresh_kid));
    assert!(
        !old.is_same_kid_rotation(&fresh_kid),
        "a fresh fragment can hold both keys at once — this is the overlapping path"
    );
}

#[test]
fn unknown_key_material_never_trips_the_diff() {
    // Generations persisted before the public key was recorded deserialise
    // with `None`, and a document may not expose `publicKeyMultibase` at all.
    // Unknown must read as "unknown", not "changed" — otherwise every such
    // deployment would spuriously rotate on its first reload after upgrading.
    let old = generation(0, "did:webvh:example:alpha#key-1"); // ka_public_multibase: None
    let mut new = old.clone();
    new.ka_public_multibase = Some("z6LSsomething".into());

    assert!(!old.key_material_differs_from(&new));
    assert!(
        !old.differs_from(&new),
        "unknown must not look like a rotation"
    );
}

#[test]
fn a_changed_key_agreement_kid_reads_as_a_rotation() {
    let a = generation(0, "did:webvh:example:alpha#z6LSold");
    let b = generation(0, "did:webvh:example:alpha#z6LSnew");
    assert!(a.differs_from(&b));
}

#[test]
fn a_changed_mediator_reads_as_a_rotation() {
    let a = generation(0, "did:webvh:example:alpha#z6LSold");
    let mut b = a.clone();
    b.mediator_did = Some("did:web:mediator2.example".into());
    assert!(a.differs_from(&b));
}

#[test]
fn liveness_follows_the_expiry() {
    let mut record = generation(0, "did:webvh:example:alpha#z6LSold");
    assert!(record.is_live(u64::MAX), "current generation never expires");

    record.expires_at = Some(500);
    assert!(record.is_live(499));
    assert!(!record.is_live(500), "expiry is exclusive");
    assert!(!record.is_live(501));
}

#[test]
fn the_mnemonic_gate_identifies_our_own_did() {
    // This gates the whole rotation trigger. Get it wrong and either every
    // publish re-resolves our document, or — worse — a publish of our own
    // DID never rotates and the service silently keeps the stale key.
    assert_eq!(
        mnemonic_from_did("did:webvh:QmSCID:example.com:alice").as_deref(),
        Some("alice")
    );

    // Nested paths come back slash-joined, matching the stored mnemonic.
    assert_eq!(
        mnemonic_from_did("did:webvh:QmSCID:example.com:team:alice").as_deref(),
        Some("team/alice")
    );

    // A `%3A`-encoded port is part of the host, not a path separator.
    assert_eq!(
        mnemonic_from_did("did:webvh:QmSCID:localhost%3A8080:alice").as_deref(),
        Some("alice")
    );

    // THE ROOT DID — the canonical shape for a service that owns its domain,
    // and the one this gate has to get right. `.well-known` is where the
    // document is *stored*, not part of the identifier. Returning `None` here
    // would make the gate reject every publish, and rotation would silently
    // never fire on the most common deployment there is.
    assert_eq!(
        mnemonic_from_did("did:webvh:QmSCID:did.example.com").as_deref(),
        Some(".well-known")
    );
    assert_eq!(
        mnemonic_from_did("did:webvh:QmSCID:localhost%3A8080").as_deref(),
        Some(".well-known"),
        "a root DID with a percent-encoded port is still a root DID"
    );

    // Other methods are not ours.
    assert_eq!(mnemonic_from_did("did:web:example.com:alice"), None);
    assert_eq!(mnemonic_from_did("did:key:z6Mk"), None);
    assert_eq!(mnemonic_from_did("did:webvh:QmSCID"), None, "no host");
}

#[test]
fn the_root_did_round_trips_between_identifier_and_storage_slot() {
    // `build_did_document` and `mnemonic_from_did` are inverses, and the root
    // DID is where they used to disagree: setup stored the document under
    // `.well-known` *and* baked `.well-known` into the identifier, producing
    // a DID no conforming resolver could round-trip.
    use crate::did::{DidDocumentOptions, build_did_document};

    let doc = build_did_document(
        "did.example.com",
        ".well-known",
        "z6MkPubKey",
        &DidDocumentOptions::default(),
    );
    let id = doc["id"].as_str().expect("id");

    assert_eq!(
        id, "did:webvh:{SCID}:did.example.com",
        "`.well-known` is a storage slot, not part of the identifier"
    );

    // ...and back again, to the slot the document is served from.
    let concrete = id.replace("{SCID}", "QmSCID");
    assert_eq!(mnemonic_from_did(&concrete).as_deref(), Some(".well-known"));
}

#[test]
fn generation_keys_sort_in_id_order() {
    // Raw prefix iteration is lexicographic, so the zero-padding is what
    // keeps generation 10 from sorting before generation 9.
    let mut keys = [gen_key(10), gen_key(9), gen_key(100)];
    keys.sort();
    assert_eq!(keys, [gen_key(9), gen_key(10), gen_key(100)]);
}

/// A withdrawal landing after the check and during the inserts takes the
/// keys out again: the check after the inserts is what catches it.
#[tokio::test]
async fn a_withdrawal_during_the_inserts_takes_the_keys_out_again() {
    let signing = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), None);
    let identity = ServiceIdentity::from_signing_secret(DID, signing.clone())
        .await
        .unwrap();
    identity.secrets_resolver.remove_secret(&signing.id).await;
    let key = Secret::generate_x25519(Some(&format!("{DID}#key-9")), None).unwrap();
    resolve_unless_withdrawn_then(
        &identity,
        std::slice::from_ref(&key),
        identity.withdraw("stopped".into()),
    )
    .await;
    assert!(identity.withdrawn());
    assert!(
        identity
            .secrets_resolver
            .get_secret(&key.id)
            .await
            .is_none()
    );

    // Without a withdrawal, the key stays.
    let other = ServiceIdentity::from_signing_secret(DID, signing)
        .await
        .unwrap();
    resolve_unless_withdrawn_then(&other, std::slice::from_ref(&key), async {}).await;
    assert!(other.secrets_resolver.get_secret(&key.id).await.is_some());
}

/// A retired generation whose key-agreement key a halt refused keeps its
/// record (a halted key is refused, never destroyed); one whose key is
/// revoked loses it; the current generation is never touched.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_halted_generation_is_not_purged_and_a_revoked_one_is() {
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");
    let ka = Secret::generate_x25519(None, Some(&[11u8; 32])).unwrap();
    let public = ka.get_public_keymultibase().unwrap();
    for id in [1, 2] {
        let mut record = generation(id, &format!("{DID}#ka-{id}"));
        record.ka_public_multibase = Some(public.clone());
        ks.insert(gen_key(id), &record).await.unwrap();
    }
    let mut halted = RevokedSet::default();
    halted.add_halted([public.as_str()]);
    assert_eq!(purge_revoked_generations(&ks, &halted, 2).await.unwrap(), 0);
    assert!(ks.get_raw(gen_key(1)).await.unwrap().is_some());
    assert_eq!(
        purge_revoked_generations(&ks, &RevokedSet::from_keys([public.as_str()]), 2)
            .await
            .unwrap(),
        1
    );
    assert!(ks.get_raw(gen_key(1)).await.unwrap().is_none());
    assert!(
        ks.get_raw(gen_key(2)).await.unwrap().is_some(),
        "the current generation stays"
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_saved_generation_survives_a_restart() {
    // The reason any of this is persisted. `config.toml` describes only the
    // current identity, so a generation's resolved kids have to come back
    // from the store or they are gone.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let original = generation(0, "did:webvh:example:alpha#z6LSresolved");
    save_current_generation(&store, &ks, &original)
        .await
        .expect("save");

    // Re-open the keyspace: stands in for a fresh boot reading the store.
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");
    let loaded = load_generations(&ks, 1_000).await.expect("load");

    assert_eq!(loaded, vec![original]);
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_retired_generation_stays_live_until_it_expires() {
    // The overlap window itself: a retired generation must keep coming back
    // from the store — and stay in the profile — right up to its expiry,
    // then vanish.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let current = generation(1, "did:webvh:example:alpha#z6LSnew");
    let mut retired = generation(0, "did:webvh:example:alpha#z6LSold");
    retired.retired_at = Some(500);
    retired.expires_at = Some(1_000);

    save_current_generation(&store, &ks, &current)
        .await
        .expect("save current");
    ks.insert(gen_key(retired.id), &retired)
        .await
        .expect("save retired");

    // Mid-window: both live, current first.
    let live = load_generations(&ks, 999).await.expect("load");
    assert_eq!(live.len(), 2, "retired generation must still be honoured");
    assert_eq!(live[0].id, 1, "current generation sorts first");
    assert_eq!(live[1].id, 0);

    // Past the window: the retired generation drops out and its key
    // material stops being loaded into the profile.
    let live = load_generations(&ks, 1_000).await.expect("load");
    assert_eq!(live, vec![current], "expired generation must be dropped");
}

// -----------------------------------------------------------------------
// Retirement, expiry, and the kill switch
// -----------------------------------------------------------------------

#[tokio::test]
async fn a_retired_generation_reads_its_key_material_from_the_retired_set() {
    // The restart path. After a rotation, `ServerSecrets.signing_key` /
    // `.key_agreement_key` hold the *new* keys — the outgoing generation's
    // only surviving copy is in `retired`, matched by ka_kid.
    let (new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, old_signing, old_ka) = keyed_generation(0, "old");
    old_gen.retired_at = Some(500);
    old_gen.expires_at = Some(4_100);

    let secrets = server_secrets(
        &new_signing,
        &new_ka,
        vec![RetiredKeys {
            ka_kid: old_gen.ka_kid.clone(),
            key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
            signing_kid: old_gen.signing_kid.clone(),
            signing_key: old_signing.get_private_keymultibase().unwrap(),
            operating_keys: Default::default(),
            expires_at: None,
        }],
    );

    let current = secrets_for(&new_gen, &secrets, &RevokedSet::default());
    assert_eq!(current.len(), 2);
    assert!(current.iter().any(|s| s.id == new_gen.ka_kid));

    let retired = secrets_for(&old_gen, &secrets, &RevokedSet::default());
    assert_eq!(
        retired.len(),
        1,
        "only the retired key-agreement key comes back: a retired key never signs"
    );
    assert!(
        !retired.iter().any(|s| s.id == old_gen.signing_kid),
        "a retired generation's signing key is never loaded"
    );
    let ka = retired
        .iter()
        .find(|s| s.id == old_gen.ka_kid)
        .expect("old ka secret");
    assert_eq!(
        ka.get_private_keymultibase().unwrap(),
        old_ka.get_private_keymultibase().unwrap(),
        "must be the *old* private key, not the new one"
    );
}

#[tokio::test]
async fn a_retired_generation_with_no_stored_key_yields_nothing() {
    // Its window cannot be honoured — better to carry no secret than to
    // tag the *new* private key with the old kid, which would decrypt
    // nothing and hide the problem.
    let (_new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, _, _) = keyed_generation(0, "old");
    old_gen.retired_at = Some(500);
    old_gen.expires_at = Some(4_100);

    let secrets = server_secrets(&new_signing, &new_ka, Vec::new());
    assert!(secrets_for(&old_gen, &secrets, &RevokedSet::default()).is_empty());
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_sweep_reaps_an_expired_generation_and_stops_honouring_its_key() {
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, old_signing, old_ka) = keyed_generation(0, "old");
    old_gen.retired_at = Some(1);
    old_gen.expires_at = Some(2); // long past

    let retired_entry = RetiredKeys {
        ka_kid: old_gen.ka_kid.clone(),
        key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
        signing_kid: old_gen.signing_kid.clone(),
        signing_key: old_signing.get_private_keymultibase().unwrap(),
        operating_keys: Default::default(),
        expires_at: None,
    };
    let secret_store =
        MockSecretStore::new(server_secrets(&new_signing, &new_ka, vec![retired_entry]));

    save_current_generation(&store, &ks, &new_gen)
        .await
        .expect("save current");
    ks.insert(gen_key(old_gen.id), &old_gen)
        .await
        .expect("save retired");

    let identity = identity_with(
        vec![new_gen.clone(), old_gen.clone()],
        vec![
            new_signing.clone(),
            new_ka.clone(),
            old_signing.clone(),
            old_ka.clone(),
        ],
    )
    .await;

    // Precondition: the old key is honoured right now.
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_gen.ka_kid)
            .await
            .is_some()
    );

    let reaped = run_sweep_once(&identity, &store).await;
    assert_eq!(reaped, 1);

    // The old key stops decrypting...
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_gen.ka_kid)
            .await
            .is_none(),
        "expired key must no longer be honoured"
    );
    // ...the current one still does.
    assert!(
        identity
            .secrets_resolver
            .get_secret(&new_gen.ka_kid)
            .await
            .is_some()
    );

    // And its record is gone, so a restart does not resurrect it. The secret
    // store is not written by the sweep: the entry goes with the next write
    // this service owns, and no generation loads it meanwhile.
    assert_eq!(identity.generations(), vec![new_gen]);
    assert_eq!(secret_store.snapshot().retired.len(), 1);
    assert!(
        load_generations(&ks, now_epoch())
            .await
            .unwrap()
            .iter()
            .all(|g| g.id != old_gen.id)
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn establishing_generation_zero_re_keys_the_placeholder() {
    // A service that hosts its own DID cannot resolve it at boot — it *is*
    // the thing that serves it — so `load_identity` comes up on guessed
    // `#key-0`/`#key-1` kids. Once HTTP is serving, the first real resolve
    // replaces that placeholder.
    //
    // Found by running a daemon: the placeholder's secrets must be dropped
    // from the resolver, not merely added alongside. A document whose kids
    // are *not* `#key-0`/`#key-1` would otherwise leave a fabricated kid
    // resolving to a real key, while the real kid also resolved — the sort of
    // thing that works right up until it doesn't.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (real, signing, ka) = keyed_generation(0, "real");
    let secret_store = MockSecretStore::new(server_secrets(&signing, &ka, Vec::new()));

    // The boot-time placeholder: right key material, guessed kids.
    let placeholder = IdentityGeneration {
        signing_kid: format!("{DID}#key-0"),
        ka_kid: format!("{DID}#key-1"),
        ..real.clone()
    };
    let placeholder_secrets = vec![
        Secret::from_multibase(
            &signing.get_private_keymultibase().unwrap(),
            Some(&placeholder.signing_kid),
        )
        .unwrap(),
        Secret::from_multibase(
            &ka.get_private_keymultibase().unwrap(),
            Some(&placeholder.ka_kid),
        )
        .unwrap(),
    ];
    let identity = identity_with(vec![placeholder.clone()], placeholder_secrets).await;

    establish_generation(
        &identity,
        &store,
        &ks,
        &real,
        &secret_store,
        &RevokedSet::default(),
    )
    .await
    .expect("establish");

    // The document's real kids now resolve...
    assert!(
        identity
            .secrets_resolver
            .get_secret(&real.ka_kid)
            .await
            .is_some(),
        "the document's key-agreement kid must resolve after establishing"
    );
    // ...and the guessed ones no longer do.
    assert!(
        identity
            .secrets_resolver
            .get_secret(&placeholder.ka_kid)
            .await
            .is_none(),
        "the guessed placeholder kid must be dropped, not left alongside"
    );

    // Generation 0 — established, not rotated: same id, nothing retired.
    let live = identity.generations();
    assert_eq!(live.len(), 1, "establishing must not retire anything");
    assert_eq!(live[0].id, 0);
    assert!(live[0].retired_at.is_none());
    assert_eq!(live[0].ka_kid, real.ka_kid);

    // And it is persisted, so the next boot skips the placeholder entirely.
    assert_eq!(
        load_generations(&ks, now_epoch()).await.unwrap(),
        vec![real]
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_sweep_drops_a_generation_deleted_out_of_band() {
    // What makes the *offline* kill switch actually work. The CLI runs in a
    // separate process, deletes the generation record and its key material
    // from disk, and cannot reach into this process's secrets resolver. If
    // the sweep only checked expiry timestamps, the running service would
    // keep decrypting with the copy in memory — the exact opposite of what
    // someone reaching for a kill switch wants. So the store is authoritative
    // about *which* generations are live, and the sweep reconciles.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, old_signing, old_ka) = keyed_generation(0, "old");
    // Deliberately still well inside its grace window.
    old_gen.retired_at = Some(now_epoch());
    old_gen.expires_at = Some(now_epoch() + 3_600);

    // Only the current generation is persisted — the retired one's record is
    // absent, as it would be after an offline `identity-retire-now`.
    save_current_generation(&store, &ks, &new_gen)
        .await
        .expect("save current");

    let identity = identity_with(
        vec![new_gen.clone(), old_gen.clone()],
        vec![new_signing, new_ka, old_signing, old_ka],
    )
    .await;

    assert_eq!(run_sweep_once(&identity, &store).await, 1);
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_gen.ka_kid)
            .await
            .is_none(),
        "a generation the store no longer vouches for must stop decrypting"
    );
    assert_eq!(identity.generations(), vec![new_gen]);
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_sweep_never_drops_the_current_generation() {
    // The reconciliation above must not be able to disarm the service. A
    // transient read miss on the current generation's record would otherwise
    // drop the key it is actively using and leave it unable to decrypt
    // anything at all.
    let store = fjall_store().await;
    let (current, signing, ka) = keyed_generation(1, "cur");

    // Nothing at all persisted — the harshest version of a read miss.
    let identity = identity_with(vec![current.clone()], vec![signing, ka]).await;

    assert_eq!(run_sweep_once(&identity, &store).await, 0);
    assert!(
        identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some(),
        "the current generation must survive an empty store"
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_sweep_leaves_a_generation_inside_its_window() {
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, old_signing, old_ka) = keyed_generation(0, "old");
    old_gen.retired_at = Some(now_epoch());
    old_gen.expires_at = Some(now_epoch() + 3_600); // an hour to run

    // Both records persisted — the state a real rotation leaves behind. The
    // sweep reconciles against the store, so a retired generation that is
    // genuinely still live has to be *in* it.
    save_current_generation(&store, &ks, &new_gen)
        .await
        .expect("save current");
    ks.insert(gen_key(old_gen.id), &old_gen)
        .await
        .expect("save retired");

    let identity = identity_with(
        vec![new_gen, old_gen.clone()],
        vec![new_signing, new_ka, old_signing, old_ka],
    )
    .await;

    assert_eq!(run_sweep_once(&identity, &store).await, 0);
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_gen.ka_kid)
            .await
            .is_some(),
        "a generation inside its window must keep decrypting"
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn retire_now_drops_the_key_immediately() {
    // The compromise response: stop honouring the old key at once, and
    // accept that anything still addressed to it fails.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (new_gen, new_signing, new_ka) = keyed_generation(1, "new");
    let (mut old_gen, old_signing, old_ka) = keyed_generation(0, "old");
    old_gen.retired_at = Some(now_epoch());
    old_gen.expires_at = Some(now_epoch() + 3_600);

    let secret_store = MockSecretStore::new(server_secrets(
        &new_signing,
        &new_ka,
        vec![RetiredKeys {
            ka_kid: old_gen.ka_kid.clone(),
            key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
            signing_kid: old_gen.signing_kid.clone(),
            signing_key: old_signing.get_private_keymultibase().unwrap(),
            operating_keys: Default::default(),
            expires_at: None,
        }],
    ));
    ks.insert(gen_key(old_gen.id), &old_gen).await.unwrap();

    let identity = identity_with(
        vec![new_gen, old_gen.clone()],
        vec![new_signing, new_ka, old_signing, old_ka],
    )
    .await;

    retire_generation_now(&identity, &store, &secret_store, old_gen.id)
        .await
        .expect("retire now");

    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_gen.ka_kid)
            .await
            .is_none(),
        "the compromised key must stop decrypting immediately"
    );
    assert!(secret_store.snapshot().retired.is_empty());
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn retire_now_refuses_to_expire_the_current_generation() {
    // Expiring the current generation would drop the key the service is
    // actively using — it would stop being able to decrypt anything at all.
    let store = fjall_store().await;
    let (current, signing, ka) = keyed_generation(1, "cur");
    let secret_store = MockSecretStore::new(server_secrets(&signing, &ka, Vec::new()));
    let identity = identity_with(vec![current.clone()], vec![signing, ka.clone()]).await;

    let err = retire_generation_now(&identity, &store, &secret_store, current.id)
        .await
        .expect_err("must refuse");
    assert!(
        format!("{err}").contains("current generation"),
        "unexpected error: {err}"
    );
    assert!(
        identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some(),
        "the current key must still be honoured after a refused retire"
    );
}

#[tokio::test]
async fn the_half_rotation_guard_rejects_a_key_the_document_does_not_advertise() {
    // The ordering mistake: the DID was published before the new key was
    // written to the secret store. `Secret::from_multibase(key, Some(kid))`
    // happily tags *any* private key with the new kid, so without comparing
    // derived public keys this guard would be vacuous and we would install a
    // generation that cannot decrypt its own inbound traffic.
    let advertised = Secret::generate_x25519(Some("did:x#ka"), None).expect("x25519");
    let unrelated = Secret::generate_x25519(Some("did:x#ka"), None).expect("x25519");
    let advertised_pk = advertised.get_public_keymultibase().unwrap();

    assert!(secret_matches_document(&advertised, Some(&advertised_pk)));
    assert!(
        !secret_matches_document(&unrelated, Some(&advertised_pk)),
        "a key that is not the private half of the advertised one must be rejected"
    );

    // A document that does not expose publicKeyMultibase cannot disprove
    // the pairing — proceed rather than refuse on something unreadable.
    assert!(secret_matches_document(&unrelated, None));
}

/// The grace period is read from the parsed config; a typo never reaches
/// here (it is refused at load — see
/// `config::tests::rotation_grace_period_is_parsed_at_load`).
#[test]
fn the_grace_period_is_read_from_the_parsed_config() {
    use crate::server::config::{GracePeriod, IdentityConfig};

    let cfg = IdentityConfig::default();
    assert_eq!(
        cfg.rotation_grace_secs(true),
        8 * 86_400,
        "a day and seven more"
    );

    let cfg = IdentityConfig {
        rotation_grace_period: GracePeriod::parse("30m").ok(),
        ..Default::default()
    };
    assert_eq!(cfg.rotation_grace_secs(true), 1800);

    let cfg = IdentityConfig {
        rotation_grace_period: GracePeriod::parse("0").ok(),
        ..Default::default()
    };
    assert_eq!(cfg.rotation_grace_secs(true), 0, "0 retires immediately");
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_current_generation_sorts_first_even_when_it_is_not_the_newest() {
    // `current()` indexes generations[0], and the listener's mediator and
    // the outbound path both read from it. A recovery that makes an older
    // generation current again must not leave a newer one in that slot.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let older = generation(3, "did:webvh:example:alpha#z6LSthree");
    let newer = generation(9, "did:webvh:example:alpha#z6LSnine");
    ks.insert(gen_key(newer.id), &newer).await.expect("save");

    save_current_generation(&store, &ks, &older)
        .await
        .expect("save current");

    let live = load_generations(&ks, 1_000).await.expect("load");
    assert_eq!(
        live[0].id, 3,
        "the *current* generation leads, not the newest"
    );
}

#[test]
fn kids_from_document_extracts_the_did_document_shape() {
    // The exact shape `build_did_document` emits: relationships are arrays
    // of bare kid strings, `publicKeyMultibase` a flat VM property.
    let did = "did:webvh:QmScid:host.example:node";
    let doc = serde_json::json!({
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#key-0"), "type": "Multikey", "publicKeyMultibase": "z6MkSign" },
            { "id": format!("{did}#key-1"), "type": "Multikey", "publicKeyMultibase": "z6LSAgree" },
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
    });

    let got = kids_from_document(did, &doc).expect("has relationships");
    assert_eq!(got.signing_kid, format!("{did}#key-0"));
    assert_eq!(got.ka_kid, format!("{did}#key-1"));
    assert_eq!(got.ka_public_multibase.as_deref(), Some("z6LSAgree"));
}

/// At key assurance level 2 the service signs with its `operational` key
/// (VTI-KEY-081) and receives on its `messaging` key, whichever entries its
/// relationships list first — never its `attestation` key, which the document
/// also lists under `authentication` here.
#[test]
fn kids_from_document_picks_the_operational_and_messaging_keys_at_level_2() {
    let did = "did:webvh:QmScid:host.example:node";
    let doc = serde_json::json!({
        "id": did,
        "verificationMethod": [
            { "id": "#attest", "type": "Multikey", "publicKeyMultibase": "z6MkAttest" },
            { "id": "#op", "type": "Multikey", "publicKeyMultibase": "z6MkOp" },
            { "id": "#auth", "type": "Multikey", "publicKeyMultibase": "z6MkAuth" },
            { "id": "#msg", "type": "Multikey", "publicKeyMultibase": "z6LSMsg" },
        ],
        "authentication": ["#attest", "#op", "#auth"],
        "assertionMethod": ["#attest"],
        "keyAgreement": ["#msg"],
        "keyRoles": {
            "operational": ["#op"],
            "attestation": ["#attest"],
            "messaging": ["#msg"],
            "authenticator": ["#auth"],
        },
        "keyAssurance": { "level": 2 },
    });
    let got = kids_from_document(did, &doc).expect("has relationships");
    assert_eq!(got.signing_kid, format!("{did}#op"));
    assert_eq!(got.ka_kid, format!("{did}#msg"));
    assert_eq!(got.ka_public_multibase.as_deref(), Some("z6LSMsg"));
    assert_eq!(got.signing_public_multibase.as_deref(), Some("z6MkOp"));
}

/// A key-role DID document, its operational / attestation / messaging keys,
/// and the bundle a VTA hands over for it, with the attestation key first.
fn role_separated_identity() -> (
    &'static str,
    serde_json::Value,
    vta_sdk::did_secrets::DidSecretsBundle,
    [Secret; 3],
) {
    use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
    use vta_sdk::keys::KeyType;
    let did = "did:webvh:QmScid:host.example:node";
    let attest = Secret::generate_ed25519(None, Some(&[1; 32]));
    let op = Secret::generate_ed25519(None, Some(&[2; 32]));
    let msg = Secret::generate_x25519(None, Some(&[3; 32])).expect("x25519");
    let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
    let doc = serde_json::json!({
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#attest"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&attest) },
            { "id": format!("{did}#op"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&op) },
            { "id": format!("{did}#msg"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": pk(&msg) },
        ],
        "authentication": [format!("{did}#op")],
        "assertionMethod": [format!("{did}#attest")],
        "keyAgreement": [format!("{did}#msg")],
        "keyRoles": {
            "operational": [format!("{did}#op")],
            "attestation": [format!("{did}#attest")],
            "messaging": [format!("{did}#msg")],
        },
        "keyAssurance": { "level": 2 },
    });
    let entry = |kid: &str, key_type, s: &Secret| SecretEntry {
        key_id: format!("{did}#{kid}"),
        key_type,
        private_key_multibase: s.get_private_keymultibase().unwrap(),
    };
    let bundle = DidSecretsBundle {
        did: did.to_string(),
        secrets: vec![
            entry("attest", KeyType::Ed25519, &attest),
            entry("msg", KeyType::X25519, &msg),
            entry("op", KeyType::Ed25519, &op),
        ],
    };
    (did, doc, bundle, [attest, op, msg])
}

/// SHOULD 4: a level-2 identity's bundle is imported by role and `key_id` —
/// the operational key, not the attestation key the bundle happens to list
/// first.
#[test]
fn a_level_2_bundle_imports_the_operational_key_as_the_signing_key() {
    let (_did, doc, bundle, [attest, op, msg]) = role_separated_identity();
    let (signing, ka) = identity_keys_from_bundle(&bundle, Some(&doc)).expect("imports");
    assert_eq!(signing, op.get_private_keymultibase().unwrap());
    assert_ne!(signing, attest.get_private_keymultibase().unwrap());
    assert_eq!(ka, msg.get_private_keymultibase().unwrap());
}

/// A bundle without the key the document lists for signing is refused, never
/// another key taken in its place.
#[test]
fn a_bundle_missing_the_operational_key_is_refused() {
    let (_did, doc, mut bundle, _) = role_separated_identity();
    bundle.secrets.retain(|e| !e.key_id.ends_with("#op"));
    let err = identity_keys_from_bundle(&bundle, Some(&doc)).expect_err("refused");
    assert!(err.contains("#op"), "{err}");
}

/// SHOULD 4: the stored signing key is held to the document's key for the
/// signing kid — the attestation key under the operational kid is refused.
#[test]
fn the_signing_key_must_be_the_key_the_document_lists_for_signing() {
    let (did, doc, _bundle, [attest, op, _msg]) = role_separated_identity();
    let resolved = kids_from_document(did, &doc).expect("kids");
    let advertised = resolved.signing_public_multibase.as_deref();
    assert!(
        signing_secret_matches(
            &op.get_private_keymultibase().unwrap(),
            &resolved.signing_kid,
            advertised
        )
        .is_ok()
    );
    let err = signing_secret_matches(
        &attest.get_private_keymultibase().unwrap(),
        &resolved.signing_kid,
        advertised,
    )
    .expect_err("the attestation key never signs as the operational key");
    assert!(err.contains("operational"), "{err}");
}

/// Key roles naming no operational key leave nothing to sign operational
/// material with: no kids, so the stored generation is kept, rather than the
/// attestation key being used.
#[test]
fn kids_from_document_refuses_key_roles_without_an_operational_key() {
    let did = "did:webvh:QmScid:host.example:node";
    let doc = serde_json::json!({
        "id": did,
        "verificationMethod": [
            { "id": "#attest", "type": "Multikey", "publicKeyMultibase": "z6MkAttest" },
        ],
        "authentication": ["#attest"],
        "keyRoles": { "attestation": ["#attest"] },
    });
    assert!(kids_from_document(did, &doc).is_none());
}

#[test]
fn kids_from_document_none_without_relationships() {
    // No auth/keyAgreement → None, so the caller falls back to the network.
    let doc = serde_json::json!({ "id": "did:webvh:Q:h:n", "service": [] });
    assert!(kids_from_document("did:webvh:Q:h:n", &doc).is_none());
}

#[test]
fn a_protocols_change_is_metadata_not_a_key_change() {
    // The signal the rotation fix branches on: a protocols change is a real
    // difference (a reload must act on it) but NOT a key change.
    let (mut a, _s, _k) = keyed_generation(1, "x");
    a.protocols = ProtocolSet {
        didcomm: true,
        tsp: false,
    };
    let mut b = a.clone();
    b.protocols = ProtocolSet {
        didcomm: true,
        tsp: true,
    };
    assert!(
        a.differs_from(&b),
        "a protocols change is a real difference"
    );
    assert_eq!(a.signing_kid, b.signing_kid);
    assert_eq!(a.ka_kid, b.ka_kid);
    assert!(
        !a.key_material_differs_from(&b),
        "no key material changed — so it must not retire/rotate"
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn metadata_update_keeps_retired_generation_and_its_key() {
    // The outage this prevents: a protocols/mediator change was treated as a
    // rotation, retiring a generation that shared the current `ka_kid`; when
    // its grace expired it deleted the key the service was still using. A
    // metadata update must leave the retired generation and every key intact.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (current, cur_signing, cur_ka) = keyed_generation(1, "cur");
    let (mut retired, ret_signing, ret_ka) = keyed_generation(0, "ret");
    retired.retired_at = Some(now_epoch());
    retired.expires_at = Some(now_epoch() + 3_600);

    let identity = identity_with(
        vec![current.clone(), retired.clone()],
        vec![cur_signing, cur_ka, ret_signing, ret_ka],
    )
    .await;
    save_current_generation(&store, &ks, &current)
        .await
        .expect("save current");

    // Enable TSP: same id, same kids and keys, only `protocols` change.
    let updated = IdentityGeneration {
        protocols: ProtocolSet {
            didcomm: true,
            tsp: true,
        },
        ..current.clone()
    };
    update_current_generation_in_place(&identity, &store, &ks, &updated)
        .await
        .expect("in-place update");

    let live = identity.generations();
    assert!(
        live.iter()
            .any(|g| g.id == retired.id && g.retired_at.is_some()),
        "the retired generation must survive — its premature retirement is the bug"
    );
    assert!(
        identity
            .secrets_resolver
            .get_secret(&retired.ka_kid)
            .await
            .is_some(),
        "the retired key must still decrypt"
    );
    let cur = live
        .iter()
        .find(|g| g.id == current.id)
        .expect("current present");
    assert!(cur.protocols.tsp, "protocols were updated");
    assert_eq!(
        cur.ka_kid, current.ka_kid,
        "the key-agreement kid is unchanged"
    );
    assert!(
        identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some(),
        "the current key is still usable"
    );
}

#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_sweep_never_strips_a_key_a_survivor_still_uses() {
    // Leftover damage from a pre-fix same-`ka_kid` rotation: a retired
    // generation shares the current generation's ka_kid. Expiring it would
    // delete the key the service is still using — the exact mechanism behind
    // the mediator-auth outage. The sweep must keep it and reap nothing.
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).expect("identity keyspace");

    let (current, signing, ka) = keyed_generation(1, "shared");
    let mut retired = current.clone();
    retired.id = 0;
    retired.retired_at = Some(1);
    retired.expires_at = Some(2); // long past its grace window

    save_current_generation(&store, &ks, &current)
        .await
        .expect("save current");
    ks.insert(gen_key(retired.id), &retired)
        .await
        .expect("save retired");

    let identity = identity_with(vec![current.clone(), retired.clone()], vec![signing, ka]).await;

    assert_eq!(
        run_sweep_once(&identity, &store).await,
        0,
        "must not expire a retired generation that shares the current key-agreement kid"
    );
    assert!(
        identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some(),
        "the key the current generation is using must survive the sweep"
    );
}

/// L7: an Ed25519 OKP `publicKeyJwk` reads as the same key as its multikey;
/// any other form is no key at all, and the signing check refuses it.
#[test]
fn a_signing_key_is_read_from_multibase_or_an_ed25519_jwk_and_nothing_else() {
    use base64::Engine;
    let secret = Secret::generate_ed25519(None, Some(&[21; 32]));
    let multikey = secret.get_public_keymultibase().unwrap();
    let raw = &multibase::decode(&multikey).unwrap().1[2..];
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let jwk_method = serde_json::json!({
        "id": "did:x#k", "type": "JsonWebKey2020",
        "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
    });
    assert_eq!(
        ed25519_multikey_of(&jwk_method).as_deref(),
        Some(multikey.as_str())
    );
    for other in [
        serde_json::json!({ "publicKeyJwk": { "kty": "OKP", "crv": "X25519", "x": x } }),
        serde_json::json!({ "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": x, "y": x } }),
        serde_json::json!({ "publicKeyBase58": "abc" }),
        serde_json::json!({}),
    ] {
        assert_eq!(ed25519_multikey_of(&other), None, "{other}");
    }
    let key = secret.get_private_keymultibase().unwrap();
    assert!(signing_secret_matches(&key, "did:x#k", Some(&multikey)).is_ok());
    let err = signing_secret_matches(&key, "did:x#k", None).expect_err("unreadable refuses");
    assert!(err.contains("cannot be checked"), "{err}");
}

/// L1: with no readable document, a generation that separates its keys by
/// role and recorded no key refuses; one with a recorded key is held to it;
/// only an unrecorded level-1 generation starts unchecked.
#[test]
fn an_unreadable_document_refuses_a_key_role_generation() {
    let signing = Secret::generate_ed25519(None, Some(&[22; 32]));
    let key = signing.get_private_keymultibase().unwrap();
    let mut g = generation(0, &format!("{DID}#key-1"));
    g.key_roles = true;
    let err = check_boot_signing_key(&key, &g, false).expect_err("refused");
    assert!(err.contains("separates its keys by role"), "{err}");

    let other = Secret::generate_ed25519(None, Some(&[23; 32]));
    g.signing_public_multibase = Some(other.get_public_keymultibase().unwrap());
    assert!(
        check_boot_signing_key(&key, &g, false).is_err(),
        "held to the record"
    );
    g.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
    assert!(check_boot_signing_key(&key, &g, false).is_ok());

    // Read from the document now but giving no readable key: refused.
    g.signing_public_multibase = None;
    g.key_roles = false;
    assert!(check_boot_signing_key(&key, &g, true).is_err());
    // An unrecorded level-1 generation with nothing to check against.
    assert!(check_boot_signing_key(&key, &g, false).is_ok());
}

/// L1 / L2 / S1: an `Unchanged` reload re-checks the key this service signs
/// with. A document that no longer lists it (another key under the kid, or
/// another signing kid — a raise to level 2 the secret store cannot follow)
/// suspends signing, and `identity_signing_secret` refuses; an older document
/// that lists the key again never resumes it, a newer one does.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unchanged_reload_rechecks_the_signing_key_and_suspends_an_unlisted_one() {
    let (current, signing, ka) = keyed_generation(0, "cur");
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    let mut current = current;
    current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
    save_current_generation(&store, &ks, &current)
        .await
        .unwrap();
    let identity = identity_with(vec![current.clone()], vec![signing.clone(), ka.clone()]).await;
    let secret_store = MockSecretStore::new(server_secrets(&signing, &ka, Vec::new()));
    let protocols = current.protocols;
    let mediator = current.mediator_did.clone();

    let doc_with = |signing_kid: &str, public: Option<String>, version: u64| ResolvedIdentityDoc {
        messaging: Default::default(),
        signing_kid: signing_kid.to_string(),
        ka_kid: current.ka_kid.clone(),
        ka_public_multibase: None,
        signing_public_multibase: public,
        separates_keys_by_role: false,
        version: Some(version),
        key_agreement_set: Vec::new(),
        pq_signing_set: Vec::new(),
        required: Vec::new(),
        posture: None,
        revoked: RevokedSet::default(),
    };
    let reload = async |doc: &ResolvedIdentityDoc| {
        let outcome = reload_against(
            &identity,
            &store,
            &secret_store,
            mediator.as_deref(),
            protocols,
            3600,
            doc,
        )
        .await
        .unwrap();
        settle_signing(&identity, doc, outcome).await
    };
    let own = current.signing_public_multibase.clone();

    // Listed: unchanged, signing; the version seen is recorded.
    assert_eq!(
        reload(&doc_with(&current.signing_kid, own.clone(), 1)).await,
        ReloadOutcome::Unchanged
    );
    assert!(identity.signing_suspension().is_none());
    assert_eq!(identity.current().doc_version, Some(1));

    // Version 2 puts another key under the kid: suspended.
    let stranger = Secret::generate_ed25519(None, Some(&[24; 32]));
    let swapped = doc_with(
        &current.signing_kid,
        Some(stranger.get_public_keymultibase().unwrap()),
        2,
    );
    assert_ne!(reload(&swapped).await, ReloadOutcome::Unchanged);
    assert!(identity.signing_suspension().is_some());
    let err = crate::server::trust_tasks::identity_signing_secret(&identity, DID)
        .expect_err("a retired key signs nothing");
    assert!(err.to_string().contains("suspended"), "{err}");
    // Nor does any messaging profile carry it (L-a).
    assert!(
        !identity
            .secrets()
            .iter()
            .any(|s| s.id == current.signing_kid),
        "the suspended key leaves the messaging secrets"
    );

    // S1: a lagging edge serves version 1 again, listing the key: stays
    // suspended.
    assert!(matches!(
        reload(&doc_with(&current.signing_kid, own.clone(), 1)).await,
        ReloadOutcome::Refused { .. }
    ));
    assert!(identity.signing_suspension().is_some());

    // A raise the secret store cannot follow: refused, still suspended.
    let raised = doc_with(
        &format!("{DID}#op"),
        Some(stranger.get_public_keymultibase().unwrap()),
        3,
    );
    assert!(matches!(
        reload(&raised).await,
        ReloadOutcome::Refused { .. }
    ));
    assert!(identity.signing_suspension().is_some());

    // Version 4 lists the key again: signing resumes.
    assert_eq!(
        reload(&doc_with(&current.signing_kid, own, 4)).await,
        ReloadOutcome::Unchanged
    );
    assert!(identity.signing_suspension().is_none());
    assert!(crate::server::trust_tasks::identity_signing_secret(&identity, DID).is_ok());
    assert!(
        identity
            .secrets()
            .iter()
            .any(|s| s.id == current.signing_kid)
    );
}

/// S1: a document older than the newest seen is ignored outright; one of
/// unknown version (resolved over the network) never resumes signing.
#[tokio::test]
async fn a_stale_or_unversioned_document_never_resumes_signing() {
    let (mut current, signing, ka) = keyed_generation(0, "cur");
    current.doc_version = Some(5);
    let identity = identity_with(vec![current.clone()], vec![signing, ka]).await;
    let level_1 = serde_json::json!({
        "id": DID,
        "authentication": [current.signing_kid],
        "keyAgreement": [current.ka_kid],
    });
    let refused = screen_document(&identity, &level_1, Some(4))
        .await
        .expect_err("stale");
    assert!(matches!(refused, ReloadOutcome::Refused { .. }));
    assert!(screen_document(&identity, &level_1, Some(5)).await.is_ok());

    identity.suspend_signing("test".into(), Some(5)).await;
    assert!(!identity.resume_signing(None).await, "unknown version");
    assert!(!identity.resume_signing(Some(4)).await, "older");
    assert!(identity.resume_signing(Some(5)).await, "as new");
}

/// L-a: a listener's profile copied the secrets when it was built, so every
/// change of suspension state — either way, whatever the reload's outcome —
/// calls for a rebuild. An outcome the caller already rebuilds for does not
/// claim it twice; of two concurrent reloads only one gets the claim; a
/// rebuild that fails gives it back, so the next reload retries.
#[tokio::test]
async fn every_suspend_or_resume_claims_one_listener_rebuild() {
    let (current, signing, ka) = keyed_generation(0, "cur");
    let identity = identity_with(vec![current], vec![signing, ka]).await;
    let refused = ReloadOutcome::Refused { reason: "x".into() };

    assert!(
        identity
            .claim_listener_rebuild(Some(&ReloadOutcome::Unchanged))
            .is_none()
    );

    identity.suspend_signing("test".into(), Some(2)).await;
    assert!(
        identity
            .claim_listener_rebuild(Some(&ReloadOutcome::Established { generation: 0 }))
            .is_none(),
        "the caller rebuilds for this outcome anyway"
    );
    let claim = identity
        .claim_listener_rebuild(None)
        .expect("on suspend, even on an error");
    assert!(
        identity.claim_listener_rebuild(Some(&refused)).is_none(),
        "a concurrent reload does not rebuild again"
    );
    // The rebuild failed: the next reload retries.
    identity.release_listener_claim(claim);
    let claim = identity
        .claim_listener_rebuild(Some(&refused))
        .expect("retried");
    drop(claim);
    identity.suspend_signing("again".into(), Some(3)).await;
    assert!(
        identity.claim_listener_rebuild(Some(&refused)).is_none(),
        "still suspended is no change"
    );

    assert!(identity.resume_signing(Some(3)).await);
    let _ = identity
        .claim_listener_rebuild(Some(&ReloadOutcome::Unchanged))
        .expect("on resume");
    identity.suspend_signing("once more".into(), Some(4)).await;
    let mark = identity.signing_state_mark();
    assert!(
        identity
            .claim_listener_rebuild(Some(&ReloadOutcome::Rotated {
                new_generation: 1,
                retired_generation: 0,
                expires_at: 0,
                listener_changed: true,
            }))
            .is_none()
    );
    // That outcome's own rebuild notes the mark: nothing is left to claim.
    identity.note_listener_built(mark);
    assert!(
        identity
            .claim_listener_rebuild(Some(&ReloadOutcome::Unchanged))
            .is_none()
    );
}

/// L-b: a document read positively but naming no key this service may sign
/// with (key roles, no operational key) suspends signing — not
/// "unresolvable". And a guessed `#key-0` that is only a verification method,
/// not an `authentication` key, gives nothing to check against.
#[tokio::test]
async fn a_key_role_document_without_an_operational_key_suspends() {
    let (current, signing, ka) = keyed_generation(0, "cur");
    let identity = identity_with(vec![current.clone()], vec![signing.clone(), ka]).await;
    let no_operational = serde_json::json!({
        "id": DID,
        "verificationMethod": [{ "id": format!("{DID}#attest"), "type": "Multikey",
                                 "publicKeyMultibase": "z6MkAttest" }],
        "authentication": [format!("{DID}#attest")],
        "assertionMethod": [format!("{DID}#attest")],
        "keyRoles": { "attestation": [format!("{DID}#attest")] },
        "keyAssurance": { "level": 2 },
    });
    let refused = screen_document(&identity, &no_operational, Some(3))
        .await
        .expect_err("suspends");
    assert!(matches!(refused, ReloadOutcome::Refused { .. }));
    assert!(identity.signing_suspension().is_some());

    let guessed = serde_json::json!({
        "id": DID,
        "verificationMethod": [{ "id": format!("{DID}#key-0"), "type": "Multikey",
                                 "publicKeyMultibase": signing.get_public_keymultibase().unwrap() }],
        "keyAgreement": [current.ka_kid],
    });
    let doc = kids_from_document(DID, &guessed).expect("key agreement only");
    assert_eq!(doc.signing_kid, format!("{DID}#key-0"));
    assert_eq!(
        doc.signing_public_multibase, None,
        "not an authentication key"
    );
}

/// L-d: a reload fills in a signing key the stored generation did not
/// record.
#[test]
fn a_newly_known_signing_key_reads_as_a_difference() {
    let a = generation(0, &format!("{DID}#key-1"));
    let mut b = a.clone();
    b.signing_public_multibase = Some("z6MkKnown".into());
    assert!(a.differs_from(&b));
    assert!(!b.differs_from(&a), "forgetting is not a change");
}

/// The version mark carries over only for the same DID: a DID change starts
/// it again.
#[test]
fn the_version_mark_is_kept_per_did() {
    let mut previous = generation(0, &format!("{DID}#key-1"));
    previous.doc_version = Some(7);

    assert_eq!(carried_doc_version(DID, Some(&previous), Some(9)), Some(9));
    assert_eq!(carried_doc_version(DID, Some(&previous), None), Some(7));
    assert_eq!(carried_doc_version(DID, None, Some(3)), Some(3));

    let other = "did:webvh:example:beta";
    assert_eq!(
        carried_doc_version(other, Some(&previous), Some(2)),
        Some(2),
        "another DID's mark is not inherited"
    );
    assert_eq!(carried_doc_version(other, Some(&previous), None), None);
}

/// A service's own did:webvh log at versions 1 and 2, and its DID.
async fn own_log_versions() -> (String, String, String) {
    let (did, v1, v2, _) = own_log_versions_signed().await;
    (did, v1, v2)
}

/// [`own_log_versions`], with the key the document lists for signing.
async fn own_log_versions_signed() -> (String, String, String, Secret) {
    use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
    let secret = Secret::generate_ed25519(None, None);
    let pk = secret.get_public_keymultibase().unwrap();
    let ka = Secret::generate_x25519(None, None)
        .unwrap()
        .get_public_keymultibase()
        .unwrap();
    let options = DidDocumentOptions {
        key_agreement_multibase: Some(&ka),
        ..DidDocumentOptions::default()
    };
    let doc = build_did_document("example.com", "svc", &pk, &options);
    let (_scid, v1) = create_log_entry(&doc, &secret).await.unwrap();
    let head = crate::server::own_did_entry::own_log_head(&v1, &secret).unwrap();
    let did = head.document["id"].as_str().unwrap().to_string();
    let mut next = head.document.clone();
    next["alsoKnownAs"] = serde_json::json!(["https://example.com/svc"]);
    let (v2, _) = crate::server::own_did_entry::append_own_document_entry(&v1, &secret, &next)
        .await
        .unwrap();
    (did, v1, v2, secret)
}

/// S1: at boot, a hosted log that cannot be read or does not validate never
/// falls back to the network, and a log older than the version recorded for
/// the same DID — which may list a key since retired — is not adopted. Both
/// refuse to start; the refusal names the override.
#[tokio::test]
async fn boot_refuses_an_unreadable_or_older_hosted_log() {
    let (did, v1, v2) = own_log_versions().await;
    let mut stored = generation(0, &format!("{did}#key-1"));
    stored.did = did.clone();
    stored.doc_version = Some(2);

    assert!(matches!(
        screen_boot_log(&did, &OwnLog::NotHosted, Some(&stored), &[]),
        Ok(None)
    ));
    let err = screen_boot_log(&did, &OwnLog::Unreadable("x".into()), Some(&stored), &[])
        .expect_err("unreadable");
    assert!(err.contains("cannot read"), "{err}");
    screen_boot_log(
        &did,
        &OwnLog::Hosted("not a log".into()),
        Some(&stored),
        &[],
    )
    .expect_err("does not validate");

    let err = screen_boot_log(&did, &OwnLog::Hosted(v1.clone()), Some(&stored), &[])
        .expect_err("older than the mark");
    assert!(err.contains("identity-accept-older-log"), "{err}");

    let doc = screen_boot_log(&did, &OwnLog::Hosted(v2), Some(&stored), &[])
        .unwrap()
        .unwrap();
    assert_eq!(doc.version, Some(2));

    let mut other = stored.clone();
    other.did = "did:webvh:example:beta".into();
    let doc = screen_boot_log(&did, &OwnLog::Hosted(v1), Some(&other), &[])
        .unwrap()
        .unwrap();
    assert_eq!(doc.version, Some(1), "another DID's mark does not apply");
}

/// S1: `identity-accept-older-log` resets the mark to an older local log,
/// deliberately, and only when the log is older.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_older_log_is_accepted_only_deliberately() {
    let (did, v1, _v2) = own_log_versions().await;
    let store = fjall_store().await;
    let ks = store.keyspace(super::super::store::KS_DIDS).unwrap();
    ks.insert_raw(
        crate::did_ops::content_log_key(&mnemonic_from_did(&did).unwrap()),
        v1.clone().into_bytes(),
    )
    .await
    .unwrap();
    let identity_ks = store.keyspace(KS_IDENTITY).unwrap();
    let mut stored = generation(0, &format!("{did}#key-1"));
    stored.did = did.clone();
    stored.doc_version = Some(2);
    save_current_generation(&store, &identity_ks, &stored)
        .await
        .unwrap();

    let own_log = read_own_log(&store, &did).await;
    screen_boot_log(&did, &own_log, Some(&stored), &[]).expect_err("refused before");

    assert_eq!(accept_older_local_log(&store, &did).await, Ok((2, 1)));
    let current = load_generations(&identity_ks, now_epoch()).await.unwrap();
    assert_eq!(current[0].doc_version, Some(1));
    assert!(
        screen_boot_log(&did, &own_log, current.first(), &[]).is_ok(),
        "accepted"
    );
    accept_older_local_log(&store, &did)
        .await
        .expect_err("not older now: nothing to accept");
}

/// L3: whether this store hosts the service's own log — readable or not —
/// is what keeps a network-resolved document from suspending or resuming.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hosted_log_however_unreadable_keeps_the_network_out_of_signing() {
    let store = fjall_store().await;
    assert!(!hosts_own_log(&store, DID).await);
    assert!(!hosts_own_log(&store, "did:key:z6Mk").await, "not hostable");

    let mnemonic = mnemonic_from_did(DID).unwrap();
    let ks = store.keyspace(super::super::store::KS_DIDS).unwrap();
    ks.insert_raw(
        crate::did_ops::content_log_key(&mnemonic),
        b"not a log".to_vec(),
    )
    .await
    .unwrap();
    assert!(hosts_own_log(&store, DID).await);
}

/// S1 (round 7): generations that cannot be read are never acted on or
/// persisted over — boot is refused, and the undecodable record stays as it
/// was, so the version mark it holds is not lost.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn boot_refuses_generations_it_cannot_read_and_leaves_them_untouched() {
    let (did, v1, _v2, signing) = own_log_versions_signed().await;
    let store = fjall_store().await;
    store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_log_key(&mnemonic_from_did(&did).unwrap()),
            v1.into_bytes(),
        )
        .await
        .unwrap();
    let identity_ks = store.keyspace(KS_IDENTITY).unwrap();
    identity_ks
        .insert_raw(gen_key(0), b"{not a generation".to_vec())
        .await
        .unwrap();
    identity_ks
        .insert(KEY_CURRENT.as_bytes().to_vec(), &0u64)
        .await
        .unwrap();
    let ka = Secret::generate_x25519(None, None).unwrap();
    let secrets = server_secrets(&signing, &ka, Vec::new());
    let protocols = ProtocolSet {
        didcomm: false,
        tsp: false,
    };

    assert!(
        load_identity(Some(&did), None, protocols, &secrets, &store)
            .await
            .is_none(),
        "refused"
    );
    assert_eq!(
        identity_ks.get_raw(gen_key(0)).await.unwrap().as_deref(),
        Some(&b"{not a generation"[..]),
        "left untouched"
    );
    assert!(
        load_generations_strict(&identity_ks, now_epoch())
            .await
            .is_err()
    );
}

/// L1 (round 7): an older-log acceptance is recorded on the generation, and
/// the next boot reports it once — durable even if the command's own alert
/// went nowhere.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_accepted_older_log_is_reported_by_the_next_boot() {
    let (did, v1, _v2, signing) = own_log_versions_signed().await;
    let store = fjall_store().await;
    store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_log_key(&mnemonic_from_did(&did).unwrap()),
            v1.into_bytes(),
        )
        .await
        .unwrap();
    let identity_ks = store.keyspace(KS_IDENTITY).unwrap();
    let mut stored = generation(0, &format!("{did}#key-1"));
    stored.did = did.clone();
    stored.signing_kid = format!("{did}#key-0");
    stored.doc_version = Some(2);
    save_current_generation(&store, &identity_ks, &stored)
        .await
        .unwrap();
    let ka = Secret::generate_x25519(None, None).unwrap();
    let secrets = server_secrets(&signing, &ka, Vec::new());
    let protocols = ProtocolSet {
        didcomm: false,
        tsp: false,
    };

    assert!(
        load_identity(Some(&did), None, protocols, &secrets, &store)
            .await
            .is_none()
    );
    accept_older_local_log(&store, &did).await.unwrap();
    let recorded = load_generations(&identity_ks, now_epoch()).await.unwrap()[0]
        .older_log_accepted
        .clone()
        .expect("recorded");
    assert_eq!(
        (
            recorded.from_version,
            recorded.to_version,
            recorded.reported
        ),
        (2, 1, false)
    );

    assert!(
        load_identity(Some(&did), None, protocols, &secrets, &store)
            .await
            .is_some()
    );
    let after = load_generations(&identity_ks, now_epoch()).await.unwrap()[0]
        .older_log_accepted
        .clone()
        .expect("kept as a record");
    assert!(after.reported, "reported once");
}

/// Round 8: `identity-rotate-keys` reads the generations strictly, before
/// anything is written. An undecodable record refuses the rotation and
/// leaves the record, the secret store and the DID log as they were; a
/// readable one rotates and records the appended version as the mark.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn rotate_keys_refuses_unreadable_generations_before_writing_anything() {
    use crate::server::identity_rotate::{RotateKeys, rotate_keys};
    let (did, v1, _v2, signing) = own_log_versions_signed().await;
    let store = fjall_store().await;
    let log_key = crate::did_ops::content_log_key(&mnemonic_from_did(&did).unwrap());
    let dids_ks = store.keyspace(super::super::store::KS_DIDS).unwrap();
    dids_ks
        .insert_raw(log_key.clone(), v1.clone().into_bytes())
        .await
        .unwrap();
    let identity_ks = store.keyspace(KS_IDENTITY).unwrap();
    identity_ks
        .insert_raw(gen_key(0), b"{not a generation".to_vec())
        .await
        .unwrap();
    identity_ks
        .insert(KEY_CURRENT.as_bytes().to_vec(), &0u64)
        .await
        .unwrap();
    let ka = Secret::generate_x25519(None, None).unwrap();
    let secret_store = MockSecretStore::new(server_secrets(&signing, &ka, Vec::new()));
    let before = secret_store.snapshot();

    let err = rotate_keys(
        &store,
        &secret_store,
        &did,
        RotateKeys::KeyAgreement,
        None,
        None,
        3600,
    )
    .await
    .err()
    .expect("refused");
    assert!(err.to_string().contains("cannot be read"), "{err}");
    assert_eq!(
        identity_ks.get_raw(gen_key(0)).await.unwrap().as_deref(),
        Some(&b"{not a generation"[..]),
        "the record is untouched"
    );
    let after = secret_store.snapshot();
    assert_eq!(
        after.key_agreement_key, before.key_agreement_key,
        "no orphaned secret"
    );
    assert!(after.retired.is_empty());
    assert_eq!(
        dids_ks.get_raw(log_key.clone()).await.unwrap(),
        Some(v1.clone().into_bytes()),
        "the log is untouched"
    );

    // A readable generation: the rotation goes through, and the version it
    // appends becomes the mark.
    let mut stored = generation(0, &format!("{did}#key-1"));
    stored.did = did.clone();
    stored.signing_kid = format!("{did}#key-0");
    stored.doc_version = Some(1);
    save_current_generation(&store, &identity_ks, &stored)
        .await
        .unwrap();
    let report = rotate_keys(
        &store,
        &secret_store,
        &did,
        RotateKeys::KeyAgreement,
        None,
        None,
        3600,
    )
    .await
    .expect("rotated");
    let current = load_generations(&identity_ks, now_epoch()).await.unwrap();
    assert_eq!(current[0].id, report.new_generation);
    assert_eq!(current[0].doc_version, Some(2));
    // The key-agreement set is the published document's, so the reload that
    // reads it back is not taken for a change of key set.
    assert_eq!(current[0].key_agreement_set.len(), 1);
    assert_eq!(current[0].key_agreement_set[0].kid, current[0].ka_kid);
    assert_eq!(
        current[0].key_agreement_set[0].public_multibase,
        current[0].ka_public_multibase
    );
}

// ---------------------------------------------------------------------------
// Role keys held, and `identity-import-log`
// ---------------------------------------------------------------------------

/// A level-1 own log, the keys it lists, and the keys a raise to level 2
/// gives the service: a hybrid operational pair (ML-DSA-65 listed first,
/// then Ed25519) and a hybrid messaging pair (X25519, ML-KEM-1024).
/// A did:webvh state's log, as `did.jsonl`.
fn to_jsonl(state: &didwebvh_rs::DIDWebVHState) -> String {
    state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

struct RaiseFixture {
    did: String,
    v1: String,
    /// The log signer (the level-1 update key).
    update: Secret,
    old_signing: Secret,
    old_ka: Secret,
    op_ed: Secret,
    op_pq: Secret,
    msg_x: Secret,
    msg_pq: Secret,
    /// The attestation key, which stays at the VTA: in the document only.
    attest: Secret,
    /// The update key the raise commits to (`nextKeyHashes`), which stays at
    /// the VTA.
    vta_update: Secret,
    /// For a head already under pre-rotation (did-host templates use
    /// `preRotationCount: 2`): the committed key the raise reveals and signs
    /// with, which also stays at the VTA. `None`: a head without
    /// pre-rotation, whose raise is signed by its active update key.
    revealed: Option<Secret>,
}

impl RaiseFixture {
    async fn new() -> Self {
        use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
        let update = Secret::generate_ed25519(None, None);
        let old_ka = Secret::generate_x25519(None, None).unwrap();
        let ka_pub = old_ka.get_public_keymultibase().unwrap();
        let options = DidDocumentOptions {
            key_agreement_multibase: Some(&ka_pub),
            ..DidDocumentOptions::default()
        };
        let doc = build_did_document(
            "example.com",
            "svc",
            &update.get_public_keymultibase().unwrap(),
            &options,
        );
        let (_scid, v1) = create_log_entry(&doc, &update).await.unwrap();
        let did = crate::server::own_did_entry::own_log_head(&v1, &update)
            .unwrap()
            .document["id"]
            .as_str()
            .unwrap()
            .to_string();
        Self {
            did,
            v1,
            old_signing: update.clone(),
            update,
            old_ka,
            op_ed: Secret::generate_ed25519(None, None),
            op_pq: Secret::generate_ml_dsa_65(None, None),
            msg_x: Secret::generate_x25519(None, None).unwrap(),
            msg_pq: Secret::generate_ml_kem_1024(None, None),
            attest: Secret::generate_ed25519(None, None),
            vta_update: Secret::generate_ed25519(None, None),
            revealed: None,
        }
    }

    /// A VTA-provisioned identity whose level-1 log is already under
    /// pre-rotation, as the did-host templates mint it: the genesis entry
    /// lists the VTA's update key and commits two more (`nextKeyHashes`), and
    /// the service's signing key `#key-0` is a key of its own.
    async fn pre_rotated() -> Self {
        use crate::did::{DidDocumentOptions, build_did_document};
        use didwebvh_rs::Multibase;
        let update = Secret::generate_ed25519(None, None);
        let revealed = Secret::generate_ed25519(None, None);
        let spare = Secret::generate_ed25519(None, None);
        let old_signing = Secret::generate_ed25519(None, None);
        let old_ka = Secret::generate_x25519(None, None).unwrap();
        let ka_pub = old_ka.get_public_keymultibase().unwrap();
        let doc = build_did_document(
            "example.com",
            "svc",
            &old_signing.get_public_keymultibase().unwrap(),
            &DidDocumentOptions {
                key_agreement_multibase: Some(&ka_pub),
                ..DidDocumentOptions::default()
            },
        );
        let hash = |s: &Secret| {
            Multibase::new(
                Secret::base58_hash_string(&s.get_public_keymultibase().unwrap()).unwrap(),
            )
        };
        let mut signer = update.clone();
        let pk = signer.get_public_keymultibase().unwrap();
        signer.id = format!("did:key:{pk}#{pk}");
        let mut state = didwebvh_rs::DIDWebVHState::default();
        state
            .create_log_entry(
                None,
                &doc,
                &didwebvh_rs::parameters::Parameters {
                    update_keys: Some(std::sync::Arc::new(vec![Multibase::new(pk)])),
                    next_key_hashes: Some(std::sync::Arc::new(vec![hash(&revealed), hash(&spare)])),
                    portable: Some(false),
                    ..Default::default()
                },
                &signer,
            )
            .await
            .unwrap();
        let v1 = to_jsonl(&state);
        let did = state.log_entries().last().unwrap().get_state()["id"]
            .as_str()
            .unwrap()
            .to_string();
        Self {
            did,
            v1,
            update,
            old_signing,
            old_ka,
            op_ed: Secret::generate_ed25519(None, None),
            op_pq: Secret::generate_ml_dsa_65(None, None),
            msg_x: Secret::generate_x25519(None, None).unwrap(),
            msg_pq: Secret::generate_ml_kem_1024(None, None),
            attest: Secret::generate_ed25519(None, None),
            vta_update: Secret::generate_ed25519(None, None),
            revealed: Some(revealed),
        }
    }

    /// The level-1 document.
    fn v1_doc(&self) -> serde_json::Value {
        use didwebvh_rs::log_entry::LogEntryMethods;
        crate::server::identity_rotate::load_validated_state(&self.v1)
            .unwrap()
            .log_entries()
            .last()
            .unwrap()
            .log_entry
            .get_state()
            .clone()
    }

    fn kid(&self, frag: &str) -> String {
        format!("{}#{frag}", self.did)
    }

    /// The level-2 document the raise publishes.
    fn level2_doc(&self) -> serde_json::Value {
        let did = &self.did;
        let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
        let vm = |frag: &str, s: &Secret| {
            serde_json::json!({ "id": self.kid(frag), "type": "Multikey",
                                "controller": did, "publicKeyMultibase": pk(s) })
        };
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [
                vm("op-pq", &self.op_pq), vm("op-ed", &self.op_ed),
                vm("msg-x", &self.msg_x), vm("msg-pq", &self.msg_pq),
                vm("attest", &self.attest),
            ],
            "authentication": [self.kid("op-pq"), self.kid("op-ed")],
            "assertionMethod": [self.kid("attest")],
            "keyAgreement": [self.kid("msg-x"), self.kid("msg-pq")],
            "keyRoles": {
                "attestation": [self.kid("attest")],
                "operational": [self.kid("op-pq"), self.kid("op-ed")],
                "messaging": [self.kid("msg-x"), self.kid("msg-pq")],
            },
            "keyAssurance": { "level": 2 },
        })
    }

    /// The level-1 log extended by the raise, signed with the level-1 update
    /// key and handing the log to the VTA's update key, as a raise does.
    async fn raised_log(&self) -> String {
        self.raise(&self.v1, &self.level2_doc()).await
    }

    /// Append `doc` to `log`, moving `updateKeys` to the VTA's key.
    async fn raise(&self, log: &str, doc: &serde_json::Value) -> String {
        self.raise_with(log, doc, true).await
    }

    /// Append `doc` to `log` as the VTA's raise entry does
    /// (`key_role_append.rs`, `Signing::Raise`): it always commits the next
    /// update key (`nextKeyHashes`). From a head without pre-rotation it is
    /// signed by the head's update key and restates no `updateKeys`; from a
    /// head under pre-rotation it reveals a committed key, lists it as its
    /// `updateKeys`, and is signed by it. `commit: false` leaves the
    /// commitment out: an entry whose inherited update key stays in force.
    async fn raise_with(&self, log: &str, doc: &serde_json::Value, commit: bool) -> String {
        use didwebvh_rs::Multibase;
        let mut state = crate::server::identity_rotate::load_validated_state(log).unwrap();
        let did_key = |s: &Secret| {
            let mut s = s.clone();
            let pk = s.get_public_keymultibase().unwrap();
            s.id = format!("did:key:{pk}#{pk}");
            s
        };
        let commitment = commit.then(|| {
            std::sync::Arc::new(vec![Multibase::new(
                Secret::base58_hash_string(&self.vta_update.get_public_keymultibase().unwrap())
                    .unwrap(),
            )])
        });
        let (signer, params) = match &self.revealed {
            None => (
                did_key(&self.update),
                didwebvh_rs::parameters::Parameters {
                    next_key_hashes: commitment,
                    ..Default::default()
                },
            ),
            Some(revealed) => (
                did_key(revealed),
                didwebvh_rs::parameters::Parameters {
                    update_keys: Some(std::sync::Arc::new(vec![Multibase::new(
                        revealed.get_public_keymultibase().unwrap(),
                    )])),
                    next_key_hashes: commitment,
                    ..Default::default()
                },
            ),
        };
        // versionTime strictly increases at one-second resolution.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        state
            .create_log_entry(None, doc, &params, &signer)
            .await
            .unwrap();
        to_jsonl(&state)
    }

    async fn append(&self, log: &str, doc: &serde_json::Value) -> String {
        crate::server::own_did_entry::append_own_document_entry(log, &self.update, doc)
            .await
            .unwrap()
            .0
    }

    /// The bundle the VTA releases for the raised identity.
    fn bundle(&self) -> vta_sdk::did_secrets::DidSecretsBundle {
        use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
        use vta_sdk::keys::KeyType;
        let entry = |frag: &str, key_type, s: &Secret| SecretEntry {
            key_id: self.kid(frag),
            key_type,
            private_key_multibase: s.get_private_keymultibase().unwrap(),
        };
        DidSecretsBundle {
            did: self.did.clone(),
            secrets: vec![
                entry("op-pq", KeyType::MlDsa65, &self.op_pq),
                entry("op-ed", KeyType::Ed25519, &self.op_ed),
                entry("msg-x", KeyType::X25519, &self.msg_x),
                entry("msg-pq", KeyType::MlKem1024, &self.msg_pq),
            ],
        }
    }

    /// The secret store before the raise: the level-1 keys only.
    fn level1_secrets(&self) -> ServerSecrets {
        server_secrets(&self.old_signing, &self.old_ka, Vec::new())
    }

    /// The secret store after `import-secrets --vta-bundle`, run while the
    /// hosted document is still the level-1 one: the legacy pair is what that
    /// document names, the raise's keys are held by kid.
    fn imported_secrets(&self) -> ServerSecrets {
        let mut secrets = self.level1_secrets();
        let v1_doc = resolve_identity_doc_from_log(&self.did, &self.v1).map(|_| self.v1_doc());
        secrets.operating_keys = operating_keys_from_bundle(&self.bundle(), v1_doc.as_ref())
            .expect("the bundle imports")
            .into();
        secrets
    }

    /// A store hosting `log` in the service's slot, with the record
    /// `bootstrap-did` writes beside it.
    #[cfg(feature = "store-fjall")]
    async fn hosted_store(&self, log: &str) -> Store {
        let store = fjall_store().await;
        self.host(&store, log).await;
        store
    }

    #[cfg(feature = "store-fjall")]
    async fn host(&self, store: &Store, log: &str) {
        let mnemonic = mnemonic_from_did(&self.did).unwrap();
        let ks = store.keyspace(super::super::store::KS_DIDS).unwrap();
        ks.insert_raw(
            crate::did_ops::content_log_key(&mnemonic),
            log.as_bytes().to_vec(),
        )
        .await
        .unwrap();
        let record: crate::did_ops::DidRecord = serde_json::from_value(serde_json::json!({
            "owner": "did:key:zOwner",
            "mnemonic": mnemonic,
            "created_at": 1,
            "updated_at": 1,
            "version_count": 1,
            "did_id": self.did,
            "content_size": log.len(),
            "disabled": false,
            "deleted_at": null,
            "method": "webvh",
            "domain": "example.com",
        }))
        .unwrap();
        ks.insert(crate::did_ops::did_key(&mnemonic), &record)
            .await
            .unwrap();
    }

    /// The store's content under `key` in the service's slot.
    #[cfg(feature = "store-fjall")]
    async fn held(&self, store: &Store, witness: bool) -> Option<String> {
        let mnemonic = mnemonic_from_did(&self.did).unwrap();
        let key = if witness {
            crate::did_ops::content_witness_key(&mnemonic)
        } else {
            crate::did_ops::content_log_key(&mnemonic)
        };
        store
            .keyspace(super::super::store::KS_DIDS)
            .unwrap()
            .get_raw(key)
            .await
            .unwrap()
            .map(|b| String::from_utf8(b).unwrap())
    }
}

/// A secret store written before `operating_keys` existed still loads, with
/// none; one written by this build round-trips every key; and a key a later
/// build adds a type for is skipped rather than failing the whole load.
#[tokio::test]
async fn old_secret_stores_load_and_role_keys_round_trip() {
    let fx = RaiseFixture::new().await;
    let legacy = serde_json::json!({
        "signing_key": fx.old_signing.get_private_keymultibase().unwrap(),
        "key_agreement_key": fx.old_ka.get_private_keymultibase().unwrap(),
        "jwt_signing_key": "zJwt",
        "retired": [{ "ka_kid": "a", "key_agreement_key": "b",
                      "signing_kid": "c", "signing_key": "d" }],
    });
    let loaded: ServerSecrets = serde_json::from_value(legacy).expect("an old store loads");
    assert!(loaded.operating_keys.is_empty());
    assert!(loaded.retired[0].operating_keys.is_empty());

    let secrets = fx.imported_secrets();
    assert_eq!(secrets.operating_keys.len(), 4, "every key of the bundle");
    let json = serde_json::to_value(&secrets).unwrap();
    let back: ServerSecrets = serde_json::from_value(json.clone()).unwrap();
    let kids = |s: &ServerSecrets| {
        s.operating_keys
            .iter()
            .map(|k| (k.kid.clone(), k.role, k.private.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(kids(&back), kids(&secrets));
    for key in &back.operating_keys {
        key.to_secret().expect("each key still decodes");
    }

    let mut unknown = json;
    unknown["operating_keys"].as_array_mut().unwrap().push(
        serde_json::json!({ "kid": "x#future", "role": "operational",
                                  "key_type": "slh-dsa-future", "private": "z" }),
    );
    let tolerant: ServerSecrets = serde_json::from_value(unknown).unwrap();
    assert_eq!(
        tolerant.operating_keys.len(),
        4,
        "the unknown key is not used"
    );
    assert_eq!(tolerant.operating_keys.unreadable_count(), 1);
    // … and is written back as it was, after the readable keys.
    let rewritten = serde_json::to_value(&tolerant).unwrap();
    let entries = rewritten["operating_keys"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[4]["kid"], "x#future");
    assert_eq!(entries[4]["key_type"], "slh-dsa-future");
    assert!(!format!("{tolerant:?}").contains("slh-dsa-future"));
    // A retired entry keeps its unreadable keys too.
    let mut retired_unknown = serde_json::to_value(&tolerant).unwrap();
    retired_unknown["retired"] = serde_json::json!([{
        "ka_kid": "a", "key_agreement_key": "b", "signing_kid": "c", "signing_key": "d",
        "operating_keys": [{ "kid": "y#future", "role": "messaging",
                             "key_type": "future-kem", "private": "z" }],
    }]);
    let back: ServerSecrets = serde_json::from_value(retired_unknown).unwrap();
    assert_eq!(back.retired[0].operating_keys.unreadable_count(), 1);
    let again = serde_json::to_value(&back).unwrap();
    assert_eq!(again["retired"][0]["operating_keys"][0]["kid"], "y#future");

    // Debug never prints private material.
    let debug = format!("{secrets:?}");
    for key in &secrets.operating_keys {
        assert!(!debug.contains(&key.private), "{debug}");
    }
}

/// Roles come from the document when it binds the key, and a bundle carrying
/// a key the document binds to `attestation` is refused: it never leaves the
/// VTA.
#[test]
fn a_bundle_key_bound_to_attestation_is_refused() {
    let (_did, doc, bundle, _) = role_separated_identity();
    let err = operating_keys_from_bundle(&bundle, Some(&doc)).expect_err("refused");
    assert!(err.contains("#attest"), "{err}");

    let mut held = bundle.clone();
    held.secrets.retain(|e| !e.key_id.ends_with("#attest"));
    let keys = operating_keys_from_bundle(&held, Some(&doc)).unwrap();
    let role = |frag: &str| {
        keys.iter()
            .find(|k| k.kid.ends_with(frag))
            .map(|k| k.role)
            .unwrap()
    };
    assert_eq!(role("#op"), OperatingKeyRole::Operational);
    assert_eq!(role("#msg"), OperatingKeyRole::Messaging);
}

/// A key-role document with an ML-DSA key listed first signs with its
/// Ed25519 operational key: Trust Task proofs stay `eddsa-jcs-2022`.
#[tokio::test]
async fn a_hybrid_operational_set_signs_with_its_ed25519_key() {
    let fx = RaiseFixture::new().await;
    let resolved = kids_from_document(&fx.did, &fx.level2_doc()).unwrap();
    assert_eq!(resolved.signing_kid, fx.kid("op-ed"));
    assert_eq!(resolved.ka_kid, fx.kid("msg-x"));
    assert_eq!(
        resolved.signing_public_multibase.as_deref(),
        Some(fx.op_ed.get_public_keymultibase().unwrap().as_str())
    );
    let (signing, ka) = identity_keys_from_bundle(&fx.bundle(), Some(&fx.level2_doc())).unwrap();
    assert_eq!(signing, fx.op_ed.get_private_keymultibase().unwrap());
    assert_eq!(ka, fx.msg_x.get_private_keymultibase().unwrap());
}

/// `secrets_for` loads every key-agreement key the generation holds — the
/// current one's ML-KEM key, and a retired one's extras — and the signing key
/// by the kid the document names.
#[tokio::test]
async fn secrets_for_returns_every_key_agreement_key() {
    let fx = RaiseFixture::new().await;
    let secrets = fx.imported_secrets();
    let mut current = generation(1, &fx.kid("msg-x"));
    current.did = fx.did.clone();
    current.signing_kid = fx.kid("op-ed");
    let loaded = secrets_for(&current, &secrets, &RevokedSet::default());
    let ids: Vec<&str> = loaded.iter().map(|s| s.id.as_str()).collect();
    for kid in ["op-ed", "msg-x", "msg-pq"] {
        assert!(ids.contains(&fx.kid(kid).as_str()), "{kid}: {ids:?}");
    }
    assert!(
        !ids.contains(&fx.kid("op-pq").as_str()),
        "an ML-DSA key is not a key-agreement key: {ids:?}"
    );
    let signer = loaded.iter().find(|s| s.id == fx.kid("op-ed")).unwrap();
    assert_eq!(
        signer.get_public_keymultibase().unwrap(),
        fx.op_ed.get_public_keymultibase().unwrap()
    );

    // Retired: its key-agreement key and every extra it carried, never a
    // signing key.
    let mut retired = current.clone();
    retired.retired_at = Some(1);
    retired.expires_at = Some(u64::MAX);
    let mut with_retired = fx.level1_secrets();
    with_retired.retired.push(RetiredKeys {
        ka_kid: fx.kid("msg-x"),
        key_agreement_key: fx.msg_x.get_private_keymultibase().unwrap(),
        signing_kid: fx.kid("op-ed"),
        signing_key: fx.op_ed.get_private_keymultibase().unwrap(),
        operating_keys: secrets.operating_keys.clone(),
        expires_at: None,
    });
    let ids: Vec<String> = secrets_for(&retired, &with_retired, &RevokedSet::default())
        .into_iter()
        .map(|s| s.id.clone())
        .collect();
    assert_eq!(ids, vec![fx.kid("msg-x"), fx.kid("msg-pq")]);
}

/// `identity-import-log` stores an extension of the held log whose keys the
/// secret store holds; the service then boots on the new document, signing
/// with its Ed25519 operational key and decrypting with every messaging key.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_accepts_an_extension_and_level_2_signing_works() {
    use crate::server::identity_import_log::import_own_log;
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let store = fx.hosted_store(&fx.v1).await;
    let secret_store = MockSecretStore::new(fx.imported_secrets());

    let imported = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect("an extension is imported");
    assert_eq!((imported.previous_version, imported.version), (1, 2));
    assert_eq!(imported.signing_kid, fx.kid("op-ed"));
    assert!(imported.key_roles);
    let held = store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .get_raw(crate::did_ops::content_log_key(
            &mnemonic_from_did(&fx.did).unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(String::from_utf8(held).unwrap(), raised);

    // Boot on it.
    let identity = load_identity(
        Some(&fx.did),
        None,
        ProtocolSet {
            didcomm: true,
            tsp: false,
        },
        &secret_store.snapshot(),
        &store,
    )
    .await
    .expect("boots");
    assert_eq!(identity.signing_suspension(), None);
    let current = identity.current();
    assert_eq!(current.signing_kid, fx.kid("op-ed"));
    assert!(current.key_roles);
    let signer = identity.secret(&fx.kid("op-ed")).expect("signs");
    assert_eq!(
        signer.get_public_keymultibase().unwrap(),
        fx.op_ed.get_public_keymultibase().unwrap()
    );
    assert!(identity.secret(&fx.kid("msg-pq")).is_some(), "ML-KEM held");

    // Importing the same log again: nothing newer.
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("not newer");
    assert!(matches!(
        err,
        crate::server::identity_import_log::ImportLogError::NotNewer {
            version: 2,
            held: 2
        }
    ));
}

/// `identity-import-log` refuses, writing nothing: a log no newer than the
/// one held, a fork of it, another DID's log, and a log naming an operational
/// key the secret store does not hold (whose refusal says to import the keys
/// first).
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_older_forked_foreign_and_unheld() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let secret_store = MockSecretStore::new(fx.imported_secrets());

    // Older: the store holds the raised log; the file is its first version.
    let store = fx.hosted_store(&raised).await;
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &fx.v1,
        None,
        Default::default(),
    )
    .await
    .expect_err("older");
    assert!(
        matches!(
            err,
            ImportLogError::NotNewer {
                version: 1,
                held: 2
            }
        ),
        "{err}"
    );

    // A fork: the store holds v1 → v2a; the file is v1 → v2b → v3b.
    let mut aka = crate::server::own_did_entry::own_log_head(&fx.v1, &fx.update)
        .unwrap()
        .document;
    aka["alsoKnownAs"] = serde_json::json!(["https://example.com/a"]);
    let v2a = fx.append(&fx.v1, &aka).await;
    aka["alsoKnownAs"] = serde_json::json!(["https://example.com/b"]);
    let v2b = fx.append(&fx.v1, &aka).await;
    let v3b = fx.append(&v2b, &fx.level2_doc()).await;
    let store = fx.hosted_store(&v2a).await;
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &v3b,
        None,
        Default::default(),
    )
    .await
    .expect_err("a fork");
    assert!(matches!(err, ImportLogError::Fork(_)), "{err}");

    // Another DID's log.
    let other = RaiseFixture::new().await;
    let other_log = other.raised_log().await;
    let store = fx.hosted_store(&fx.v1).await;
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &other_log,
        None,
        Default::default(),
    )
    .await
    .expect_err("another DID");
    assert!(matches!(err, ImportLogError::OtherDid { .. }), "{err}");

    // Keys not held: only the level-1 keys are in the secret store.
    let level1_only = MockSecretStore::new(fx.level1_secrets());
    let err = import_own_log(
        &store,
        &level1_only,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("operational key not held");
    match &err {
        ImportLogError::KeyNotHeld { kid, .. } => assert_eq!(kid, &fx.kid("op-ed")),
        other => panic!("{other}"),
    }
    let log_key = crate::did_ops::content_log_key(&mnemonic_from_did(&fx.did).unwrap());
    assert_eq!(
        store
            .keyspace(super::super::store::KS_DIDS)
            .unwrap()
            .get_raw(log_key)
            .await
            .unwrap(),
        Some(fx.v1.clone().into_bytes()),
        "nothing written"
    );

    // Nothing hosted: nothing to extend.
    let empty = fjall_store().await;
    let err = import_own_log(
        &empty,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("not hosted");
    assert!(matches!(err, ImportLogError::NotHosted(_)), "{err}");
}

/// A key-role provisioning bundle (online `role_keys`, offline
/// `TemplateBootstrapKeyRoles`) installs every key under its role; a key of
/// a role the bundle may not carry is refused.
#[tokio::test]
async fn role_key_material_installs_every_key() {
    use vta_sdk::keys::KeyType;
    use vta_sdk::sealed_transfer::template_bootstrap::{
        RoleKeyMaterial, RoleKeyPair, SealedPrivateKey,
    };
    let fx = RaiseFixture::new().await;
    let pair = |role: &str, frag: &str, key_type, s: &Secret| RoleKeyPair {
        role: role.into(),
        key_type,
        key_id: fx.kid(frag),
        public_key_multibase: s.get_public_keymultibase().unwrap(),
        private_key_multibase: SealedPrivateKey::new(s.get_private_keymultibase().unwrap()),
    };
    let mut material = RoleKeyMaterial {
        did: fx.did.clone(),
        assurance_level: 2,
        keys: vec![
            pair("operational", "op-ed", KeyType::Ed25519, &fx.op_ed),
            pair("operational", "op-pq", KeyType::MlDsa65, &fx.op_pq),
            pair("messaging", "msg-x", KeyType::X25519, &fx.msg_x),
            pair("messaging", "msg-pq", KeyType::MlKem1024, &fx.msg_pq),
        ],
    };
    let keys = operating_keys_from_role_keys(&material).expect("installs");
    let got: Vec<(String, OperatingKeyRole)> =
        keys.iter().map(|k| (k.kid.clone(), k.role)).collect();
    assert_eq!(
        got,
        vec![
            (fx.kid("op-ed"), OperatingKeyRole::Operational),
            (fx.kid("op-pq"), OperatingKeyRole::Operational),
            (fx.kid("msg-x"), OperatingKeyRole::Messaging),
            (fx.kid("msg-pq"), OperatingKeyRole::Messaging),
        ]
    );

    material
        .keys
        .push(pair("attestation", "attest", KeyType::Ed25519, &fx.attest));
    operating_keys_from_role_keys(&material).expect_err("an attestation key is refused");
}

/// The level-2 document with `edit` applied, as a log extending v1.
#[cfg(feature = "store-fjall")]
async fn raised_with(fx: &RaiseFixture, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut doc = fx.level2_doc();
    edit(&mut doc);
    fx.raise(&fx.v1, &doc).await
}

/// `identity-import-log` refuses a log no newer than the version mark the
/// service keeps (a generation's `doc_version`), even when the log held is
/// older than it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_a_log_below_the_version_mark() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let store = fx.hosted_store(&fx.v1).await;
    let mut current = generation(1, &fx.kid("key-1"));
    current.did = fx.did.clone();
    current.doc_version = Some(5);
    let identity_ks = store.keyspace(super::super::store::KS_IDENTITY).unwrap();
    save_current_generation(&store, &identity_ks, &current)
        .await
        .unwrap();
    let secret_store = MockSecretStore::new(fx.imported_secrets());
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("below the mark");
    assert!(
        matches!(
            err,
            ImportLogError::NotNewer {
                version: 2,
                held: 5
            }
        ),
        "{err}"
    );
    assert_eq!(
        fx.held(&store, false).await.as_deref(),
        Some(fx.v1.as_str())
    );
}

/// A log whose proof does not verify, and a witnessed log given without its
/// witness proofs, are refused as invalid; nothing is written.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_a_tampered_or_unwitnessed_log() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    use didwebvh_rs::DIDWebVHState;
    use didwebvh_rs::parameters::Parameters;
    use didwebvh_rs::witness::{Witness, Witnesses};
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let store = fx.hosted_store(&fx.v1).await;
    let secret_store = MockSecretStore::new(fx.imported_secrets());

    // A tampered proof on the new entry.
    let mut lines: Vec<String> = raised.lines().map(str::to_string).collect();
    let mut last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    let proof = last["proof"][0]["proofValue"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = proof.chars().collect();
    let i = chars.len() / 2;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    last["proof"][0]["proofValue"] = serde_json::Value::String(chars.into_iter().collect());
    *lines.last_mut().unwrap() = serde_json::to_string(&last).unwrap();
    let tampered = lines.join("\n");
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &tampered,
        None,
        Default::default(),
    )
    .await
    .expect_err("tampered");
    assert!(matches!(err, ImportLogError::Invalid(_)), "{err}");

    // A log naming a witness, without its proofs.
    let mut signer = Secret::generate_ed25519(None, None);
    let pk = signer.get_public_keymultibase().unwrap();
    signer.id = format!("did:key:{pk}#{pk}");
    let mut witness = Secret::generate_ed25519(None, None);
    let wpk = witness.get_public_keymultibase().unwrap();
    witness.id = format!("did:key:{wpk}#{wpk}");
    let params = Parameters {
        update_keys: Some(std::sync::Arc::new(vec![didwebvh_rs::Multibase::new(
            pk.clone(),
        )])),
        portable: Some(false),
        witness: Some(std::sync::Arc::new(Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: didwebvh_rs::Multibase::new(format!("did:key:{wpk}")),
            }],
        })),
        ..Default::default()
    };
    let doc = serde_json::json!({
        "id": "did:webvh:{SCID}:example.com:svc",
        "@context": ["https://www.w3.org/ns/did/v1"],
    });
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(None, &doc, &params, &signer)
        .await
        .unwrap();
    let witnessed = state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let err = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &witnessed,
        None,
        Default::default(),
    )
    .await
    .expect_err("unwitnessed");
    match &err {
        ImportLogError::Invalid(reason) => {
            assert!(reason.to_lowercase().contains("witness"), "{reason}")
        }
        other => panic!("{other}"),
    }
    assert_eq!(
        fx.held(&store, false).await.as_deref(),
        Some(fx.v1.as_str())
    );
}

/// Every key the new document names for messaging — the key-agreement key
/// and its ML-KEM sibling — must be held, and the document must give the
/// key-agreement key's public key so the held one can be checked.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_an_unheld_or_unchecked_messaging_key() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;

    // The ML-KEM key is not held.
    let store = fx.hosted_store(&fx.v1).await;
    let mut secrets = fx.imported_secrets();
    secrets
        .operating_keys
        .retain(|k| !k.kid.ends_with("#msg-pq"));
    let err = import_own_log(
        &store,
        &MockSecretStore::new(secrets),
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("ML-KEM not held");
    match &err {
        ImportLogError::KeyNotHeld { kid, purpose, .. } => {
            assert_eq!(kid, &fx.kid("msg-pq"));
            assert_eq!(*purpose, "messaging");
        }
        other => panic!("{other}"),
    }

    // The document gives no public key for the key-agreement key.
    let no_public = raised_with(&fx, |doc| {
        let vms = doc["verificationMethod"].as_array_mut().unwrap();
        for vm in vms.iter_mut() {
            if vm["id"].as_str().unwrap().ends_with("#msg-x") {
                vm.as_object_mut().unwrap().remove("publicKeyMultibase");
            }
        }
    })
    .await;
    let store = fx.hosted_store(&fx.v1).await;
    let err = import_own_log(
        &store,
        &MockSecretStore::new(fx.imported_secrets()),
        &fx.did,
        &no_public,
        None,
        Default::default(),
    )
    .await
    .expect_err("no public key");
    assert!(matches!(&err, ImportLogError::KeyNotHeld { .. }), "{err}");
    assert_eq!(
        fx.held(&store, false).await.as_deref(),
        Some(fx.v1.as_str())
    );
}

/// VTI-KEY-114: a held key the new log makes an attestation key, or an
/// update key, refuses the import.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_holding_an_attestation_or_update_key() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    use crate::server::secret_store::OperatingKey;
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let extra = |kid: &str, s: &Secret| OperatingKey {
        kid: fx.kid(kid),
        role: OperatingKeyRole::Operational,
        key_type: vta_sdk::keys::KeyType::Ed25519,
        private: s.get_private_keymultibase().unwrap(),
    };

    for (kid, key, what) in [
        ("held-attest", &fx.attest, "attestation"),
        ("held-update", &fx.vta_update, "update"),
    ] {
        let store = fx.hosted_store(&fx.v1).await;
        let mut secrets = fx.imported_secrets();
        secrets.operating_keys.push(extra(kid, key));
        let err = import_own_log(
            &store,
            &MockSecretStore::new(secrets),
            &fx.did,
            &raised,
            None,
            Default::default(),
        )
        .await
        .expect_err(what);
        match &err {
            ImportLogError::HoldsVtaKey { kid: held, what: w } => {
                assert_eq!(held, &fx.kid(kid));
                assert!(w.contains(what), "{w}");
            }
            other => panic!("{what}: {other}"),
        }
    }

    // Hidden where a lookup by kid would not find it: in the retired set, or
    // as the legacy key behind a same-kid operating key.
    let store = fx.hosted_store(&fx.v1).await;
    let mut secrets = fx.imported_secrets();
    secrets.retired.push(RetiredKeys {
        ka_kid: fx.kid("old"),
        key_agreement_key: fx.old_ka.get_private_keymultibase().unwrap(),
        signing_kid: fx.kid("old-sig"),
        signing_key: String::new(),
        operating_keys: vec![extra("retired-attest", &fx.attest)].into(),
        expires_at: Some(1),
    });
    let err = import_own_log(
        &store,
        &MockSecretStore::new(secrets),
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("a retired attestation key");
    assert!(
        matches!(&err, ImportLogError::HoldsVtaKey { what, .. } if what.contains("attestation")),
        "{err}"
    );
    let store = fx.hosted_store(&fx.v1).await;
    let mut secrets = fx.imported_secrets();
    secrets.signing_key = fx.vta_update.get_private_keymultibase().unwrap();
    let err = import_own_log(
        &store,
        &MockSecretStore::new(secrets),
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("a legacy update key");
    assert!(
        matches!(&err, ImportLogError::HoldsVtaKey { what, .. } if what.contains("update")),
        "{err}"
    );
}

/// Retired material is dropped once its own expiry passes, or — without
/// one — once no generation names its kid; a named entry always stays.
#[test]
fn expired_import_retired_keys_are_dropped() {
    let entry = |ka_kid: &str, expires_at| RetiredKeys {
        ka_kid: ka_kid.into(),
        key_agreement_key: "z".into(),
        signing_kid: String::new(),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at,
    };
    let mut retired = vec![
        entry("expired", Some(10)),
        entry("pending", Some(100)),
        entry("generation's", None),
        entry("named", Some(10)),
    ];
    let live = vec![generation(1, "named")];
    assert_eq!(drop_expired_retired(&mut retired, &live, 50), 2);
    let kids: Vec<&str> = retired.iter().map(|r| r.ka_kid.as_str()).collect();
    assert_eq!(kids, vec!["pending", "named"]);
}

/// The import removes witness proofs of the old log when the new one has
/// none, and records the sync for the control plane when asked.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_clears_stale_proofs_and_queues_the_sync() {
    use crate::server::identity_import_log::{
        ImportTargets, OWN_LOG_SYNC_PENDING_KEY, import_own_log,
    };
    let fx = RaiseFixture::new().await;
    let raised = fx.raised_log().await;
    let store = fx.hosted_store(&fx.v1).await;
    let mnemonic = mnemonic_from_did(&fx.did).unwrap();
    store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_witness_key(&mnemonic),
            b"[]".to_vec(),
        )
        .await
        .unwrap();
    let secret_store = MockSecretStore::new(fx.imported_secrets());
    let imported = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &raised,
        None,
        ImportTargets {
            history: None,
            queue_sync: true,
        },
    )
    .await
    .unwrap();
    assert!(imported.sync_queued);
    assert_eq!(fx.held(&store, true).await, None, "stale proofs removed");
    let pending = store
        .keyspace(super::super::store::KS_IDENTITY)
        .unwrap()
        .get_raw(OWN_LOG_SYNC_PENDING_KEY)
        .await
        .unwrap();
    assert_eq!(pending, Some(mnemonic.into_bytes()));
    let record: crate::did_ops::DidRecord = store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .get(crate::did_ops::did_key(
            &mnemonic_from_did(&fx.did).unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.version_count, 2);

    // A store with the log but no record: nothing to extend.
    let bare = fjall_store().await;
    bare.keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_log_key(&mnemonic_from_did(&fx.did).unwrap()),
            fx.v1.as_bytes().to_vec(),
        )
        .await
        .unwrap();
    let err = import_own_log(
        &bare,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("no record");
    assert!(
        matches!(
            err,
            crate::server::identity_import_log::ImportLogError::NotHosted(_)
        ),
        "{err}"
    );
}

/// A log whose last entry deactivates the DID is refused.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_a_deactivating_log() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    use didwebvh_rs::log_entry::LogEntryMethods;
    use didwebvh_rs::parameters::Parameters;
    let fx = RaiseFixture::new().await;
    let mut state = crate::server::identity_rotate::load_validated_state(&fx.v1).unwrap();
    let doc = state
        .log_entries()
        .last()
        .unwrap()
        .log_entry
        .get_state()
        .clone();
    let mut signer = fx.update.clone();
    let pk = signer.get_public_keymultibase().unwrap();
    signer.id = format!("did:key:{pk}#{pk}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    state
        .create_log_entry(
            None,
            &doc,
            &Parameters {
                deactivated: Some(true),
                update_keys: Some(std::sync::Arc::new(Vec::new())),
                ..Default::default()
            },
            &signer,
        )
        .await
        .unwrap();
    let deactivating = state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let store = fx.hosted_store(&fx.v1).await;
    let err = import_own_log(
        &store,
        &MockSecretStore::new(fx.imported_secrets()),
        &fx.did,
        &deactivating,
        None,
        Default::default(),
    )
    .await
    .expect_err("deactivated");
    assert!(matches!(err, ImportLogError::Deactivated(_)), "{err}");
}

/// The raise the VTA emits imports from either level-1 head: one without
/// pre-rotation (signed by the held level-1 update key, which the raise
/// leaves inherited but powerless by committing `nextKeyHashes`), and one
/// already under pre-rotation, as the did-host templates mint it. An update
/// key still in force — an entry that commits nothing — refuses.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_accepts_the_vta_raise_from_either_head() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};

    for fx in [RaiseFixture::new().await, RaiseFixture::pre_rotated().await] {
        let shape = if fx.revealed.is_some() {
            "pre-rotated"
        } else {
            "plain"
        };
        let raised = fx.raised_log().await;
        let store = fx.hosted_store(&fx.v1).await;
        let imported = import_own_log(
            &store,
            &MockSecretStore::new(fx.imported_secrets()),
            &fx.did,
            &raised,
            None,
            Default::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("{shape}: {e}"));
        assert_eq!(imported.signing_kid, fx.kid("op-ed"), "{shape}");
    }

    // A level-2 entry from the plain head that commits nothing: the held
    // level-1 update key still authorises the next entry.
    let fx = RaiseFixture::new().await;
    let in_force = fx.raise_with(&fx.v1, &fx.level2_doc(), false).await;
    let store = fx.hosted_store(&fx.v1).await;
    let err = import_own_log(
        &store,
        &MockSecretStore::new(fx.imported_secrets()),
        &fx.did,
        &in_force,
        None,
        Default::default(),
    )
    .await
    .expect_err("an update key in force");
    assert!(
        matches!(&err, ImportLogError::HoldsVtaKey { what, .. } if what.contains("update")),
        "{err}"
    );
}

/// A key-agreement key an offline import retired is loaded beside the
/// current generation and decrypts until its expiry — never handed out to
/// sign — then leaves the resolver and the live set; and the sweep drops
/// the expired entry from the secret store, under the rotation lock.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_import_retired_key_decrypts_until_its_expiry() {
    let fx = RaiseFixture::new().await;
    let store = fx.hosted_store(&fx.v1).await;
    let old_ka = Secret::generate_x25519(None, None).unwrap();
    let old_kid = fx.kid("old-ka");
    let now = now_epoch();
    let mut secrets = fx.level1_secrets();
    secrets.retired.push(RetiredKeys {
        ka_kid: old_kid.clone(),
        key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
        signing_kid: fx.kid("old-sig"),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at: Some(now + 100),
    });
    let identity = load_identity(
        Some(&fx.did),
        None,
        ProtocolSet {
            didcomm: true,
            tsp: false,
        },
        &secrets,
        &store,
    )
    .await
    .expect("boots");

    let held = identity
        .secrets_resolver
        .get_secret(&old_kid)
        .await
        .expect("decrypts during the grace period");
    assert_eq!(
        held.get_public_keymultibase().unwrap(),
        old_ka.get_public_keymultibase().unwrap()
    );
    assert!(identity.secrets().iter().any(|s| s.id == old_kid));
    assert!(
        identity.secret(&old_kid).is_none(),
        "never handed out to sign"
    );

    assert_eq!(drop_expired_held_over(&identity, now + 50).await, 0);
    assert_eq!(drop_expired_held_over(&identity, now + 100).await, 1);
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old_kid)
            .await
            .is_none(),
        "no longer decrypts after its expiry"
    );
    assert!(!identity.secrets().iter().any(|s| s.id == old_kid));
}

/// A level-2 raise whose document marks `revoked` the level-1 key-agreement
/// key (CID 1.0 `revoked`, as the VTA marks a compromised key).
#[cfg(feature = "store-fjall")]
async fn raised_revoking_old_ka(fx: &RaiseFixture) -> String {
    let public = fx.old_ka.get_public_keymultibase().unwrap();
    let kid = fx.kid("key-1");
    let did = fx.did.clone();
    raised_with(fx, move |doc| {
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": kid, "type": "Multikey", "controller": did,
                "publicKeyMultibase": public, "revoked": "2026-12-23T00:00:00Z",
            }));
    })
    .await
}

/// A retired entry holding `ka` under `kid` until `expires_at`, as an import
/// retires a replaced key-agreement key.
fn retired_ka(kid: &str, ka: &Secret, expires_at: u64) -> RetiredKeys {
    RetiredKeys {
        ka_kid: kid.to_string(),
        key_agreement_key: ka.get_private_keymultibase().unwrap(),
        signing_kid: format!("{kid}-sig"),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at: Some(expires_at),
    }
}

/// MUST-1: `identity-import-log` drops from the secret store a retired key
/// the new log marks revoked — a revoked key never decrypts, grace period or
/// not — and keeps one it does not.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_drops_a_retired_key_the_log_revokes() {
    use crate::server::identity_import_log::import_own_log;
    let fx = RaiseFixture::new().await;
    let raised = raised_revoking_old_ka(&fx).await;
    let store = fx.hosted_store(&fx.v1).await;
    let other = Secret::generate_x25519(None, None).unwrap();
    let now = now_epoch();
    let mut secrets = fx.imported_secrets();
    secrets.retired = vec![
        retired_ka(&fx.kid("key-1"), &fx.old_ka, now + 3600),
        retired_ka(&fx.kid("other"), &other, now + 3600),
    ];
    let secret_store = MockSecretStore::new(secrets);
    let imported = import_own_log(
        &store,
        &secret_store,
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect("imports");
    // The retired copy, and the legacy top-level key-agreement key: the
    // pre-raise X25519 the raise revoked is deleted wherever it is held.
    assert_eq!(imported.revoked_dropped, 2);
    let snapshot = secret_store.snapshot();
    let kept: Vec<String> = snapshot.retired.iter().map(|r| r.ka_kid.clone()).collect();
    assert_eq!(kept, vec![fx.kid("other")]);
    assert!(snapshot.key_agreement_key.is_empty());
}

/// MUST-1: at boot, a held-over key the hosted log marks revoked is never
/// loaded, while one it does not still decrypts.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_held_over_key_the_log_revokes_is_never_loaded() {
    let fx = RaiseFixture::new().await;
    let raised = raised_revoking_old_ka(&fx).await;
    let store = fx.hosted_store(&raised).await;
    let other = Secret::generate_x25519(None, None).unwrap();
    let now = now_epoch();
    let mut secrets = fx.imported_secrets();
    secrets.retired = vec![
        retired_ka(&fx.kid("old-ka"), &fx.old_ka, now + 3600),
        retired_ka(&fx.kid("other"), &other, now + 3600),
    ];
    let identity = load_identity(
        Some(&fx.did),
        None,
        ProtocolSet {
            didcomm: true,
            tsp: false,
        },
        &secrets,
        &store,
    )
    .await
    .expect("boots");
    assert!(
        identity
            .secrets_resolver
            .get_secret(&fx.kid("old-ka"))
            .await
            .is_none(),
        "a revoked key never decrypts"
    );
    assert!(!identity.secrets().iter().any(|s| s.id == fx.kid("old-ka")));
    assert!(
        identity
            .secrets_resolver
            .get_secret(&fx.kid("other"))
            .await
            .is_some()
    );
}

/// MUST-1: a reload onto a document that marks the outgoing key-agreement
/// key revoked retires it at once — no grace period, nothing kept in the
/// retired set — where an unrevoked one keeps its grace period.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_outgoing_key_gets_no_grace_period() {
    for revoke in [false, true] {
        let (current, signing, old_ka) = keyed_generation(0, "cur");
        let mut current = current;
        current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
        current.ka_public_multibase = Some(old_ka.get_public_keymultibase().unwrap());
        let store = fjall_store().await;
        let ks = store.keyspace(KS_IDENTITY).unwrap();
        save_current_generation(&store, &ks, &current)
            .await
            .unwrap();
        let identity =
            identity_with(vec![current.clone()], vec![signing.clone(), old_ka.clone()]).await;
        let new_ka = Secret::generate_x25519(None, None).unwrap();
        let new_kid = format!("{DID}#z6LSnew");
        let secret_store = MockSecretStore::new(server_secrets(&signing, &new_ka, Vec::new()));
        let doc = ResolvedIdentityDoc {
            messaging: Default::default(),
            signing_kid: current.signing_kid.clone(),
            ka_kid: new_kid.clone(),
            ka_public_multibase: Some(new_ka.get_public_keymultibase().unwrap()),
            signing_public_multibase: current.signing_public_multibase.clone(),
            separates_keys_by_role: false,
            version: Some(2),
            key_agreement_set: Vec::new(),
            pq_signing_set: Vec::new(),
            required: Vec::new(),
            posture: None,
            revoked: if revoke {
                RevokedSet::from_keys([old_ka.get_public_keymultibase().unwrap()])
            } else {
                RevokedSet::default()
            },
        };
        let outcome = reload_against(
            &identity,
            &store,
            &secret_store,
            current.mediator_did.as_deref(),
            current.protocols,
            3600,
            &doc,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, ReloadOutcome::Rotated { .. }),
            "{revoke}: {outcome:?}"
        );
        let old_decrypts = identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some();
        let kept = secret_store
            .snapshot()
            .retired
            .iter()
            .any(|r| r.ka_kid == current.ka_kid);
        assert_eq!(old_decrypts, !revoke, "revoked: {revoke}");
        assert_eq!(kept, !revoke, "revoked: {revoke}");
        assert_eq!(identity.generations().len(), if revoke { 1 } else { 2 });
    }
}

/// SHOULD-1: `updateKeys: []` without pre-rotation keeps the inherited keys
/// in force (didwebvh-rs `Parameters::validate`), so they still count.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_empty_update_keys_keeps_the_inherited_key_in_force() {
    use crate::server::identity_import_log::UpdateKeyMaterial;
    let fx = RaiseFixture::new().await;
    let mut state = crate::server::identity_rotate::load_validated_state(&fx.v1).unwrap();
    let mut signer = fx.update.clone();
    let pk = signer.get_public_keymultibase().unwrap();
    signer.id = format!("did:key:{pk}#{pk}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    state
        .create_log_entry(
            None,
            &fx.v1_doc(),
            &didwebvh_rs::parameters::Parameters {
                update_keys: Some(std::sync::Arc::new(Vec::new())),
                ..Default::default()
            },
            &signer,
        )
        .await
        .unwrap();
    let material = UpdateKeyMaterial::of_log(&to_jsonl(&state)).unwrap();
    assert!(material.lists(&pk), "{:?}", material.update_keys);
}

/// S2: expired retired material is pruned by a write this service owns
/// (a rotation, a revocation purge), against every generation in memory and
/// in the store — never by the sweep, which takes no secret store.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_owned_write_prunes_expired_retired_material() {
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    let (current, signing, ka) = keyed_generation(1, "cur");
    let (mut stored_only, _, _) = keyed_generation(0, "stored");
    stored_only.retired_at = Some(now_epoch());
    stored_only.expires_at = Some(now_epoch() + 3600);
    save_current_generation(&store, &ks, &current)
        .await
        .unwrap();
    ks.insert(gen_key(stored_only.id), &stored_only)
        .await
        .unwrap();
    let identity = identity_with(vec![current.clone()], vec![signing.clone(), ka.clone()]).await;
    let key = Secret::generate_x25519(None, None).unwrap();
    // As a rotation files it: no expiry of its own, it goes with its generation.
    let generations_entry = |kid: &str, key: &Secret| {
        let mut entry = retired_ka(kid, key, 0);
        entry.expires_at = None;
        entry
    };
    let mut secrets = server_secrets(
        &signing,
        &ka,
        vec![
            retired_ka("expired-import", &key, 1),
            retired_ka("pending-import", &key, now_epoch() + 3600),
            generations_entry(&stored_only.ka_kid, &key),
            generations_entry("expired-generation", &key),
        ],
    );
    prune_retired(&identity, &store, &mut secrets, now_epoch()).await;
    let kept: Vec<&str> = secrets.retired.iter().map(|r| r.ka_kid.as_str()).collect();
    assert_eq!(kept, vec!["pending-import", stored_only.ka_kid.as_str()]);
}

/// M1: a key revoked in entry N and dropped from entry N+1 gets no grace
/// period from a reload that reads only N+1: the hosted log's history (and
/// the remembered revocations) say it is revoked. Without the revocation, the
/// same reload keeps the outgoing key for its grace period.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revocation_a_later_entry_dropped_still_denies_the_grace_period() {
    for revoke in [false, true] {
        let fx = RaiseFixture::new().await;
        let store = fx.hosted_store(&fx.v1).await;
        let secrets = fx.imported_secrets();
        let protocols = ProtocolSet {
            didcomm: true,
            tsp: false,
        };
        let identity = load_identity(Some(&fx.did), None, protocols, &secrets, &store)
            .await
            .expect("boots at level 1");
        let old_kid = fx.kid("key-1");
        assert!(
            identity
                .secrets_resolver
                .get_secret(&old_kid)
                .await
                .is_some()
        );

        let mut revoking = fx.level2_doc();
        if revoke {
            revoking["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "id": old_kid, "type": "Multikey", "controller": fx.did,
                    "publicKeyMultibase": fx.old_ka.get_public_keymultibase().unwrap(),
                    "revoked": "2026-12-23T00:00:00Z",
                }));
        }
        let n = fx.raise_with(&fx.v1, &revoking, false).await;
        let n_plus_1 = fx.raise_with(&n, &fx.level2_doc(), false).await;
        fx.host(&store, &n_plus_1).await;

        let secret_store = MockSecretStore::new(secrets.clone());
        let outcome =
            reload_service_identity(&identity, &store, &secret_store, None, protocols, 3600)
                .await
                .unwrap();
        assert!(
            matches!(outcome, ReloadOutcome::Rotated { .. }),
            "{revoke}: {outcome:?}"
        );
        let decrypts = identity
            .secrets_resolver
            .get_secret(&old_kid)
            .await
            .is_some();
        let kept = secret_store
            .snapshot()
            .retired
            .iter()
            .any(|r| r.ka_kid == old_kid);
        assert_eq!(decrypts, !revoke, "revoked: {revoke}");
        assert_eq!(kept, !revoke, "revoked: {revoke}");
        let remembered =
            crate::server::revocation::remembered(&store.keyspace(KS_IDENTITY).unwrap())
                .await
                .unwrap();
        assert_eq!(
            remembered.contains(&fx.old_ka.get_public_keymultibase().unwrap()),
            revoke
        );
    }
}

/// M2: a service that does not host its own log (and here cannot resolve
/// it either) never loads a key it has seen revoked: the remembered
/// revocations hold once the document no longer states them.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_remembered_revocation_holds_without_a_hosted_log() {
    for remembered in [false, true] {
        let store = fjall_store().await;
        let ks = store.keyspace(KS_IDENTITY).unwrap();
        let (current, signing, ka) = keyed_generation(1, "cur");
        let (mut old, old_signing, old_ka) = keyed_generation(0, "old");
        old.retired_at = Some(now_epoch());
        old.expires_at = Some(now_epoch() + 3600);
        save_current_generation(&store, &ks, &current)
            .await
            .unwrap();
        ks.insert(gen_key(old.id), &old).await.unwrap();
        if remembered {
            crate::server::revocation::remember(
                &ks,
                &RevokedSet::from_keys([old_ka.get_public_keymultibase().unwrap()]),
            )
            .await
            .unwrap();
        }
        let secrets = server_secrets(
            &signing,
            &ka,
            vec![RetiredKeys {
                ka_kid: old.ka_kid.clone(),
                key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
                signing_kid: old.signing_kid.clone(),
                signing_key: old_signing.get_private_keymultibase().unwrap(),
                operating_keys: Default::default(),
                expires_at: None,
            }],
        );
        let identity = load_identity(
            Some(DID),
            current.mediator_did.as_deref(),
            current.protocols,
            &secrets,
            &store,
        )
        .await
        .expect("boots on the stored generations");
        assert_eq!(
            identity
                .secrets_resolver
                .get_secret(&old.ka_kid)
                .await
                .is_some(),
            !remembered,
            "remembered: {remembered}"
        );
    }
}

/// S1 and L2: a reload that changes nothing still deletes a revoked key from
/// the retired set in the secret store, so a restart cannot bring it back;
/// and a document naming a revoked key as its current one is not followed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_retired_key_is_deleted_by_an_unchanged_reload() {
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    let (mut current, signing, ka) = keyed_generation(1, "cur");
    current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
    let (mut old, old_signing, old_ka) = keyed_generation(0, "old");
    old.retired_at = Some(now_epoch());
    old.expires_at = Some(now_epoch() + 3600);
    save_current_generation(&store, &ks, &current)
        .await
        .unwrap();
    ks.insert(gen_key(old.id), &old).await.unwrap();
    let secret_store = MockSecretStore::new(server_secrets(
        &signing,
        &ka,
        vec![RetiredKeys {
            ka_kid: old.ka_kid.clone(),
            key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
            signing_kid: old.signing_kid.clone(),
            signing_key: old_signing.get_private_keymultibase().unwrap(),
            operating_keys: Default::default(),
            expires_at: None,
        }],
    ));
    let identity = identity_with(
        vec![current.clone(), old.clone()],
        vec![signing.clone(), ka.clone(), old_signing, old_ka.clone()],
    )
    .await;
    let doc = |revoked: Vec<String>, ka_public: Option<String>| ResolvedIdentityDoc {
        messaging: Default::default(),
        signing_kid: current.signing_kid.clone(),
        ka_kid: current.ka_kid.clone(),
        ka_public_multibase: ka_public,
        signing_public_multibase: current.signing_public_multibase.clone(),
        separates_keys_by_role: false,
        version: Some(1),
        key_agreement_set: Vec::new(),
        pq_signing_set: Vec::new(),
        required: Vec::new(),
        posture: None,
        revoked: RevokedSet::from_keys(revoked),
    };
    let reload = async |doc: &ResolvedIdentityDoc| {
        reload_against(
            &identity,
            &store,
            &secret_store,
            current.mediator_did.as_deref(),
            current.protocols,
            3600,
            doc,
        )
        .await
        .unwrap()
    };

    // Revoked within its grace period, nothing else changing.
    let outcome = reload(&doc(vec![old_ka.get_public_keymultibase().unwrap()], None)).await;
    assert_eq!(outcome, ReloadOutcome::Unchanged);
    assert!(
        identity
            .secrets_resolver
            .get_secret(&old.ka_kid)
            .await
            .is_none()
    );
    assert!(
        secret_store.snapshot().retired.is_empty(),
        "deleted from the secret store, not only skipped"
    );

    // A restart never decrypts with it.
    let restarted = load_identity(
        Some(DID),
        current.mediator_did.as_deref(),
        current.protocols,
        &secret_store.snapshot(),
        &store,
    )
    .await
    .expect("restarts");
    assert!(
        restarted
            .secrets_resolver
            .get_secret(&old.ka_kid)
            .await
            .is_none()
    );

    // L2: a document naming a revoked key as its key-agreement key is refused.
    let ka_public = ka.get_public_keymultibase().unwrap();
    let outcome = reload(&doc(vec![ka_public.clone()], Some(ka_public))).await;
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("revoked")),
        "{outcome:?}"
    );
}

/// L1: an outgoing generation whose signing key is revoked still keeps its
/// key-agreement key for the grace period (retired material only decrypts).
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_signing_key_does_not_cost_the_key_agreement_key_its_grace() {
    let (mut current, signing, old_ka) = keyed_generation(0, "cur");
    current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
    current.ka_public_multibase = Some(old_ka.get_public_keymultibase().unwrap());
    let store = fjall_store().await;
    let ks = store.keyspace(KS_IDENTITY).unwrap();
    save_current_generation(&store, &ks, &current)
        .await
        .unwrap();
    let identity =
        identity_with(vec![current.clone()], vec![signing.clone(), old_ka.clone()]).await;
    let new_signing = Secret::generate_ed25519(None, None);
    let new_ka = Secret::generate_x25519(None, None).unwrap();
    let new_signing_kid = format!("{DID}#z6Mknew");
    let secret_store = MockSecretStore::new(server_secrets(&new_signing, &new_ka, Vec::new()));
    let doc = ResolvedIdentityDoc {
        messaging: Default::default(),
        signing_kid: new_signing_kid,
        ka_kid: format!("{DID}#z6LSnew"),
        ka_public_multibase: Some(new_ka.get_public_keymultibase().unwrap()),
        signing_public_multibase: Some(new_signing.get_public_keymultibase().unwrap()),
        separates_keys_by_role: false,
        version: Some(2),
        key_agreement_set: Vec::new(),
        pq_signing_set: Vec::new(),
        required: Vec::new(),
        posture: None,
        revoked: RevokedSet::from_keys([signing.get_public_keymultibase().unwrap()]),
    };
    let outcome = reload_against(
        &identity,
        &store,
        &secret_store,
        current.mediator_did.as_deref(),
        current.protocols,
        3600,
        &doc,
    )
    .await
    .unwrap();
    assert!(
        matches!(outcome, ReloadOutcome::Rotated { .. }),
        "{outcome:?}"
    );
    let snapshot = secret_store.snapshot();
    let retired = snapshot
        .retired
        .iter()
        .find(|r| r.ka_kid == current.ka_kid)
        .expect("the key-agreement key keeps its grace");
    assert_eq!(
        retired.key_agreement_key,
        old_ka.get_private_keymultibase().unwrap()
    );
    assert_eq!(
        retired.signing_key, "",
        "the revoked signing key is not kept"
    );
    assert!(
        identity
            .secrets_resolver
            .get_secret(&current.ka_kid)
            .await
            .is_some()
    );
}

/// L2: `identity-import-log` refuses a log whose document names a revoked
/// key as the one to decrypt with.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn identity_import_log_refuses_a_revoked_current_key() {
    use crate::server::identity_import_log::{ImportLogError, import_own_log};
    let fx = RaiseFixture::new().await;
    let messaging = fx.kid("msg-x");
    let raised = raised_with(&fx, |doc| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"] == serde_json::json!(messaging) {
                vm["revoked"] = serde_json::json!("2026-12-23T00:00:00Z");
            }
        }
    })
    .await;
    let store = fx.hosted_store(&fx.v1).await;
    let err = import_own_log(
        &store,
        &MockSecretStore::new(fx.imported_secrets()),
        &fx.did,
        &raised,
        None,
        Default::default(),
    )
    .await
    .expect_err("a revoked current key");
    assert!(
        matches!(&err, ImportLogError::KeyNotHeld { reason, .. } if reason.contains("revoked")),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Sixth pass: revocation through one module, at every door
// ---------------------------------------------------------------------------

/// A level-1 identity at generation 1, with generation 0 retired in its
/// grace period, and an extra key-agreement key among the operating keys.
#[cfg(feature = "store-fjall")]
struct RevokedFixture {
    store: Store,
    current: IdentityGeneration,
    old: IdentityGeneration,
    old_ka: Secret,
    extra: Secret,
    secret_store: MockSecretStore,
    identity: Arc<ServiceIdentity>,
}

#[cfg(feature = "store-fjall")]
impl RevokedFixture {
    async fn new() -> Self {
        let store = fjall_store().await;
        let ks = store.keyspace(KS_IDENTITY).unwrap();
        let (mut current, signing, ka) = keyed_generation(1, "cur");
        current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
        let (mut old, old_signing, old_ka) = keyed_generation(0, "old");
        old.retired_at = Some(now_epoch());
        old.expires_at = Some(now_epoch() + 3600);
        old.ka_public_multibase = Some(old_ka.get_public_keymultibase().unwrap());
        save_current_generation(&store, &ks, &current)
            .await
            .unwrap();
        ks.insert(gen_key(old.id), &old).await.unwrap();
        let extra = Secret::generate_x25519(Some(&format!("{DID}#extra")), None).unwrap();
        let mut secrets = server_secrets(
            &signing,
            &ka,
            vec![RetiredKeys {
                ka_kid: old.ka_kid.clone(),
                key_agreement_key: old_ka.get_private_keymultibase().unwrap(),
                signing_kid: old.signing_kid.clone(),
                signing_key: old_signing.get_private_keymultibase().unwrap(),
                operating_keys: Default::default(),
                expires_at: None,
            }],
        );
        secrets.operating_keys = vec![crate::server::secret_store::OperatingKey {
            kid: format!("{DID}#extra"),
            role: OperatingKeyRole::Messaging,
            key_type: vta_sdk::keys::KeyType::X25519,
            private: extra.get_private_keymultibase().unwrap(),
        }]
        .into();
        let identity = identity_with(
            vec![current.clone(), old.clone()],
            vec![signing, ka, old_signing, old_ka.clone(), extra.clone()],
        )
        .await;
        Self {
            store,
            current,
            old,
            old_ka,
            extra,
            secret_store: MockSecretStore::new(secrets),
            identity,
        }
    }

    fn doc(&self, revoked: Vec<String>) -> ResolvedIdentityDoc {
        ResolvedIdentityDoc {
            messaging: Default::default(),
            signing_kid: self.current.signing_kid.clone(),
            ka_kid: self.current.ka_kid.clone(),
            ka_public_multibase: None,
            signing_public_multibase: self.current.signing_public_multibase.clone(),
            separates_keys_by_role: false,
            version: Some(1),
            key_agreement_set: Vec::new(),
            pq_signing_set: Vec::new(),
            required: Vec::new(),
            posture: None,
            revoked: RevokedSet::from_keys(revoked),
        }
    }

    async fn reload(&self, doc: &ResolvedIdentityDoc) -> Result<ReloadOutcome, AppError> {
        reload_against(
            &self.identity,
            &self.store,
            &self.secret_store,
            self.current.mediator_did.as_deref(),
            self.current.protocols,
            3600,
            doc,
        )
        .await
    }

    async fn decrypts(&self, kid: &str) -> bool {
        self.identity
            .secrets_resolver
            .get_secret(kid)
            .await
            .is_some()
    }

    /// Make the remembered set unreadable.
    async fn break_remembered(&self) {
        self.store
            .keyspace(KS_IDENTITY)
            .unwrap()
            .insert_raw(b"identity:revoked".to_vec(), b"not json".to_vec())
            .await
            .unwrap();
    }
}

/// M2: a revoked current signing key is deleted from the secret store, not
/// kept; signing is suspended, no later document resumes it, and a restart
/// finds no key and does not load the identity.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_current_key_is_deleted_and_signing_suspended() {
    let fx = RevokedFixture::new().await;
    let signing_public = fx.current.signing_public_multibase.clone().unwrap();
    let outcome = fx.reload(&fx.doc(vec![signing_public])).await.unwrap();
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("revoked")),
        "{outcome:?}"
    );
    assert!(fx.secret_store.snapshot().signing_key.is_empty(), "deleted");
    assert!(fx.identity.signing_suspension().is_some());
    assert!(fx.identity.suspended_for_revocation());
    assert!(
        !ServiceIdentity::healthy(Some(&fx.identity), true),
        "health reports degraded"
    );
    assert!(!fx.identity.resume_signing(Some(u64::MAX)).await);
    assert!(fx.identity.signing_suspension().is_some());

    let restarted = load_identity(
        Some(DID),
        fx.current.mediator_did.as_deref(),
        fx.current.protocols,
        &fx.secret_store.snapshot(),
        &fx.store,
    )
    .await;
    assert!(restarted.is_none(), "no key, no identity");
}

/// S1 (passes 8, 9): the recovery path is honest, end to end. The hosted DID
/// log's next entry revokes the current key-agreement key: it is deleted and
/// signing suspended; a restart loads no identity and health reports
/// degraded, not `ok`; importing the VTA's bundle for the keys that entry
/// lists, through the real planner, and restarting is healthy again.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn recovery_from_a_revoked_current_key_is_degraded_until_a_new_identity() {
    use crate::server::identity_import_log::UpdateKeyMaterial;
    use crate::server::key_import::{ImportContext, ImportFlags, plan_bundle_import};
    let fx = RaiseFixture::new().await;
    let store = fx.hosted_store(&fx.v1).await;
    let secret_store = MockSecretStore::new(fx.level1_secrets());
    let protocols = ProtocolSet {
        didcomm: true,
        tsp: false,
    };
    let identity = load_identity(
        Some(&fx.did),
        None,
        protocols,
        &secret_store.snapshot(),
        &store,
    )
    .await
    .expect("boots on the level-1 keys");
    assert!(ServiceIdentity::healthy(Some(&identity), true));

    // The VTA publishes an entry that revokes the current key-agreement key.
    let raised = raised_revoking_old_ka(&fx).await;
    fx.host(&store, &raised).await;
    let old_ka = fx.old_ka.get_public_keymultibase().unwrap();
    enforce_revocations(
        &identity,
        &store,
        &secret_store,
        &RevokedSet::from_keys([&old_ka]),
    )
    .await
    .expect("enforced");
    assert!(
        secret_store.snapshot().key_agreement_key.is_empty(),
        "deleted"
    );
    assert!(identity.suspended_for_revocation());
    assert!(!ServiceIdentity::healthy(Some(&identity), true));

    // Restart: the store holds no key the hosted document lists.
    let restarted = load_identity(
        Some(&fx.did),
        None,
        protocols,
        &secret_store.snapshot(),
        &store,
    )
    .await;
    assert!(restarted.is_none(), "no identity loads");
    assert!(
        !ServiceIdentity::healthy(restarted.as_deref(), true),
        "a configured DID with no identity is degraded"
    );
    assert!(ServiceIdentity::healthy(None, false), "no DID configured");

    // Import the new identity as `import-secrets --vta-bundle` does, against
    // the hosted document that lists its keys.
    let document = crate::server::identity_rotate::load_validated_state(&raised)
        .unwrap()
        .log_entries()
        .last()
        .unwrap()
        .log_entry
        .get_state()
        .clone();
    let ctx = ImportContext {
        server_did: Some(&fx.did),
        document: Some(&document),
        hosted_log: UpdateKeyMaterial::of_log(&raised),
        now: now_epoch(),
        retain_secs: 3600,
        revoked_seen: RevokedSet::load_for_import(
            &store,
            &fx.did,
            Some(&document),
            Some(&fx.did),
            false,
        )
        .await
        .unwrap(),
        generations: None,
    };
    assert!(ctx.revoked_seen.contains(&old_ka));
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx,
        Some(&secret_store.snapshot()),
        &ImportFlags::default(),
    )
    .expect("the VTA's bundle imports");
    secret_store.set(&plan.secrets).await.unwrap();

    let restarted = load_identity(
        Some(&fx.did),
        None,
        protocols,
        &secret_store.snapshot(),
        &store,
    )
    .await
    .expect("the new identity loads");
    assert!(!restarted.key_agreement_missing());
    assert!(
        ServiceIdentity::healthy(Some(&restarted), true),
        "healthy again"
    );
}

/// SHOULD-1 (pass 9): an import is checked against the DID log of the
/// identity it imports, not only the configured one — a first import, with
/// no `server_did`, included — and against the configured one's too when it
/// names another DID.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_import_is_checked_against_the_imported_identitys_log() {
    let fx = RaiseFixture::new().await;
    let raised = raised_revoking_old_ka(&fx).await;
    let store = fx.hosted_store(&raised).await;
    let old_ka = fx.old_ka.get_public_keymultibase().unwrap();

    // The witness's `import-sealed` and the bundle import: the imported DID
    // is hosted here, so its document comes from the hosted log.
    assert!(
        revocation::current_document(&store, &fx.did, false)
            .await
            .unwrap()
            .is_none(),
        "the hosted log, never the network"
    );
    let first = RevokedSet::load_for_import(&store, &fx.did, None, None, false)
        .await
        .unwrap();
    assert!(first.contains(&old_ka), "no server_did: the imported log");

    // Importing another identity while server_did names this one: both
    // logs count.
    let other_doc = serde_json::json!({ "id": "did:webvh:QmOther:other.example" });
    let both = RevokedSet::load_for_import(
        &store,
        "did:webvh:QmOther:other.example",
        Some(&other_doc),
        Some(&fx.did),
        false,
    )
    .await
    .unwrap();
    assert!(both.contains(&old_ka), "the configured DID's log too");

    // An imported identity whose hosted log does not validate refuses.
    let broken = fjall_store().await;
    fx.host(&broken, "not a did log").await;
    assert!(
        RevokedSet::load_for_import(&broken, &fx.did, None, None, false)
            .await
            .is_err()
    );
}

/// L1 (pass 10): a hosted log is matched by the DID it names, not by its
/// path. Two root DIDs on different hosts (or with different SCIDs) share
/// `.well-known`; one's log is never read as the other's — its revocations
/// are not the other's, and the other is resolved rather than read from it.
/// A log whose DID cannot be read is still held as the asked DID's.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hosted_log_is_another_dids_when_it_names_another_did() {
    use crate::did::{DidDocumentOptions, build_did_document, create_log_entry};
    let update = Secret::generate_ed25519(None, None);
    let revoked = Secret::generate_ed25519(None, None)
        .get_public_keymultibase()
        .unwrap();
    let mut doc = build_did_document(
        "example.com",
        ".well-known",
        &update.get_public_keymultibase().unwrap(),
        &DidDocumentOptions::default(),
    );
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "did:webvh:{SCID}:example.com#key-9", "type": "Multikey",
            "controller": "did:webvh:{SCID}:example.com",
            "publicKeyMultibase": revoked, "revoked": "2026-12-24T00:00:00Z",
        }));
    let (scid, log) = create_log_entry(&doc, &update).await.unwrap();
    let ours = format!("did:webvh:{scid}:example.com");
    let other_host = format!("did:webvh:{scid}:other.example");
    let other_port = format!("did:webvh:{scid}:example.com%3A8443");
    let other_scid = "did:webvh:QmOther:example.com".to_string();

    let store = fjall_store().await;
    store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_log_key(".well-known"),
            log.clone().into_bytes(),
        )
        .await
        .unwrap();

    assert!(revocation::hosts_log(&store, &ours).await.unwrap());
    assert!(hosts_own_log(&store, &ours).await);
    let set = RevokedSet::load_for(&store, Some(&ours), None)
        .await
        .unwrap();
    assert!(set.contains(&revoked), "our own log is read");

    for other in [&other_host, &other_port, &other_scid] {
        assert!(is_another_dids_log(&log, other), "{other}");
        assert!(
            !revocation::hosts_log(&store, other).await.unwrap(),
            "{other}"
        );
        assert!(!hosts_own_log(&store, other).await, "{other}");
        assert!(matches!(
            read_own_log(&store, other).await,
            OwnLog::NotHosted
        ));
        let set = RevokedSet::load_for(&store, Some(other), None)
            .await
            .unwrap();
        assert!(!set.contains(&revoked), "{other}: not its log");
    }
    assert!(!is_another_dids_log(&log, &format!("{ours}#key-0")));
    assert!(
        !is_another_dids_log("not a log", &other_host),
        "an unreadable log stays the asked DID's"
    );
}

/// S1 (pass 8): an identity loaded with no secret under the current
/// key-agreement kid is degraded, and stays so.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_identity_without_its_key_agreement_key_is_degraded() {
    let fx = RevokedFixture::new().await;
    let mut secrets = fx.secret_store.snapshot();
    secrets.key_agreement_key = String::new();
    secrets.operating_keys = Default::default();
    let identity = load_identity(
        Some(DID),
        fx.current.mediator_did.as_deref(),
        fx.current.protocols,
        &secrets,
        &fx.store,
    )
    .await
    .expect("the signing key still loads");
    assert!(identity.key_agreement_missing());
    assert!(!ServiceIdentity::healthy(Some(&identity), true));
}

/// S1: a hosted log that is present but does not validate states unknown
/// revocations, not none: enforcement still drops what the document revokes
/// from memory, then fails closed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_invalid_hosted_log_fails_enforcement_closed() {
    let fx = RevokedFixture::new().await;
    let mnemonic = mnemonic_from_did(DID).expect("a hostable DID");
    fx.store
        .keyspace(super::super::store::KS_DIDS)
        .unwrap()
        .insert_raw(
            crate::did_ops::content_log_key(&mnemonic),
            b"not a did log".to_vec(),
        )
        .await
        .unwrap();
    let result = enforce_revocations(
        &fx.identity,
        &fx.store,
        &fx.secret_store,
        &RevokedSet::from_keys([fx.old_ka.get_public_keymultibase().unwrap()]),
    )
    .await;
    assert!(result.is_err(), "{result:?}");
    assert!(!fx.decrypts(&fx.old.ka_kid).await, "dropped first");
    assert!(
        RevokedSet::load_for(&fx.store, Some(DID), None)
            .await
            .is_err(),
        "the CLI doors refuse too"
    );
}

// ---------------------------------------------------------------------------
// A validated history revoking a key that cannot be read: only keys its
// latest entry publishes are used, and an appended entry is the way back
// ---------------------------------------------------------------------------

/// A service at level 1 whose log's second entry revokes a method that gives
/// no readable key, under the id of the key the service signs with.
#[cfg(feature = "store-fjall")]
struct UnclearedFixture {
    fx: RaiseFixture,
    /// The first two entries.
    bad: String,
}

#[cfg(feature = "store-fjall")]
impl UnclearedFixture {
    async fn new() -> Self {
        let fx = RaiseFixture::new().await;
        let signing_kid = kids_from_document(&fx.did, &fx.v1_doc())
            .unwrap()
            .signing_kid;
        let mut doc = fx.v1_doc();
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": signing_kid, "type": "JsonWebKey", "controller": fx.did,
                "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "AAAA" },
                "revoked": "2026-12-26T00:00:00Z",
            }));
        // Under an id of its own too: the id says nothing either way.
        doc["assertionMethod"] = serde_json::json!([{
            "id": fx.kid("lost"), "type": "Multikey", "controller": fx.did,
            "revoked": "2026-12-26T00:00:00Z",
        }]);
        let bad = fx.append(&fx.v1, &doc).await;
        Self { fx, bad }
    }

    async fn start(
        &self,
        store: &Store,
        secrets: &MockSecretStore,
    ) -> Option<Arc<ServiceIdentity>> {
        let identity = load_identity(
            Some(&self.fx.did),
            None,
            ProtocolSet::default(),
            &secrets.snapshot(),
            store,
        )
        .await;
        enforce_revocations_at_boot(identity.as_deref(), store, Ok(Box::new(secrets.clone())))
            .await;
        identity
    }

    async fn reload(
        &self,
        identity: &ServiceIdentity,
        store: &Store,
        secrets: &MockSecretStore,
    ) -> ReloadOutcome {
        reload_service_identity(identity, store, secrets, None, ProtocolSet::default(), 3600)
            .await
            .unwrap()
    }

    /// The level-1 document with one more key-agreement key.
    fn doc_with(&self, frag: &str, key: &Secret) -> serde_json::Value {
        let mut doc = self.fx.v1_doc();
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": self.fx.kid(frag), "type": "Multikey", "controller": self.fx.did,
                "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
            }));
        doc["keyAgreement"]
            .as_array_mut()
            .unwrap()
            .push(self.fx.kid(frag).into());
        doc
    }
}

/// What is logged on this thread while the guard lives.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// An old entry's unreadable revocation, with every held key published by the
/// latest entry: the service starts and signs, with one alert that names the
/// methods and the way back; again after a restart; and it can still rotate.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unreadable_revocation_leaves_the_cleared_keys_working() {
    let un = UnclearedFixture::new().await;
    let fx = &un.fx;
    let log = fx.append(&un.bad, &fx.v1_doc()).await;
    let store = fx.hosted_store(&log).await;
    let secrets = MockSecretStore::new(fx.level1_secrets());
    let (logged, _guard) = Captured::start();
    for when in ["first start", "restart"] {
        let identity = un.start(&store, &secrets).await.expect(when);
        let current = identity.current();
        assert!(identity.secret(&current.signing_kid).is_some(), "{when}");
        assert!(identity.secret(&current.ka_kid).is_some(), "{when}");
        assert!(identity.signing_suspension().is_none(), "{when}");
        assert!(ServiceIdentity::healthy(Some(&identity), true), "{when}");
        let _ = un.reload(&identity, &store, &secrets).await;
        assert!(identity.secret(&current.signing_kid).is_some(), "{when}");
    }
    let text = logged.text();
    assert_eq!(text.matches("UNREADABLE REVOCATION").count(), 1, "{text}");
    assert!(
        text.contains("#lost") && text.contains("append an entry"),
        "{text}"
    );
    assert!(!text.contains("KEY SUSPENDED"), "{text}");

    // The operation that appends an entry from here works, and the key it
    // replaces, published no longer, is kept and refused.
    crate::server::identity_rotate::rotate_keys(
        &store,
        &secrets,
        &fx.did,
        crate::server::identity_rotate::RotateKeys::Both,
        Some(&fx.msg_x.get_private_keymultibase().unwrap()),
        None,
        3600,
    )
    .await
    .expect("rotates");
    let identity = un.start(&store, &secrets).await.expect("after rotating");
    let current = identity.current();
    assert!(identity.secret(&current.signing_kid).is_some());
    assert!(identity.secret(&current.ka_kid).is_some());
    let set = RevokedSet::load_current(&store, &fx.did, false)
        .await
        .unwrap();
    assert!(set.is_uncleared_only(&fx.old_ka.get_public_keymultibase().unwrap()));
    assert_eq!(secrets.snapshot().retired.len(), 1, "kept");
}

/// A held key the latest entry does not publish is suspended, and the others
/// work, across a restart; the entry that publishes it makes it usable, in the
/// running service and after a restart.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_uncleared_key_is_suspended_until_an_entry_publishes_it() {
    let un = UnclearedFixture::new().await;
    let fx = &un.fx;
    let log = fx.append(&un.bad, &fx.v1_doc()).await;
    let store = fx.hosted_store(&log).await;
    let extra = Secret::generate_x25519(None, None).unwrap();
    let public = extra.get_public_keymultibase().unwrap();
    let kid = fx.kid("extra");
    let mut held = fx.level1_secrets();
    held.operating_keys = vec![crate::server::secret_store::OperatingKey {
        kid: kid.clone(),
        role: OperatingKeyRole::Messaging,
        key_type: vta_sdk::keys::KeyType::X25519,
        private: extra.get_private_keymultibase().unwrap(),
    }]
    .into();
    let secrets = MockSecretStore::new(held);
    let ks = store.keyspace(KS_IDENTITY).unwrap();

    let (logged, _guard) = Captured::start();
    let mut identity = un.start(&store, &secrets).await.expect("starts");
    for when in ["first start", "restart"] {
        assert!(identity.secret(&kid).is_none(), "{when}");
        let signing = identity.current().signing_kid;
        assert!(identity.secret(&signing).is_some(), "{when}");
        assert!(identity.signing_suspension().is_none(), "{when}");
        assert_eq!(secrets.snapshot().operating_keys.len(), 1, "kept, {when}");
        let remembered = revocation::remembered(&ks).await.unwrap();
        assert!(remembered.is_uncleared_only(&public), "{when}");
        assert!(remembered.destroyable().is_empty(), "{when}");
        identity = un.start(&store, &secrets).await.expect("restarts");
    }
    assert_eq!(logged.text().matches("KEY SUSPENDED").count(), 1);
    let lift = revocation::lift_suspension(&store, &fx.did, None, &public).await;
    assert!(lift.unwrap_err().to_string().contains("append an entry"));

    let cleared = fx.append(&log, &un.doc_with("extra", &extra)).await;
    fx.host(&store, &cleared).await;
    let _ = un.reload(&identity, &store, &secrets).await;
    assert!(identity.secret(&kid).is_some(), "usable at once");
    assert!(revocation::remembered(&ks).await.unwrap().is_empty());
    let identity = un.start(&store, &secrets).await.expect("restarts");
    assert!(identity.secret(&kid).is_some(), "and after a restart");
}

/// No held key published by the latest entry: refused at every start, saying
/// how to recover, with every key kept. `identity-import-log` still takes the
/// entry that publishes them, and the service then starts on the same keys.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn with_every_key_uncleared_an_appended_entry_recovers_the_service() {
    use crate::server::identity_import_log::import_own_log;
    let un = UnclearedFixture::new().await;
    let fx = &un.fx;
    // The latest entry gives the same ids to keys the service does not hold.
    let mut doc = fx.v1_doc();
    for (method, key) in doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip([&fx.op_ed, &fx.msg_x])
    {
        method["publicKeyMultibase"] = key.get_public_keymultibase().unwrap().into();
    }
    let log = fx.append(&un.bad, &doc).await;
    let store = fx.hosted_store(&fx.v1).await;
    let secrets = MockSecretStore::new(fx.level1_secrets());
    let before = secrets.snapshot();
    let running = un
        .start(&store, &secrets)
        .await
        .expect("on the first entry");

    // Found while running: signing stops, and nothing is destroyed.
    fx.host(&store, &log).await;
    let _ = un.reload(&running, &store, &secrets).await;
    assert!(running.signing_suspension().is_some());
    assert!(running.secret(&running.current().signing_kid).is_none());
    assert!(!ServiceIdentity::healthy(Some(&running), true));

    let (logged, _guard) = Captured::start();
    for when in ["start", "restart"] {
        assert!(un.start(&store, &secrets).await.is_none(), "{when}");
    }
    let text = logged.text();
    assert!(
        text.contains("refusing to start") && text.contains("append an entry"),
        "{text}"
    );
    assert_eq!(secrets.snapshot().signing_key, before.signing_key);
    assert_eq!(
        secrets.snapshot().key_agreement_key,
        before.key_agreement_key
    );

    let recovered = fx.append(&log, &fx.v1_doc()).await;
    import_own_log(
        &store,
        &secrets,
        &fx.did,
        &recovered,
        None,
        Default::default(),
    )
    .await
    .expect("the entry that recovers is taken");
    let _ = un.reload(&running, &store, &secrets).await;
    assert!(running.signing_suspension().is_none(), "resumes in place");
    assert!(running.secret(&running.current().signing_kid).is_some());
    assert!(ServiceIdentity::healthy(Some(&running), true));
    for when in ["start", "restart"] {
        let identity = un.start(&store, &secrets).await.expect(when);
        let current = identity.current();
        assert!(identity.secret(&current.signing_kid).is_some(), "{when}");
        assert!(identity.secret(&current.ka_kid).is_some(), "{when}");
        assert!(ServiceIdentity::healthy(Some(&identity), true), "{when}");
    }
}

/// New keys are imported before the log that publishes them, so no entry can
/// clear them yet: they are stored, suspended and said so, and the log import
/// then makes them usable. Without this an identity with an unreadable
/// revocation could never change its keys.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn new_keys_can_still_be_imported_and_then_published() {
    use crate::server::identity_import_log::import_own_log;
    use crate::server::key_import::{ImportFlags, InstallTarget, install_bundle};
    let un = UnclearedFixture::new().await;
    let fx = &un.fx;
    let store = fx.hosted_store(&un.bad).await;
    let secrets = MockSecretStore::new(fx.level1_secrets());
    let existing = secrets.snapshot();
    let document = fx.v1_doc();
    let target = InstallTarget {
        document: Some(&document),
        server_did: Some(&fx.did),
        now: now_epoch(),
        retain_secs: 3600,
    };
    let plan = install_bundle(
        &store,
        &secrets,
        &fx.bundle(),
        target,
        Some(&existing),
        &ImportFlags::default(),
    )
    .await
    .map_err(|e| panic!("{e}"))
    .unwrap();
    assert!(
        plan.notes.iter().any(|n| n.contains("suspended until")),
        "{:?}",
        plan.notes
    );

    let identity = un
        .start(&store, &secrets)
        .await
        .expect("on the current keys");
    let op_ed = fx.kid("op-ed");
    assert!(identity.secret(&fx.kid("msg-x")).is_none(), "not used yet");

    let raised = fx.raise(&un.bad, &fx.level2_doc()).await;
    import_own_log(&store, &secrets, &fx.did, &raised, None, Default::default())
        .await
        .expect("published");
    let identity = un.start(&store, &secrets).await.expect("on the new keys");
    assert_eq!(identity.current().signing_kid, op_ed);
    assert!(identity.secret(&op_ed).is_some());
    assert!(identity.secret(&fx.kid("msg-x")).is_some());
}

/// A key once revoked in a form that can be read stays revoked, whatever a
/// later entry publishes, beside an unreadable revocation too.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_readable_revocation_is_not_cleared_by_republishing_the_key() {
    let un = UnclearedFixture::new().await;
    let fx = &un.fx;
    let mut revoking = un.doc_with("extra", &fx.msg_x);
    let methods = revoking["verificationMethod"].as_array_mut().unwrap();
    methods.last_mut().unwrap()["revoked"] = "2026-12-26T00:00:00Z".into();
    let log = fx.append(&un.bad, &revoking).await;
    let log = fx.append(&log, &un.doc_with("extra", &fx.msg_x)).await;
    let set = RevokedSet::in_log(&log).unwrap();
    assert!(set.destroyable().contains_secret(&fx.msg_x));
    assert!(!set.contains_secret(&fx.old_ka));
}

/// A key the service's own hosted log revokes as a JWK is never loaded.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_hosted_log_revoking_by_jwk_is_followed() {
    use base64::Engine;
    let fx = RaiseFixture::new().await;
    let old = &fx.msg_x;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(old.get_public_bytes());
    let mut doc = fx.v1_doc();
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": fx.kid("old"), "type": "JsonWebKey", "controller": fx.did,
            "publicKeyJwk": { "kty": "OKP", "crv": "X25519", "x": x },
            "revoked": "2026-12-26T00:00:00Z",
        }));
    let store = fx.hosted_store(&fx.append(&fx.v1, &doc).await).await;
    let mut secrets = fx.level1_secrets();
    secrets.operating_keys = vec![crate::server::secret_store::OperatingKey {
        kid: fx.kid("old"),
        role: OperatingKeyRole::Messaging,
        key_type: vta_sdk::keys::KeyType::X25519,
        private: old.get_private_keymultibase().unwrap(),
    }]
    .into();
    let identity = load_identity(
        Some(&fx.did),
        None,
        ProtocolSet::default(),
        &secrets,
        &store,
    )
    .await
    .expect("loads");
    assert!(identity.secret(&fx.kid("old")).is_none());
    let door = RevokedSet::load_current(&store, &fx.did, false)
        .await
        .unwrap();
    assert!(door.destroyable().contains_secret(old));
}

/// MUST-1: a store failure on reload never leaves a revoked key live: the
/// document's revoked keys leave memory before the remembered set is read
/// or written, and the reload then fails closed.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_store_failure_on_reload_still_drops_the_revoked_keys() {
    let fx = RevokedFixture::new().await;
    fx.break_remembered().await;
    let result = fx
        .reload(&fx.doc(vec![fx.old_ka.get_public_keymultibase().unwrap()]))
        .await;
    assert!(result.is_err(), "fails closed: {result:?}");
    assert!(
        !fx.decrypts(&fx.old.ka_kid).await,
        "dropped from memory first"
    );
}

/// MUST-3: a revoked extra key-agreement key (an operating key) is purged
/// from the secret store, not only from memory.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revoked_operating_key_is_purged_from_the_secret_store() {
    let fx = RevokedFixture::new().await;
    let outcome = fx
        .reload(&fx.doc(vec![fx.extra.get_public_keymultibase().unwrap()]))
        .await
        .unwrap();
    assert_eq!(outcome, ReloadOutcome::Unchanged);
    assert!(!fx.decrypts(&format!("{DID}#extra")).await);
    assert!(fx.secret_store.snapshot().operating_keys.is_empty());
}

/// SHOULD-3: a reload that cannot read the document still enforces what the
/// remembered set says.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn an_unresolvable_reload_still_purges_remembered_revocations() {
    let fx = RevokedFixture::new().await;
    revocation::remember(
        &fx.store.keyspace(KS_IDENTITY).unwrap(),
        &RevokedSet::from_keys([fx.old_ka.get_public_keymultibase().unwrap()]),
    )
    .await
    .unwrap();
    // The DID is not hosted here and cannot be resolved offline.
    let outcome = reload_service_identity(
        &fx.identity,
        &fx.store,
        &fx.secret_store,
        fx.current.mediator_did.as_deref(),
        fx.current.protocols,
        3600,
    )
    .await
    .unwrap();
    assert_eq!(outcome, ReloadOutcome::Unresolvable);
    assert!(!fx.decrypts(&fx.old.ka_kid).await);
    assert!(fx.secret_store.snapshot().retired.is_empty());
    // And the generation record of a revoked key-agreement key is gone.
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    assert!(
        ks.get_raw(gen_key(fx.old.id)).await.unwrap().is_none(),
        "the revoked generation's record is deleted"
    );
}

/// SHOULD-2: boot purges the secret store at once, not at the first reload.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn boot_purges_remembered_revocations_from_the_secret_store() {
    let fx = RevokedFixture::new().await;
    revocation::remember(
        &fx.store.keyspace(KS_IDENTITY).unwrap(),
        &RevokedSet::from_keys([fx.old_ka.get_public_keymultibase().unwrap()]),
    )
    .await
    .unwrap();
    enforce_revocations_at_boot(
        Some(&fx.identity),
        &fx.store,
        Ok(Box::new(fx.secret_store.clone())),
    )
    .await;
    assert!(fx.secret_store.snapshot().retired.is_empty());
    assert_eq!(fx.secret_store.snapshot().operating_keys.len(), 1);
}

/// What a did:web document marking `keys` revoked states.
fn unverified(keys: &[&Secret]) -> RevokedSet {
    let did = "did:web:svc.example";
    let methods: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            serde_json::json!({
                "id": format!("{did}#m{i}"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
                "revoked": "2026-12-26T00:00:00Z",
            })
        })
        .collect();
    RevokedSet::in_document(
        Some(did),
        Some(&serde_json::json!({ "id": did, "verificationMethod": methods })),
    )
}

#[cfg(feature = "store-fjall")]
impl RevokedFixture {
    async fn restart(&self) -> Option<Arc<ServiceIdentity>> {
        let restarted = load_identity(
            Some(DID),
            self.current.mediator_did.as_deref(),
            self.current.protocols,
            &self.secret_store.snapshot(),
            &self.store,
        )
        .await;
        enforce_revocations_at_boot(
            restarted.as_deref(),
            &self.store,
            Ok(Box::new(self.secret_store.clone())),
        )
        .await;
        restarted
    }
}

/// A did:web document marking the current keys revoked suspends them: refused
/// at once and after a restart, signing stopped, health degraded, and every
/// one kept. A document that no longer says so changes nothing; an operator
/// lifting them does, from the next start.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_did_web_revocation_suspends_the_current_keys_until_an_operator_lifts_them() {
    let fx = RevokedFixture::new().await;
    let before = fx.secret_store.snapshot();
    let signing = fx.identity.secret(&fx.current.signing_kid).unwrap();
    let ka = fx.identity.secret(&fx.current.ka_kid).unwrap();
    let mut doc = fx.doc(Vec::new());
    doc.revoked = unverified(&[&signing, &ka, &fx.old_ka, &fx.extra]);

    let outcome = fx.reload(&doc).await.unwrap();
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { .. }),
        "{outcome:?}"
    );
    let extra_kid = format!("{DID}#extra");
    let kids = [
        &fx.current.signing_kid,
        &fx.current.ka_kid,
        &fx.old.ka_kid,
        &extra_kid,
    ];
    let kept = |when: &str| {
        let now = fx.secret_store.snapshot();
        assert_eq!(now.signing_key, before.signing_key, "{when}");
        assert_eq!(now.key_agreement_key, before.key_agreement_key, "{when}");
        assert_eq!(
            now.retired[0].key_agreement_key, before.retired[0].key_agreement_key,
            "{when}"
        );
        assert_eq!(now.operating_keys.len(), 1, "{when}");
    };
    kept("after the report");
    for kid in kids {
        assert!(!fx.decrypts(kid).await, "{kid} refused at once");
    }
    let why = fx.identity.signing_suspension().expect("suspended");
    assert!(why.contains("identity-lift-suspension"), "{why}");
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));

    // A later document that no longer says so resumes nothing.
    let _ = fx.reload(&fx.doc(Vec::new())).await.unwrap();
    assert!(fx.identity.signing_suspension().is_some());
    assert!(!fx.decrypts(&fx.current.signing_kid).await);

    // Nor does a restart.
    let restarted = fx.restart().await.expect("loads, without its keys");
    for kid in kids {
        assert!(restarted.secret(kid).is_none(), "{kid} after a restart");
    }
    assert!(restarted.signing_suspension().is_some());
    assert!(!ServiceIdentity::healthy(Some(&restarted), true));
    kept("after a restart");

    for key in [&signing, &ka, &fx.old_ka, &fx.extra] {
        revocation::lift_suspension(
            &fx.store,
            DID,
            None,
            &key.get_public_keymultibase().unwrap(),
        )
        .await
        .expect("lifted");
    }
    let restarted = fx.restart().await.expect("loads");
    for kid in kids {
        assert!(restarted.secret(kid).is_some(), "{kid} once lifted");
    }
    assert!(restarted.signing_suspension().is_none());
}

/// Verified evidence arriving after a suspension deletes the keys and the
/// retired generation, as if it had come first.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn verified_evidence_turns_a_suspension_into_deletion() {
    let fx = RevokedFixture::new().await;
    let signing = fx.identity.secret(&fx.current.signing_kid).unwrap();
    let mut doc = fx.doc(Vec::new());
    doc.revoked = unverified(&[&signing, &fx.old_ka, &fx.extra]);
    let _ = fx.reload(&doc).await.unwrap();
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    assert!(!fx.secret_store.snapshot().signing_key.is_empty());
    assert!(ks.get_raw(gen_key(fx.old.id)).await.unwrap().is_some());

    let publics: Vec<String> = [&signing, &fx.old_ka, &fx.extra]
        .map(|key| key.get_public_keymultibase().unwrap())
        .to_vec();
    let _ = fx.reload(&fx.doc(publics.clone())).await.unwrap();
    let after = fx.secret_store.snapshot();
    assert!(after.signing_key.is_empty(), "deleted");
    assert!(after.retired.is_empty() && after.operating_keys.is_empty());
    assert!(ks.get_raw(gen_key(fx.old.id)).await.unwrap().is_none());
    let why = fx.identity.signing_suspension().unwrap();
    assert!(why.contains("deleted"), "{why}");
    for key in &publics {
        assert!(
            revocation::lift_suspension(&fx.store, DID, None, key)
                .await
                .is_err(),
            "no longer an operator's to lift"
        );
    }
}

/// A rotation whose document also marks the outgoing key revoked, unverified:
/// the only copy of that key is in memory, and it is filed for the grace
/// period, refused, instead of being lost.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_suspended_outgoing_key_is_filed_and_never_loaded() {
    let fx = RevokedFixture::new().await;
    let ka = fx.identity.secret(&fx.current.ka_kid).unwrap();
    let new_ka = Secret::generate_x25519(None, None).unwrap();
    let mut secrets = fx.secret_store.snapshot();
    secrets.key_agreement_key = new_ka.get_private_keymultibase().unwrap();
    fx.secret_store.set(&secrets).await.unwrap();
    let mut doc = fx.doc(Vec::new());
    doc.ka_kid = format!("{DID}#z6LSnew");
    doc.ka_public_multibase = Some(new_ka.get_public_keymultibase().unwrap());
    doc.revoked = unverified(&[&ka]);

    let outcome = fx.reload(&doc).await.unwrap();
    assert!(
        matches!(outcome, ReloadOutcome::Rotated { .. }),
        "{outcome:?}"
    );
    let filed = fx.secret_store.snapshot();
    assert!(
        filed.retired.iter().any(|r| r.ka_kid == fx.current.ka_kid
            && r.key_agreement_key == ka.get_private_keymultibase().unwrap()),
        "kept"
    );
    assert!(!fx.decrypts(&fx.current.ka_kid).await, "and refused");
    assert!(fx.decrypts(&doc.ka_kid).await);
    let restarted = fx.restart().await.expect("loads");
    assert!(restarted.secret(&fx.current.ka_kid).is_none());
}

/// A damaged suspended row stops a start and fails a reload, which has
/// dropped what the document marks revoked first.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_damaged_suspension_refuses_to_start_or_reload() {
    let fx = RevokedFixture::new().await;
    fx.store
        .keyspace(KS_IDENTITY)
        .unwrap()
        .insert_raw(b"identity:suspended:damaged".to_vec(), Vec::new())
        .await
        .unwrap();
    let mut doc = fx.doc(Vec::new());
    doc.revoked = unverified(&[&fx.old_ka]);
    assert!(fx.reload(&doc).await.is_err());
    assert!(!fx.decrypts(&fx.old.ka_kid).await, "dropped first");
    assert!(fx.restart().await.is_none(), "refuses to start");
}

/// A document that suspends signing beside a revocation is remembered, before
/// or after it and of a known version or not: lifting the revocation leaves
/// it, for a document at least as new to end.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_document_that_suspended_signing_outlasts_a_lifted_revocation() {
    let unlisted = "the document does not list the signing key";
    for revoked_first in [true, false] {
        for version in [None, Some(3)] {
            let fx = RevokedFixture::new().await;
            let identity = &fx.identity;
            if !revoked_first {
                identity.suspend_signing(unlisted.into(), version).await;
            }
            identity.suspend_for_revocation(&["key agreement"]).await;
            if revoked_first {
                identity.suspend_signing(unlisted.into(), version).await;
            }
            assert!(identity.suspended_for_revocation());
            assert!(identity.signing_suspension().unwrap().contains("revokes"));

            // The service moves on to a generation whose keys it all holds.
            identity.live.write().unwrap().generations[0].id += 1;
            identity.lift_outgoing_revocation().await;
            assert!(!identity.suspended_for_revocation());
            assert_eq!(identity.signing_suspension().as_deref(), Some(unlisted));
            assert!(!identity.resume_signing(None).await);
            if let Some(v) = version {
                assert!(!identity.resume_signing(Some(v - 1)).await, "older");
            }
            assert!(identity.resume_signing(Some(3)).await);
        }
    }
}

/// With a halt beside a revocation, the one reason shown names every step.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_revocation_beside_a_halt_names_the_halts_step_too() {
    let fx = RevokedFixture::new().await;
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    let signing = fx.current.signing_public_multibase.clone().unwrap();
    super::super::revocation::remember_halted(&ks, &RevokedSet::from_keys([signing]))
        .await
        .unwrap();
    let ka = fx.identity.secret(&fx.current.ka_kid).unwrap();
    let _ = fx
        .reload(&fx.doc(vec![ka.get_public_keymultibase().unwrap()]))
        .await;
    let reason = fx.identity.signing_suspension().unwrap();
    assert!(reason.contains("revokes"), "{reason}");
    assert!(reason.contains("identity-clear-withdrawal"), "{reason}");
}

/// A document that revokes every key and lists none for use names no
/// identity, but what it revokes is still read: boot falls back on the stored
/// generation and must not load its keys.
#[tokio::test]
async fn a_document_revoking_every_key_still_states_them() {
    let did = "did:web:svc.example";
    let key = Secret::generate_ed25519(None, None);
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let document: affinidi_did_common::Document = serde_json::from_value(serde_json::json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
            "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
            "revoked": "2026-12-26T00:00:00Z",
        }],
    }))
    .unwrap();
    resolver.add_did_document(did, document).await;
    let (document, version) = network_document(did, &resolver, None).await.unwrap();
    assert_eq!(version, None, "nothing proves a did:web's version");
    let (identity, revoked) = screen_boot_document(did, &document, version, None);
    assert!(identity.is_err(), "and signing stops");
    assert!(revoked.is_suspended_only(&key.get_public_keymultibase().unwrap()));
}

/// LOW: pruning reads generations from the store too: a generation a CLI
/// rotation wrote, which this process has not loaded, keeps its retired
/// material; one nothing names, and expired, goes.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn pruning_keeps_material_a_stored_unloaded_generation_names() {
    let fx = RevokedFixture::new().await;
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    let (mut cli, _, cli_ka) = keyed_generation(7, "cli");
    cli.retired_at = Some(now_epoch());
    cli.expires_at = Some(now_epoch() + 3600);
    ks.insert(gen_key(cli.id), &cli).await.unwrap();
    let orphan_ka = Secret::generate_x25519(None, None).unwrap();
    let entry = |kid: &str, s: &Secret| RetiredKeys {
        ka_kid: kid.to_string(),
        key_agreement_key: s.get_private_keymultibase().unwrap(),
        signing_kid: String::new(),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at: None,
    };
    let mut secrets = fx.secret_store.snapshot();
    secrets.retired.push(entry(&cli.ka_kid, &cli_ka));
    secrets
        .retired
        .push(entry(&format!("{DID}#orphan"), &orphan_ka));
    assert!(fx.identity.generations().iter().all(|g| g.id != cli.id));
    prune_retired(&fx.identity, &fx.store, &mut secrets, now_epoch()).await;
    let kids: Vec<&str> = secrets.retired.iter().map(|r| r.ka_kid.as_str()).collect();
    assert!(kids.contains(&cli.ka_kid.as_str()), "{kids:?}");
    assert!(kids.contains(&fx.old.ka_kid.as_str()), "{kids:?}");
    assert!(!kids.iter().any(|k| k.ends_with("#orphan")), "{kids:?}");
}

// ---------------------------------------------------------------------------
// The key-agreement set, post-quantum signing keys, TSP decryption keys and
// coverage of what the document advertises
// ---------------------------------------------------------------------------

/// An operating key of `key_type` under `kid`, stored as the VTA's bundle
/// carries it.
fn held(
    kid: &str,
    role: OperatingKeyRole,
    key_type: vta_sdk::keys::KeyType,
    private: String,
) -> crate::server::secret_store::OperatingKey {
    crate::server::secret_store::OperatingKey {
        kid: kid.to_string(),
        role,
        key_type,
        private,
    }
}

/// An `MLKEM768-X25519` (X-Wing) TSP key under `kid`, and its private key as
/// a bundle stores it (the unprefixed seed, base64url).
fn xwing(kid: &str, seed: u8) -> (Secret, String) {
    let seed = [seed; 32];
    (
        Secret::generate_mlkem768_x25519(Some(kid), Some(&seed)),
        multibase::encode(multibase::Base::Base64Url, seed),
    )
}

fn method(secret: &Secret) -> MethodRef {
    MethodRef {
        kid: secret.id.clone(),
        public_multibase: Some(secret.get_public_keymultibase().unwrap()),
    }
}

fn sorted(mut methods: Vec<MethodRef>) -> Vec<MethodRef> {
    methods.sort();
    methods
}

/// A service at a hybrid posture: Ed25519 + ML-DSA-65 operational keys,
/// X25519 + ML-KEM-1024 + `MLKEM768-X25519` messaging keys, loaded from a
/// stored generation (as a restart does when the document cannot be read).
#[cfg(feature = "store-fjall")]
struct PqFixture {
    store: Store,
    current: IdentityGeneration,
    signing: Secret,
    ka: Secret,
    kem: Secret,
    xwing: Secret,
    op_pq: Secret,
    secret_store: MockSecretStore,
    identity: Arc<ServiceIdentity>,
}

#[cfg(feature = "store-fjall")]
impl PqFixture {
    async fn new() -> Self {
        use vta_sdk::keys::KeyType;
        let store = fjall_store().await;
        let ks = store.keyspace(KS_IDENTITY).unwrap();
        let (mut current, signing, ka) = keyed_generation(1, "cur");
        let kem = Secret::generate_ml_kem_1024(Some(&format!("{DID}#kem-a")), None);
        let (xwing, xwing_private) = xwing(&format!("{DID}#xwing-a"), 1);
        let op_pq = Secret::generate_ml_dsa_65(Some(&format!("{DID}#op-pq")), None);
        current.signing_public_multibase = Some(signing.get_public_keymultibase().unwrap());
        current.ka_public_multibase = Some(ka.get_public_keymultibase().unwrap());
        current.key_agreement_set = sorted(vec![method(&ka), method(&kem), method(&xwing)]);
        current.pq_signing_set = vec![method(&op_pq)];
        current.key_roles = true;
        save_current_generation(&store, &ks, &current)
            .await
            .unwrap();
        let mut secrets = server_secrets(&signing, &ka, Vec::new());
        secrets.operating_keys = vec![
            held(
                &kem.id,
                OperatingKeyRole::Messaging,
                KeyType::MlKem1024,
                kem.get_private_keymultibase().unwrap(),
            ),
            held(
                &xwing.id,
                OperatingKeyRole::Messaging,
                KeyType::MlKem768X25519,
                xwing_private,
            ),
            held(
                &op_pq.id,
                OperatingKeyRole::Operational,
                KeyType::MlDsa65,
                op_pq.get_private_keymultibase().unwrap(),
            ),
        ]
        .into();
        let identity = load_identity(
            Some(DID),
            current.mediator_did.as_deref(),
            current.protocols,
            &secrets,
            &store,
        )
        .await
        .expect("the stored generation loads");
        Self {
            store,
            current,
            signing,
            ka,
            kem,
            xwing,
            op_pq,
            secret_store: MockSecretStore::new(secrets),
            identity,
        }
    }

    /// The document of the current generation, with `key_agreement_set`.
    fn doc(&self, key_agreement_set: Vec<MethodRef>, revoked: Vec<String>) -> ResolvedIdentityDoc {
        ResolvedIdentityDoc {
            messaging: Default::default(),
            signing_kid: self.current.signing_kid.clone(),
            ka_kid: self.current.ka_kid.clone(),
            ka_public_multibase: self.current.ka_public_multibase.clone(),
            signing_public_multibase: self.current.signing_public_multibase.clone(),
            separates_keys_by_role: true,
            version: Some(2),
            key_agreement_set: sorted(key_agreement_set),
            pq_signing_set: self.current.pq_signing_set.clone(),
            required: Vec::new(),
            posture: None,
            revoked: RevokedSet::from_keys(revoked),
        }
    }

    async fn reload(&self, doc: &ResolvedIdentityDoc) -> ReloadOutcome {
        reload_against(
            &self.identity,
            &self.store,
            &self.secret_store,
            self.current.mediator_did.as_deref(),
            self.current.protocols,
            3600,
            doc,
        )
        .await
        .expect("reload")
    }

    async fn resolves(&self, kid: &str) -> bool {
        self.identity
            .secrets_resolver
            .get_secret(kid)
            .await
            .is_some()
    }
}

/// The key-agreement set is compared whole: a document that changes only an
/// ML-KEM key, X25519 unchanged, is a change of identity facts, not
/// "unchanged".
#[test]
fn a_change_of_only_a_post_quantum_key_agreement_key_reads_as_a_difference() {
    let ka = Secret::generate_x25519(Some(&format!("{DID}#x")), None).unwrap();
    let kem_a = Secret::generate_ml_kem_1024(Some(&format!("{DID}#kem")), None);
    let kem_b = Secret::generate_ml_kem_1024(Some(&format!("{DID}#kem")), None);
    let mut a = generation(1, &ka.id);
    a.ka_public_multibase = Some(ka.get_public_keymultibase().unwrap());
    a.key_agreement_set = sorted(vec![method(&ka), method(&kem_a)]);
    let mut b = a.clone();
    b.key_agreement_set = sorted(vec![method(&ka), method(&kem_b)]);
    assert!(
        !a.key_material_differs_from(&b),
        "the X25519 key is the same"
    );
    assert!(a.key_set_differs_from(&b));
    assert!(a.differs_from(&b), "a PQ-only rotation is not `unchanged`");
    assert!(!a.differs_from(&a.clone()));
}

/// The same for an extra key-agreement key the document drops while marking
/// it revoked, unverified: held over in the store, and never loaded.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_suspended_extra_key_is_held_over_and_never_loaded() {
    let fx = PqFixture::new().await;
    let mut secrets = fx.secret_store.snapshot();
    secrets.operating_keys.retain(|k| k.kid != fx.kem.id);
    fx.secret_store.set(&secrets).await.unwrap();
    let mut doc = fx.doc(vec![method(&fx.ka), method(&fx.xwing)], Vec::new());
    doc.revoked = unverified(&[&fx.kem]);
    let outcome = fx.reload(&doc).await;
    assert!(
        matches!(outcome, ReloadOutcome::KeySetChanged { held_over: 1, .. }),
        "{outcome:?}"
    );
    assert!(!fx.resolves(&fx.kem.id).await, "refused");
    let stored = fx.secret_store.snapshot();
    assert!(
        stored
            .retired
            .iter()
            .any(|r| r.operating_keys.iter().any(|k| k.kid == fx.kem.id)),
        "kept"
    );
}

/// A change of the document's posture reaches the proof verifier at the next
/// reload, whose keys did not change. Loaded from the store alone, the posture
/// is not known yet.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_reload_takes_the_posture_of_the_document() {
    use crate::server::own_posture::PostureState;
    use affinidi_did_common::posture::CryptoPosture;
    let fx = PqFixture::new().await;
    assert_eq!(fx.identity.own_posture().state(), PostureState::Unread);
    for (version, posture) in [(2, CryptoPosture::Hybrid), (3, CryptoPosture::Classical)] {
        let mut doc = fx.doc(fx.current.key_agreement_set.clone(), Vec::new());
        doc.version = Some(version);
        doc.posture = Some(posture);
        fx.reload(&doc).await;
        assert_eq!(
            fx.identity.own_posture().state(),
            PostureState::Known(posture)
        );
    }
}

/// W1: a rotation of only the post-quantum key-agreement keys is detected
/// and reloaded in place, without a generation rotation: the new keys load
/// into the resolver the listener shares, the outgoing ones are held over to
/// decrypt for the grace period, and TSP is told to decrypt with the
/// held-over X-Wing key (the document no longer lists it).
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_post_quantum_only_rotation_is_detected_and_reloads_in_place() {
    use vta_sdk::keys::KeyType;
    let fx = PqFixture::new().await;
    assert!(fx.resolves(&fx.kem.id).await && fx.resolves(&fx.xwing.id).await);
    assert!(
        fx.identity.tsp_decryption_kids().is_empty(),
        "every held key is listed"
    );

    // The VTA re-keys ML-KEM and X-Wing onto new kids; X25519 stays.
    let kem_b = Secret::generate_ml_kem_1024(Some(&format!("{DID}#kem-b")), None);
    let (xwing_b, xwing_b_private) = xwing(&format!("{DID}#xwing-b"), 2);
    let mut secrets = fx.secret_store.snapshot();
    secrets.operating_keys = vec![
        held(
            &kem_b.id,
            OperatingKeyRole::Messaging,
            KeyType::MlKem1024,
            kem_b.get_private_keymultibase().unwrap(),
        ),
        held(
            &xwing_b.id,
            OperatingKeyRole::Messaging,
            KeyType::MlKem768X25519,
            xwing_b_private,
        ),
        held(
            &fx.op_pq.id,
            OperatingKeyRole::Operational,
            KeyType::MlDsa65,
            fx.op_pq.get_private_keymultibase().unwrap(),
        ),
    ]
    .into();
    fx.secret_store.set(&secrets).await.unwrap();
    let doc = fx.doc(
        vec![method(&fx.ka), method(&kem_b), method(&xwing_b)],
        Vec::new(),
    );

    let outcome = fx.reload(&doc).await;
    assert_eq!(
        outcome,
        ReloadOutcome::KeySetChanged {
            generation: fx.current.id,
            metadata_changed: false,
            held_over: 2,
        },
        "no generation rotation: the X25519 kid did not move"
    );
    assert_eq!(fx.identity.current().id, fx.current.id);
    assert_eq!(
        fx.identity.current().key_agreement_set,
        doc.key_agreement_set
    );
    assert_eq!(fx.identity.generations().len(), 1);
    for kid in [&fx.ka.id, &kem_b.id, &xwing_b.id, &fx.kem.id, &fx.xwing.id] {
        assert!(fx.resolves(kid).await, "{kid} decrypts");
    }
    // Held over in the store too, so a restart keeps decrypting.
    let stored = fx.secret_store.snapshot();
    let entry = stored
        .retired
        .iter()
        .find(|r| r.operating_keys.iter().any(|k| k.kid == fx.xwing.id))
        .expect("the outgoing keys are filed");
    assert!(entry.expires_at.is_some_and(|at| at > now_epoch()));
    assert!(entry.operating_keys.iter().any(|k| k.kid == fx.kem.id));
    // TSP: only X25519 and X-Wing keys the document does not list.
    assert_eq!(fx.identity.tsp_decryption_kids(), vec![fx.xwing.id.clone()]);

    // The same document again changes nothing.
    assert_eq!(fx.reload(&doc).await, ReloadOutcome::Unchanged);

    // Revoked: the held-over key stops decrypting at once, TSP stops naming
    // it, and the store no longer holds it.
    let revoked = fx.xwing.get_public_keymultibase().unwrap();
    let doc = fx.doc(
        vec![method(&fx.ka), method(&kem_b), method(&xwing_b)],
        vec![revoked.clone()],
    );
    fx.reload(&doc).await;
    assert!(
        !fx.resolves(&fx.xwing.id).await,
        "a revoked key never decrypts"
    );
    assert!(fx.identity.tsp_decryption_kids().is_empty());
    assert!(
        !fx.secret_store
            .snapshot()
            .retired
            .iter()
            .flat_map(|r| r.operating_keys.iter())
            .any(|k| k.kid == fx.xwing.id),
        "deleted from the store"
    );
    assert!(
        fx.resolves(&fx.kem.id).await,
        "the other held-over key stays"
    );
}

/// A staged key (held ahead of the document that will publish it) and a
/// retired generation's key are named for TSP; a revoked key never is, and
/// neither is an ML-KEM-1024 key (DIDComm only) or a key of another DID.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn tsp_decryption_kids_name_held_keys_the_document_does_not_list() {
    let fx = PqFixture::new().await;
    let (staged, _) = xwing(&format!("{DID}#xwing-next"), 3);
    let retired_x = Secret::generate_x25519(Some(&format!("{DID}#z6LSold")), None).unwrap();
    let foreign = Secret::generate_x25519(Some("did:example:other#x"), None).unwrap();
    {
        let mut live = fx.identity.live.write().unwrap();
        let mut old = generation(0, &retired_x.id);
        old.retired_at = Some(1);
        old.expires_at = Some(u64::MAX);
        live.generations.push(old);
        live.secrets
            .extend([staged.clone(), retired_x.clone(), foreign]);
    }
    let mut want = vec![staged.id.clone(), retired_x.id.clone()];
    want.sort();
    assert_eq!(fx.identity.tsp_decryption_kids(), want);

    drop_revoked_live(
        &fx.identity,
        &RevokedSet::from_keys([staged.get_public_keymultibase().unwrap()]),
    )
    .await;
    assert_eq!(
        fx.identity.tsp_decryption_kids(),
        vec![retired_x.id.clone()]
    );
}

/// The ML-DSA-65 operational key the document lists loads beside the
/// Ed25519 signing key (TSP signs hybrid with it); one it does not list, a
/// revoked one, one under another public key and a retired generation's never
/// do. Suspending signing withholds it with the signing key.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_ml_dsa_65_operational_key_is_loaded_and_suspended_with_signing() {
    let fx = PqFixture::new().await;
    assert!(fx.resolves(&fx.op_pq.id).await, "loaded at boot");
    assert!(fx.identity.secrets().iter().any(|s| s.id == fx.op_pq.id));

    let secrets = fx.secret_store.snapshot();
    let ids = |g: &IdentityGeneration, revoked: &RevokedSet| -> Vec<String> {
        secrets_for(g, &secrets, revoked)
            .iter()
            .map(|s| s.id.clone())
            .collect()
    };
    assert!(ids(&fx.current, &RevokedSet::default()).contains(&fx.op_pq.id));
    let mut unlisted = fx.current.clone();
    unlisted.pq_signing_set.clear();
    assert!(!ids(&unlisted, &RevokedSet::default()).contains(&fx.op_pq.id));
    let mut other_key = fx.current.clone();
    other_key.pq_signing_set[0].public_multibase = Some(
        Secret::generate_ml_dsa_65(None, None)
            .get_public_keymultibase()
            .unwrap(),
    );
    assert!(!ids(&other_key, &RevokedSet::default()).contains(&fx.op_pq.id));
    let revoked = RevokedSet::from_keys([fx.op_pq.get_public_keymultibase().unwrap()]);
    assert!(!ids(&fx.current, &revoked).contains(&fx.op_pq.id));
    let mut retired = fx.current.clone();
    retired.retired_at = Some(1);
    assert!(secrets_for(&retired, &secrets, &RevokedSet::default()).is_empty());

    fx.identity.suspend_signing("test".into(), Some(3)).await;
    assert!(!fx.resolves(&fx.op_pq.id).await, "withheld while suspended");
    assert!(!fx.resolves(&fx.signing.id).await);
    assert!(!fx.identity.secrets().iter().any(|s| s.id == fx.op_pq.id));
    assert!(fx.identity.resume_signing(Some(3)).await);
    assert!(fx.resolves(&fx.op_pq.id).await, "restored on resume");
}

/// The document's advertised keys, read off its services and roles.
#[test]
fn required_keys_follow_what_the_document_advertises() {
    let kid = |f: &str| format!("{DID}#{f}");
    let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
    let x = Secret::generate_x25519(None, None).unwrap();
    let kem = Secret::generate_ml_kem_1024(None, None);
    let kem_revoked = Secret::generate_ml_kem_1024(None, None);
    let (xw, _) = xwing("x", 4);
    let op = Secret::generate_ml_dsa_65(None, None);
    let att = Secret::generate_ml_dsa_44(None, None);
    let vm = |f: &str, s: &Secret| {
        serde_json::json!({ "id": kid(f), "type": "Multikey", "controller": DID,
                            "publicKeyMultibase": pk(s) })
    };
    let mut revoked_vm = vm("kem-old", &kem_revoked);
    revoked_vm["revoked"] = serde_json::json!("2026-12-01T00:00:00Z");
    let document = serde_json::json!({
        "id": DID,
        "verificationMethod": [vm("x", &x), vm("kem", &kem), revoked_vm, vm("xw", &xw),
                               vm("op", &op), vm("att", &att)],
        "authentication": [kid("op")],
        "assertionMethod": [kid("att")],
        "keyAgreement": [kid("x"), kid("kem"), kid("kem-old"), kid("xw")],
        "keyRoles": { "operational": [kid("op")], "attestation": [kid("att")],
                      "messaging": [kid("x"), kid("kem"), kid("xw")] },
        "service": [
            { "id": "#didcomm", "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": "did:web:mediator.example",
                                    "accept": ["didcomm/v2", "didcomm/v2;env=pq-hybrid"] }] },
            { "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "did:web:mediator.example",
              "encryptionKey": "#xw" },
        ],
    });
    let required: Vec<String> = required_keys(DID, &document)
        .into_iter()
        .map(|r| r.kid)
        .collect();
    assert_eq!(required, vec![kid("kem"), kid("xw"), kid("op")]);

    // Plain DIDComm accepts no ML-KEM key; a TSP service naming none seals to
    // the first X-Wing key.
    let mut plain = document.clone();
    plain["service"][0]["serviceEndpoint"][0]["accept"] = serde_json::json!(["didcomm/v2"]);
    plain["service"][1]
        .as_object_mut()
        .unwrap()
        .remove("encryptionKey");
    let required: Vec<String> = required_keys(DID, &plain)
        .into_iter()
        .map(|r| r.kid)
        .collect();
    assert_eq!(required, vec![kid("xw"), kid("op")]);

    // The public key each required key is held to is the document's.
    let required = required_keys(DID, &document);
    assert_eq!(
        required[0].public_multibase.as_deref(),
        Some(pk(&kem).as_str())
    );

    // No TSPTransport service: TSP signs nothing, so no ML-DSA key is
    // required. An ML-DSA-44 operational key never is (the SDK signs with
    // ML-DSA-65 only).
    let mut no_tsp = document.clone();
    no_tsp["service"].as_array_mut().unwrap().truncate(1);
    let required: Vec<String> = required_keys(DID, &no_tsp)
        .into_iter()
        .map(|r| r.kid)
        .collect();
    assert_eq!(required, vec![kid("kem")]);
    let mut op44 = document.clone();
    op44["verificationMethod"][4] = vm("op", &Secret::generate_ml_dsa_44(None, None));
    let required: Vec<String> = required_keys(DID, &op44)
        .into_iter()
        .map(|r| r.kid)
        .collect();
    assert_eq!(required, vec![kid("kem"), kid("xw")]);

    // Every TSPTransport service is read.
    let (xw2, _) = xwing("x2", 5);
    let mut two_tsp = document.clone();
    two_tsp["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(vm("xw2", &xw2));
    two_tsp["keyAgreement"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(kid("xw2")));
    two_tsp["service"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            { "id": "#tsp2", "type": "TSPTransport", "serviceEndpoint": "did:web:m2.example",
              "encryptionKey": "#xw2" }
        ));
    let required: Vec<String> = required_keys(DID, &two_tsp)
        .into_iter()
        .map(|r| r.kid)
        .collect();
    assert_eq!(required, vec![kid("kem"), kid("xw"), kid("xw2"), kid("op")]);

    let resolved = kids_from_document(DID, &document).expect("names keys");
    assert_eq!(resolved.key_agreement_set.len(), 4);
    assert_eq!(
        resolved.pq_signing_set.len(),
        1,
        "never the attestation key"
    );
    assert_eq!(resolved.pq_signing_set[0].kid, kid("op"));
}

/// W1: a key the document advertises but the service does not hold degrades
/// health, and a reload that loads it restores it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn advertising_a_key_that_is_not_held_degrades_health() {
    let fx = PqFixture::new().await;
    assert!(ServiceIdentity::healthy(Some(&fx.identity), true));
    let missing = format!("{DID}#kem-unheld");
    let mut doc = fx.doc(
        vec![method(&fx.ka), method(&fx.kem), method(&fx.xwing)],
        Vec::new(),
    );
    doc.required = vec![
        RequiredKey {
            kid: fx.kem.id.clone(),
            public_multibase: Some(fx.kem.get_public_keymultibase().unwrap()),
            why: "held",
        },
        RequiredKey {
            kid: missing.clone(),
            public_multibase: None,
            why: "the DIDCommMessaging service accepts didcomm/v2;env=pq-hybrid",
        },
    ];
    fx.reload(&doc).await;
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));
    let gaps = fx.identity.coverage_gaps();
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].starts_with(&missing), "{gaps:?}");

    doc.required.pop();
    fx.reload(&doc).await;
    assert!(fx.identity.coverage_gaps().is_empty());
    assert!(ServiceIdentity::healthy(Some(&fx.identity), true));

    // A held secret under the kid, but another key than the document gives:
    // senders seal to the document's key, which nothing held opens.
    let (other_xwing, _) = xwing("x", 9);
    doc.required = vec![RequiredKey {
        kid: fx.xwing.id.clone(),
        public_multibase: Some(other_xwing.get_public_keymultibase().unwrap()),
        why: "the TSPTransport service names it as its encryptionKey",
    }];
    fx.reload(&doc).await;
    assert_eq!(
        fx.identity.coverage_gaps().len(),
        1,
        "compared by key, not kid"
    );
    assert!(!ServiceIdentity::healthy(Some(&fx.identity), true));

    // A change that reads no document (an expiry sweep, an early retirement)
    // is held to what the document last read advertises.
    doc.required = vec![RequiredKey {
        kid: fx.xwing.id.clone(),
        public_multibase: Some(fx.xwing.get_public_keymultibase().unwrap()),
        why: "held",
    }];
    fx.reload(&doc).await;
    assert!(fx.identity.coverage_gaps().is_empty());
    fx.identity
        .live
        .write()
        .unwrap()
        .secrets
        .retain(|s| s.id != fx.xwing.id);
    fx.identity.recheck_coverage();
    assert_eq!(fx.identity.coverage_gaps().len(), 1);
}

/// The listener shares the identity's secrets resolver: a key the identity
/// drops is gone from the connection's resolver at once, with no rebuild and
/// no copy for a reconnect to put back.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_listener_shares_the_identitys_secrets_resolver() {
    use affinidi_secrets_resolver::SecretsResolver;
    let fx = PqFixture::new().await;
    let config = crate::server::didcomm_profile::listener_tdk_config(&fx.identity).unwrap();
    let shared = affinidi_tdk_common::TDKSharedState::new(config)
        .await
        .unwrap();
    assert!(
        shared
            .secrets_resolver()
            .get_secret(&fx.kem.id)
            .await
            .is_some()
    );
    drop_revoked_live(
        &fx.identity,
        &RevokedSet::from_keys([fx.kem.get_public_keymultibase().unwrap()]),
    )
    .await;
    assert!(
        shared
            .secrets_resolver()
            .get_secret(&fx.kem.id)
            .await
            .is_none(),
        "a refused key answers not found, so a receive skips it"
    );
}

/// A service-side messaging connection on the identity's shared resolvers:
/// an ATM with the listener's TDK configuration and the identity's profile
/// registered under `alias`, as `didcomm-service` builds one per connect.
#[cfg(feature = "store-fjall")]
async fn service_connection(
    identity: &ServiceIdentity,
    alias: &str,
) -> (
    affinidi_messaging_sdk::ATM,
    Arc<affinidi_messaging_sdk::profiles::ATMProfile>,
) {
    use affinidi_messaging_sdk::{ATM, config::ATMConfigBuilder, profiles::ATMProfile};
    let config = crate::server::didcomm_profile::listener_tdk_config(identity).unwrap();
    let tdk = Arc::new(
        affinidi_tdk_common::TDKSharedState::new(config)
            .await
            .unwrap(),
    );
    let atm = ATM::new(
        ATMConfigBuilder::default()
            .with_tsp_relationship_gating(false)
            .build()
            .unwrap(),
        tdk,
    )
    .await
    .unwrap();
    let profile = ATMProfile::new(
        &atm,
        Some(alias.into()),
        identity.did.clone(),
        Some(test_mediator()),
    )
    .await
    .unwrap();
    let profile = atm.profile_add(&profile, false).await.unwrap();
    (atm, profile)
}

/// A mediator DID that resolves offline (a `did:key`): a profile needs one,
/// and nothing here connects to it.
fn test_mediator() -> String {
    format!(
        "did:key:{}",
        Secret::generate_ed25519(None, Some(&[7u8; 32]))
            .get_public_keymultibase()
            .unwrap()
    )
}

/// A connection is registered once per profile, keyed by alias: the same
/// alias on a new ATM (a reconnect) replaces the entry and releases the old
/// ATM; another listener's alias stays (no eviction); a profile of another
/// DID is never taken; a drain's entry goes when it stops.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn tsp_connections_are_keyed_by_alias_and_replaced_on_reconnect() {
    use affinidi_messaging_sdk::profiles::ATMProfile;
    let fx = PqFixture::new().await;

    let (first, profile) = service_connection(&fx.identity, "server").await;
    fx.identity.attach_messaging(&first, &profile).await;
    fx.identity.attach_messaging(&first, &profile).await;
    assert_eq!(fx.identity.messaging_aliases(), vec!["server".to_string()]);

    let other = ATMProfile::new(&first, Some("o".into()), "did:example:other".into(), None)
        .await
        .unwrap();
    let other = first.profile_add(&other, false).await.unwrap();
    assert!(
        !fx.identity.attach_messaging(&first, &other).await,
        "a profile of another DID is refused before `register_connection`"
    );
    assert_eq!(
        fx.identity.messaging_aliases(),
        vec!["server".to_string()],
        "another DID's profile is not ours"
    );

    let (drain, drain_profile) = service_connection(&fx.identity, "server-drain-0").await;
    fx.identity.attach_messaging(&drain, &drain_profile).await;

    // The framework reconnects: a new ATM, the same alias. A connection with
    // no live transport (none here: nothing connects) does not replace the
    // registered one; a live one does.
    let (second, reconnected) = service_connection(&fx.identity, "server").await;
    assert!(
        !transport_alive(&reconnected).await,
        "no websocket: not alive"
    );
    fx.identity.attach_messaging(&second, &reconnected).await;
    {
        let targets = fx.identity.messaging.lock().unwrap();
        assert!(
            targets["server"].is(&profile),
            "a dead connection replaces nothing"
        );
    }
    fx.identity
        .register_connection(&second, &reconnected, true)
        .await;
    assert_eq!(
        fx.identity.messaging_aliases(),
        vec!["server".to_string(), "server-drain-0".to_string()],
        "the reconnect replaced its own entry and evicted no other listener"
    );
    {
        let targets = fx.identity.messaging.lock().unwrap();
        assert!(targets["server"].is(&reconnected), "the new connection");
    }
    // The old ATM's entry is gone, so the identity holds no clone of it.
    assert!(
        !fx.identity
            .messaging
            .lock()
            .unwrap()
            .values()
            .any(|t| t.is(&profile)),
        "the dead ATM is released"
    );

    fx.identity.forget_connection("server-drain-0");
    assert_eq!(fx.identity.messaging_aliases(), vec!["server".to_string()]);
}

/// End to end, no mediator: a real TSP X-Wing frame, sealed by another
/// party's ATM to a key the service's current document no longer lists (a
/// held-over key after a post-quantum-only rotation) and to a key not yet
/// published (staged), opens through the service's own ATM once the
/// connection is registered and the kids named. A revoked key's frame is
/// refused. A reconnect gets a new ATM, which names nothing until it is
/// registered: a frame to an unlisted key it receives first is not opened
/// (in service, the mediator has acked it, so it is lost); after
/// registration it is.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn tsp_frames_to_held_keys_open_through_the_services_atm() {
    use affinidi_messaging_sdk::{ATM, config::ATMConfigBuilder, profiles::ATMProfile};
    use vta_sdk::keys::KeyType;
    let fx = PqFixture::new().await;

    // The post-quantum-only rotation: X-Wing moves to xwing-b, xwing-a is held
    // over.
    let (xwing_b, xwing_b_private) = xwing(&format!("{DID}#xwing-b"), 2);
    let mut secrets = fx.secret_store.snapshot();
    secrets.operating_keys = vec![
        held(
            &fx.kem.id,
            OperatingKeyRole::Messaging,
            KeyType::MlKem1024,
            fx.kem.get_private_keymultibase().unwrap(),
        ),
        held(
            &xwing_b.id,
            OperatingKeyRole::Messaging,
            KeyType::MlKem768X25519,
            xwing_b_private,
        ),
    ]
    .into();
    fx.secret_store.set(&secrets).await.unwrap();
    let outcome = fx
        .reload(&fx.doc(
            vec![method(&fx.ka), method(&fx.kem), method(&xwing_b)],
            Vec::new(),
        ))
        .await;
    assert!(matches!(
        outcome,
        ReloadOutcome::KeySetChanged { held_over: 1, .. }
    ));
    // A staged X-Wing key: held ahead of the document that will publish it.
    let (staged, _) = xwing(&format!("{DID}#xwing-next"), 3);
    fx.identity
        .live
        .write()
        .unwrap()
        .secrets
        .push(staged.clone());
    fx.identity.secrets_resolver.insert(staged.clone()).await;

    let pk = |s: &Secret| s.get_public_keymultibase().unwrap();
    let vm = |did: &str, s: &Secret| {
        serde_json::json!({ "id": s.id, "type": "Multikey", "controller": did,
                            "publicKeyMultibase": pk(s) })
    };
    // The service's document as a sender may hold it, sealing to `xwing`.
    let service_doc = |xwing: &Secret| -> affinidi_did_common::Document {
        serde_json::from_value(serde_json::json!({
            "id": DID,
            "verificationMethod": [vm(DID, &fx.signing), vm(DID, &fx.ka), vm(DID, xwing)],
            "authentication": [fx.signing.id],
            "keyAgreement": [fx.ka.id, xwing.id],
        }))
        .unwrap()
    };

    // The sender: its own DID, keys and resolver.
    let sender_did = "did:webvh:example:sender";
    let sender_sign = Secret::generate_ed25519(Some(&format!("{sender_did}#sign")), None);
    let sender_ka = Secret::generate_x25519(Some(&format!("{sender_did}#ka")), None).unwrap();
    let sender_doc: affinidi_did_common::Document = serde_json::from_value(serde_json::json!({
        "id": sender_did,
        "verificationMethod": [vm(sender_did, &sender_sign), vm(sender_did, &sender_ka)],
        "authentication": [sender_sign.id],
        "keyAgreement": [sender_ka.id],
    }))
    .unwrap();
    let mut sender_resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    sender_resolver
        .add_did_document(sender_did, sender_doc.clone())
        .await;
    let (sender_secrets, _handle) = ThreadedSecretsResolver::new(None).await;
    sender_secrets.insert(sender_sign.clone()).await;
    sender_secrets.insert(sender_ka.clone()).await;
    let sender_tdk = affinidi_tdk_common::config::TDKConfig::builder()
        .with_load_environment(false)
        .with_use_atm(false)
        .with_secrets_resolver(sender_secrets)
        .with_did_resolver(sender_resolver.clone())
        .build()
        .unwrap();
    let sender_atm = ATM::new(
        ATMConfigBuilder::default().build().unwrap(),
        Arc::new(
            affinidi_tdk_common::TDKSharedState::new(sender_tdk)
                .await
                .unwrap(),
        ),
    )
    .await
    .unwrap();
    let sender = ATMProfile::new(
        &sender_atm,
        Some("sender".into()),
        sender_did.into(),
        Some(test_mediator()),
    )
    .await
    .unwrap();
    let sender = sender_atm.profile_add(&sender, false).await.unwrap();
    let seal_to = |xwing: Secret, payload: &'static [u8]| {
        let mut resolver = sender_resolver.clone();
        let atm = sender_atm.clone();
        let sender = sender.clone();
        let doc = service_doc(&xwing);
        async move {
            resolver.remove(DID).await;
            resolver.add_did_document(DID, doc).await;
            atm.tsp().pack(&sender, DID, payload).await.unwrap()
        }
    };

    // The service resolves its own current document (xwing-b) and the
    // sender's.
    let mut service_resolver = fx.identity.did_resolver.clone();
    service_resolver
        .add_did_document(DID, service_doc(&xwing_b))
        .await;
    service_resolver
        .add_did_document(sender_did, sender_doc)
        .await;

    let held_over_frame = seal_to(fx.xwing.clone(), b"to the held-over key").await;
    let staged_frame = seal_to(staged.clone(), b"to the staged key").await;
    let listed_frame = seal_to(xwing_b.clone(), b"to the listed key").await;

    let (atm, profile) = service_connection(&fx.identity, "server").await;
    // Before the connection is registered: only the listed key opens.
    assert_eq!(
        atm.tsp()
            .unpack_bytes(&profile, &listed_frame)
            .await
            .unwrap()
            .0,
        b"to the listed key"
    );
    assert!(
        atm.tsp()
            .unpack_bytes(&profile, &held_over_frame)
            .await
            .is_err(),
        "no kid named yet: an unlisted key is not tried"
    );

    // The on-connect hook, as the messaging framework runs it on a new
    // listener ATM before the listener receives anything.
    crate::server::didcomm_profile::on_listener_connect(Some(&fx.identity), &atm, &profile)
        .await
        .expect("the hook registers the connection");
    let mut named = vec![fx.xwing.id.clone(), staged.id.clone()];
    named.sort();
    assert_eq!(fx.identity.tsp_decryption_kids(), named);
    for (frame, payload) in [
        (&held_over_frame, &b"to the held-over key"[..]),
        (&staged_frame, &b"to the staged key"[..]),
    ] {
        let (opened, from) = atm.tsp().unpack_bytes(&profile, frame).await.unwrap();
        assert_eq!(opened, payload);
        assert_eq!(from, sender_did);
    }

    // Revoked: the held-over key leaves the resolver at once. Even while the
    // connection's list still names it (the push has not run yet), the
    // resolver refuses it, so the frame does not open: what makes a stale
    // list harmless.
    drop_revoked_live(&fx.identity, &RevokedSet::from_keys([pk(&fx.xwing)])).await;
    assert!(
        atm.tsp()
            .unpack_bytes(&profile, &held_over_frame)
            .await
            .is_err(),
        "a named but revoked kid is refused by the resolver"
    );
    fx.identity.apply_tsp_decryption_kids().await;
    assert_eq!(fx.identity.tsp_decryption_kids(), vec![staged.id.clone()]);
    assert!(
        atm.tsp()
            .unpack_bytes(&profile, &held_over_frame)
            .await
            .is_err(),
        "a revoked key never opens a frame"
    );

    // A reconnect: a new ATM under the same alias names nothing until it is
    // registered, then the staged key opens again.
    let (atm2, profile2) = service_connection(&fx.identity, "server").await;
    assert!(
        atm2.tsp()
            .unpack_bytes(&profile2, &staged_frame)
            .await
            .is_err()
    );
    // The hook refuses to let a connection with no live transport (none
    // here: nothing connects) replace the registered one, which fails the
    // connect attempt for a retry; a live restart is registered.
    assert!(
        crate::server::didcomm_profile::on_listener_connect(Some(&fx.identity), &atm2, &profile2)
            .await
            .is_err()
    );
    assert!(
        fx.identity
            .register_connection(&atm2, &profile2, true)
            .await
    );
    assert_eq!(
        atm2.tsp()
            .unpack_bytes(&profile2, &staged_frame)
            .await
            .unwrap()
            .0,
        b"to the staged key"
    );
    assert!(
        atm2.tsp()
            .unpack_bytes(&profile2, &held_over_frame)
            .await
            .is_err()
    );

    // An older list never lands over a newer one: a connection that has
    // taken a later list (forced here) skips a push computed before it, so a
    // key staged since is not named until a newer push.
    let (staged2, _) = xwing(&format!("{DID}#xwing-next-2"), 4);
    let staged2_frame = seal_to(staged2.clone(), b"to the second staged key").await;
    fx.identity
        .live
        .write()
        .unwrap()
        .secrets
        .push(staged2.clone());
    fx.identity.secrets_resolver.insert(staged2.clone()).await;
    let target = fx.identity.messaging.lock().unwrap()["server"].clone();
    *target.pushed.lock().await = u64::MAX;
    fx.identity.apply_tsp_decryption_kids().await;
    assert!(
        atm2.tsp()
            .unpack_bytes(&profile2, &staged2_frame)
            .await
            .is_err(),
        "the stale push was skipped"
    );
    *target.pushed.lock().await = 0;
    fx.identity.apply_tsp_decryption_kids().await;
    assert_eq!(
        atm2.tsp()
            .unpack_bytes(&profile2, &staged2_frame)
            .await
            .unwrap()
            .0,
        b"to the second staged key"
    );
}

/// A replacing registration whose connection takes no list (its profile is
/// gone from its ATM) puts back the entry it displaced, rather than leave the
/// alias empty.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_failed_replacement_restores_the_displaced_connection() {
    let fx = PqFixture::new().await;
    let (first, profile) = service_connection(&fx.identity, "server").await;
    fx.identity.attach_messaging(&first, &profile).await;

    let (second, gone) = service_connection(&fx.identity, "server").await;
    second.profile_remove("server").await.unwrap();
    fx.identity.register_connection(&second, &gone, true).await;
    let targets = fx.identity.messaging.lock().unwrap();
    assert!(
        targets["server"].is(&profile),
        "the live connection is back under its alias"
    );
}

/// A registration is reported only once its push has landed: a concurrent
/// registration of the same connection, arriving while the first push is in
/// flight, waits for it, and reports false when it fails and the entry is
/// rolled back (rather than true off the tentative entry), true when it
/// lands. The first push is held open and then failed (or released) through
/// the injection seam; the runtime is single-threaded, so the second caller
/// is parked on the connection's lock before the push is released.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_concurrent_registration_waits_for_the_first_push() {
    use tokio::sync::oneshot;
    let fx = PqFixture::new().await;

    for lands in [false, true] {
        let (atm, profile) = service_connection(&fx.identity, "server").await;
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let first = {
            let identity = fx.identity.clone();
            let pusher = fx.identity.clone();
            let (atm, profile) = (atm.clone(), profile.clone());
            tokio::spawn(async move {
                identity
                    .register_connection_with(
                        &atm,
                        &profile,
                        true,
                        async move |target: &MessagingTarget, pushed: &mut u64| {
                            started_tx.send(()).unwrap();
                            release_rx.await.unwrap();
                            lands && pusher.push_locked(target, pushed).await
                        },
                    )
                    .await
            })
        };
        started_rx.await.unwrap();
        assert!(
            fx.identity.messaging.lock().unwrap()["server"].is(&profile),
            "the tentative entry is published while its push runs"
        );

        let second = {
            let identity = fx.identity.clone();
            let (atm, profile) = (atm.clone(), profile.clone());
            tokio::spawn(async move { identity.attach_messaging(&atm, &profile).await })
        };
        let direct = {
            let identity = fx.identity.clone();
            let (atm, profile) = (atm.clone(), profile.clone());
            tokio::spawn(async move { identity.register_connection(&atm, &profile, true).await })
        };
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !second.is_finished() && !direct.is_finished(),
            "neither concurrent caller reports before the first push settles"
        );

        release_tx.send(()).unwrap();
        assert_eq!(first.await.unwrap(), lands);
        assert_eq!(
            second.await.unwrap(),
            lands,
            "attach_messaging reports the first push's outcome"
        );
        assert_eq!(
            direct.await.unwrap(),
            lands,
            "register_connection reports the first push's outcome"
        );
        let registered = fx
            .identity
            .messaging
            .lock()
            .unwrap()
            .get("server")
            .is_some_and(|t| t.is(&profile));
        assert_eq!(registered, lands, "a failed first push leaves no entry");
        fx.identity.messaging.lock().unwrap().clear();
    }
}

/// A post-quantum key re-issued under its own kid cannot be held over (a kid
/// names one key): it is reported as not held over, and the old private key
/// is not kept in the store, where nothing could load it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_same_kid_re_key_is_not_held_over() {
    use vta_sdk::keys::KeyType;
    let fx = PqFixture::new().await;
    let kem_new = Secret::generate_ml_kem_1024(Some(&fx.kem.id), None);
    let mut secrets = fx.secret_store.snapshot();
    let old_private = fx.kem.get_private_keymultibase().unwrap();
    for key in secrets.operating_keys.iter_mut() {
        if key.kid == fx.kem.id {
            key.private = kem_new.get_private_keymultibase().unwrap();
            key.key_type = KeyType::MlKem1024;
        }
    }
    fx.secret_store.set(&secrets).await.unwrap();
    let outcome = fx
        .reload(&fx.doc(
            vec![method(&fx.ka), method(&kem_new), method(&fx.xwing)],
            Vec::new(),
        ))
        .await;
    assert_eq!(
        outcome,
        ReloadOutcome::KeySetChanged {
            generation: fx.current.id,
            metadata_changed: false,
            held_over: 0,
        }
    );
    let stored = fx.secret_store.snapshot();
    assert!(
        !stored
            .retired
            .iter()
            .flat_map(|r| r.operating_keys.iter())
            .any(|k| k.private == old_private),
        "the old key is not kept"
    );
    let loaded = fx
        .identity
        .secrets_resolver
        .get_secret(&fx.kem.id)
        .await
        .expect("the new key decrypts");
    assert_eq!(
        loaded.get_public_keymultibase().unwrap(),
        kem_new.get_public_keymultibase().unwrap()
    );
}

/// The on-connect hook: nothing to do without an identity or for another
/// DID's profile; a new listener ATM of the service's DID is registered with
/// the held keys named before it receives anything; a connection that takes
/// no list fails the attempt, so the listener retries rather than receive
/// without them.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn the_connect_hook_registers_each_new_listener_before_it_receives() {
    use crate::server::didcomm_profile::on_listener_connect;
    use affinidi_messaging_sdk::profiles::ATMProfile;
    let fx = PqFixture::new().await;
    let (staged, _) = xwing(&format!("{DID}#xwing-next"), 3);
    fx.identity
        .live
        .write()
        .unwrap()
        .secrets
        .push(staged.clone());

    let (atm, profile) = service_connection(&fx.identity, "server").await;
    on_listener_connect(None, &atm, &profile).await.unwrap();
    assert!(fx.identity.messaging_aliases().is_empty());

    let other = ATMProfile::new(
        &atm,
        Some("o".into()),
        "did:example:other".into(),
        Some(test_mediator()),
    )
    .await
    .unwrap();
    let other = atm.profile_add(&other, false).await.unwrap();
    on_listener_connect(Some(&fx.identity), &atm, &other)
        .await
        .unwrap();
    assert!(fx.identity.messaging_aliases().is_empty());

    on_listener_connect(Some(&fx.identity), &atm, &profile)
        .await
        .unwrap();
    assert_eq!(fx.identity.messaging_aliases(), vec!["server".to_string()]);
    assert_eq!(fx.identity.tsp_decryption_kids(), vec![staged.id.clone()]);

    let (drain, gone) = service_connection(&fx.identity, "server-drain-0").await;
    drain.profile_remove("server-drain-0").await.unwrap();
    assert!(
        on_listener_connect(Some(&fx.identity), &drain, &gone)
            .await
            .is_err(),
        "a connection that takes no list fails the attempt"
    );
    assert_eq!(fx.identity.messaging_aliases(), vec!["server".to_string()]);
}

/// A service hosted elsewhere, whose keys never change while the documents
/// its DID method proves do.
#[cfg(feature = "store-fjall")]
struct Elsewhere {
    did: String,
    signing: Secret,
    ka: Secret,
    store: Store,
    secrets: ServerSecrets,
    secret_store: MockSecretStore,
}

#[cfg(feature = "store-fjall")]
impl Elsewhere {
    const OFF: ProtocolSet = ProtocolSet {
        didcomm: false,
        tsp: false,
    };

    /// `name`: the DID's host, as tests run at once and pin by DID.
    async fn new(name: &str) -> Self {
        let (signing, ka) = (
            Secret::generate_ed25519(None, None),
            Secret::generate_x25519(None, None).unwrap(),
        );
        let secrets = server_secrets(&signing, &ka, Vec::new());
        Self {
            did: format!("did:webvh:QmElsewhere:{name}.example"),
            store: fjall_store().await,
            secret_store: MockSecretStore::new(secrets.clone()),
            signing,
            ka,
            secrets,
        }
    }

    fn document(&self, signer: &Secret, fragment: &str) -> serde_json::Value {
        let did = &self.did;
        let method = |id: &str, key: &Secret| {
            serde_json::json!({
                "id": format!("{did}#{id}"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
            })
        };
        let signer_id = format!("{did}#{fragment}");
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"], "id": did,
            "verificationMethod": [method(fragment, signer), method("key-1", &self.ka)],
            "authentication": [signer_id], "assertionMethod": [signer_id],
            "keyAgreement": [format!("{did}#key-1")],
        })
    }

    /// The network serves `document` as `version`.
    fn serves(&self, document: serde_json::Value, version: u64) {
        super::super::proven_document::pin_for_tests(&self.did, document, version);
    }

    /// The network serves, as `version`, the document that lists the held keys.
    fn lists_held(&self, version: u64) {
        self.serves(self.document(&self.signing, "key-0"), version);
    }

    /// … and here one that lists another signing key.
    fn retires_signing(&self, version: u64) {
        let next = Secret::generate_ed25519(None, None);
        self.serves(self.document(&next, "key-2"), version);
    }

    async fn load(&self) -> Option<Arc<ServiceIdentity>> {
        load_identity(Some(&self.did), None, Self::OFF, &self.secrets, &self.store).await
    }

    /// Start, and whether the service signs.
    async fn signs(&self) -> bool {
        let identity = self.load().await.expect("starts");
        identity.signing_suspension().is_none()
    }

    async fn reload(&self, identity: &ServiceIdentity) -> ReloadOutcome {
        reload_service_identity(
            identity,
            &self.store,
            &self.secret_store,
            None,
            Self::OFF,
            3600,
        )
        .await
        .unwrap()
    }
}

/// A newer document retires the signing key while the replacement is not held:
/// the reload is refused and signing stops. The document that lists the old
/// key, put back before a restart, does not bring it back; one at least as new
/// as the newest seen does.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_restart_remembers_the_document_that_retired_the_signing_key() {
    let fx = Elsewhere::new("reload").await;
    fx.lists_held(1);
    let identity = fx.load().await.expect("starts");
    assert!(identity.signing_suspension().is_none());
    fx.retires_signing(2);
    let outcome = fx.reload(&identity).await;
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }));
    assert!(identity.signing_suspension().is_some());
    assert_eq!(identity.current().doc_version, Some(2));
    drop(identity);

    fx.lists_held(1);
    let identity = fx.load().await.expect("starts");
    assert!(identity.signing_suspension().is_some(), "refused at start");
    let ReloadOutcome::Refused { reason } = fx.reload(&identity).await else {
        panic!("the older document is not followed");
    };
    assert!(reason.contains("version past 2"), "the way out: {reason}");
    assert!(identity.signing_suspension().is_some(), "and after it");
    drop(identity);

    fx.lists_held(3);
    let identity = fx.load().await.expect("starts");
    assert!(identity.signing_suspension().is_none(), "listed again");
    fx.reload(&identity).await;
    fx.lists_held(2);
    assert!(fx.signs().await, "nothing recorded");
}

/// The same when a start is the first to read the document that retired the
/// key: it is refused, and what it read is recorded all the same. Also when
/// that was the service's first start, with nothing recorded before it.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_refused_start_records_the_document_it_read() {
    for ran_before in [true, false] {
        let fx = Elsewhere::new(&format!("start-{ran_before}")).await;
        fx.lists_held(1);
        if ran_before {
            assert!(fx.signs().await);
        }
        fx.retires_signing(2);
        assert!(fx.load().await.is_none(), "it does not start on that");
        fx.lists_held(1);
        let identity = fx.load().await.expect("starts");
        assert!(identity.signing_suspension().is_some(), "{ran_before}");
        let before = identity.current();
        let outcome = fx.reload(&identity).await;
        assert!(
            matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("version 2")),
            "{ran_before}: {outcome:?}"
        );
        assert_eq!(identity.current(), before, "nothing of it is taken");
        assert!(identity.signing_suspension().is_some(), "{ran_before}");
        fx.lists_held(3);
        assert!(fx.signs().await, "listed again");
    }
}

/// A proven, newer document that names no key to sign with stops signing at
/// the start that reads it, and at the ones after.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_document_without_a_signing_key_stops_signing_at_a_start() {
    let fx = Elsewhere::new("no-signer").await;
    fx.lists_held(1);
    assert!(fx.signs().await);
    let mut document = fx.document(&fx.signing, "key-0");
    // Keys separated by role, with none to sign with.
    document["keyRoles"] = serde_json::json!({ "messaging": [format!("{}#key-1", fx.did)] });
    fx.serves(document, 2);
    assert!(!fx.signs().await);
    fx.lists_held(1);
    assert!(!fx.signs().await, "the older one put back");
    fx.lists_held(3);
    assert!(fx.signs().await);
}

/// Whoever withholds a DID's history and answers with a document alone is not
/// believed once a version was seen: at a start, at a reload, or by anything
/// else that reads the service's own document.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_document_without_its_history_is_not_used_once_a_version_was_seen() {
    let fx = Elsewhere::new("withheld").await;
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let parsed = serde_json::from_value(fx.document(&fx.signing, "key-0")).unwrap();
    resolver.add_did_document(&fx.did, parsed).await;
    let read = || own_document_versioned(&fx.store, &fx.did, &resolver);

    let (_, version) = read().await.expect("nothing was seen yet");
    assert_eq!(version, None);
    fx.lists_held(2);
    assert_eq!(read().await.unwrap().1, Some(2));
    let identity = fx.load().await.unwrap();
    super::super::proven_document::unpin_for_tests(&fx.did);
    assert!(read().await.is_none(), "not without its history");
    let outcome = fx.reload(&identity).await;
    assert_eq!(outcome, ReloadOutcome::Unresolvable);
    drop(identity);
    let identity = fx.load().await.expect("starts on what it recorded");
    assert_eq!(identity.current().doc_version, Some(2));
    assert!(identity.signing_suspension().is_none());
}

/// A store that cannot take the version neither keeps a revoked key in use
/// nor turns what the reload did into a failure.
#[cfg(feature = "store-fjall")]
#[tokio::test]
async fn a_version_that_cannot_be_recorded_fails_nothing_else() {
    let fx = Elsewhere::new("unrecorded").await;
    fx.lists_held(1);
    let identity = fx.load().await.unwrap();
    fx.reload(&identity).await;
    // A record that cannot be read back stands for a store that fails.
    let ks = fx.store.keyspace(KS_IDENTITY).unwrap();
    let key = KEY_SUSPENDED_BY.as_bytes().to_vec();
    ks.insert_raw(key, b"{".to_vec()).await.unwrap();
    assert_eq!(fx.reload(&identity).await, ReloadOutcome::Unchanged);

    // An older document, not followed, still revokes.
    let mut document = fx.document(&fx.signing, "key-0");
    document["verificationMethod"][1]["revoked"] = "2026-12-27T00:00:00Z".into();
    fx.serves(document, 0);
    let outcome = fx.reload(&identity).await;
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }));
    assert!(identity.secret(&format!("{}#key-1", fx.did)).is_none());
}
