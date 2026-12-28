//! Tests for [`super`].

use super::*;
use crate::server::identity_import_log::UpdateKeyMaterial;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;

const DID: &str = "did:webvh:QmScid:host.example:node";

fn kid(frag: &str) -> String {
    format!("{DID}#{frag}")
}

fn pk(s: &Secret) -> String {
    s.get_public_keymultibase().unwrap()
}

fn sk(s: &Secret) -> String {
    s.get_private_keymultibase().unwrap()
}

fn vm(frag: &str, s: &Secret) -> serde_json::Value {
    serde_json::json!({ "id": kid(frag), "type": "Multikey", "controller": DID,
                        "publicKeyMultibase": pk(s) })
}

/// A level-1 document naming `signing` as `#key-0` and `ka` as `#key-1`.
fn level1_doc(signing: &Secret, ka: &Secret) -> serde_json::Value {
    serde_json::json!({
        "id": DID,
        "verificationMethod": [vm("key-0", signing), vm("key-1", ka)],
        "authentication": [kid("key-0")],
        "assertionMethod": [kid("key-0")],
        "keyAgreement": [kid("key-1")],
    })
}

/// A level-2 document: `op` operational, `msg` messaging, `attest`
/// attestation.
fn level2_doc(op: &Secret, msg: &Secret, attest: &Secret) -> serde_json::Value {
    serde_json::json!({
        "id": DID,
        "verificationMethod": [vm("op", op), vm("msg", msg), vm("attest", attest)],
        "authentication": [kid("op")],
        "assertionMethod": [kid("attest")],
        "keyAgreement": [kid("msg")],
        "keyRoles": {
            "operational": [kid("op")],
            "messaging": [kid("msg")],
            "attestation": [kid("attest")],
        },
        "keyAssurance": { "level": 2 },
    })
}

fn bundle(did: &str, keys: &[(&str, KeyType, &Secret)]) -> DidSecretsBundle {
    DidSecretsBundle {
        did: did.to_string(),
        secrets: keys
            .iter()
            .map(|(frag, key_type, s)| SecretEntry {
                key_id: format!("{did}#{frag}"),
                key_type: key_type.clone(),
                private_key_multibase: sk(s),
            })
            .collect(),
    }
}

fn held(signing: &Secret, ka: &Secret) -> ServerSecrets {
    ServerSecrets {
        signing_key: sk(signing),
        key_agreement_key: sk(ka),
        jwt_signing_key: super::super::vta_setup::generate_ed25519_multibase(),
        vta_credential: Some("credential".into()),
        retired: Vec::new(),
        operating_keys: Default::default(),
    }
}

struct Level2 {
    old_signing: Secret,
    old_ka: Secret,
    op: Secret,
    msg: Secret,
    attest: Secret,
}

impl Level2 {
    fn new() -> Self {
        Self {
            old_signing: Secret::generate_ed25519(None, None),
            old_ka: Secret::generate_x25519(None, None).unwrap(),
            op: Secret::generate_ed25519(None, None),
            msg: Secret::generate_x25519(None, None).unwrap(),
            attest: Secret::generate_ed25519(None, None),
        }
    }
    fn doc(&self) -> serde_json::Value {
        level2_doc(&self.op, &self.msg, &self.attest)
    }
    fn bundle(&self) -> DidSecretsBundle {
        bundle(
            DID,
            &[
                ("op", KeyType::Ed25519, &self.op),
                ("msg", KeyType::X25519, &self.msg),
            ],
        )
    }
    fn existing(&self) -> ServerSecrets {
        held(&self.old_signing, &self.old_ka)
    }
}

const NOW: u64 = 1_000_000;
const RETAIN: u64 = 3600;

fn ctx(document: Option<&serde_json::Value>) -> ImportContext<'_> {
    ImportContext {
        server_did: Some(DID),
        document,
        hosted_log: Ok(Default::default()),
        now: NOW,
        retain_secs: RETAIN,
        revoked_seen: Default::default(),
        generations: Some(Vec::new()),
    }
}

fn ctx_with(
    document: Option<&serde_json::Value>,
    update_keys: Vec<String>,
    next_key_hashes: Vec<String>,
) -> ImportContext<'_> {
    ImportContext {
        hosted_log: Ok(UpdateKeyMaterial {
            update_keys,
            next_key_hashes,
            revoked_keys: Vec::new(),
        }),
        ..ctx(document)
    }
}

/// A raise staged ahead of its document: the held pair is kept only when it
/// is the pair the current document lists, never a pair the document does
/// not name.
#[test]
fn a_staged_raise_keeps_only_the_pair_the_document_lists() {
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let doc = level1_doc(&signing, &ka);
    let (s, k) =
        staged_raise_pair(DID, Some(&doc), Some(&held(&signing, &ka))).expect("the listed pair");
    assert_eq!(s, sk(&signing));
    assert_eq!(k, sk(&ka));

    let other = Secret::generate_ed25519(None, None);
    assert!(staged_raise_pair(DID, Some(&doc), Some(&held(&other, &ka))).is_none());
    let other_ka = Secret::generate_x25519(None, None).unwrap();
    assert!(staged_raise_pair(DID, Some(&doc), Some(&held(&signing, &other_ka))).is_none());
    assert!(staged_raise_pair(DID, None, Some(&held(&signing, &ka))).is_none());
    assert!(staged_raise_pair(DID, Some(&doc), None).is_none());
}

/// A bundle for another DID than `server_did` is refused unless the
/// operator says the service is taking a new identity; then nothing of the
/// old identity's JWT key or credential is kept.
#[test]
fn another_identitys_bundle_needs_new_identity_and_keeps_nothing() {
    let fx = Level2::new();
    let other = "did:webvh:QmOther:host.example:node";
    let theirs = bundle(
        other,
        &[
            ("op", KeyType::Ed25519, &fx.op),
            ("msg", KeyType::X25519, &fx.msg),
        ],
    );
    let existing = fx.existing();
    let err = plan_bundle_import(
        &theirs,
        &ctx(None),
        Some(&existing),
        &ImportFlags::default(),
    )
    .err()
    .expect("refused");
    assert!(err.contains("--new-identity"), "{err}");

    let flags = ImportFlags {
        new_identity: true,
        ..Default::default()
    };
    // `server_did` already moved to the new DID: the held secrets are the
    // old identity's, and nothing of them is kept.
    let moved = ImportContext {
        server_did: Some(other),
        ..ctx(None)
    };
    let plan = plan_bundle_import(&theirs, &moved, Some(&existing), &flags).unwrap();
    assert_ne!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential, None);
    let plan = plan_bundle_import(&theirs, &ctx(None), Some(&existing), &flags).unwrap();
    assert_ne!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential, None);
}

/// `--force` over the held identity keeps its JWT key and VTA credential;
/// `--rotate-jwt-key` replaces the JWT key, and `--jwt-key` sets it.
#[test]
fn a_reimport_of_the_held_identity_keeps_or_rotates_the_jwt_key() {
    let fx = Level2::new();
    // The raise staged ahead of its document: the hosted document still
    // lists the held pair.
    let doc = level1_doc(&fx.old_signing, &fx.old_ka);
    let existing = fx.existing();
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_eq!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential.as_deref(), Some("credential"));
    assert_eq!(plan.secrets.signing_key, sk(&fx.old_signing));
    assert_eq!(plan.secrets.operating_keys.len(), 2);
    assert!(plan.secrets.retired.is_empty(), "nothing replaced");

    // Keys the service cannot tie to the held identity: a fresh JWT key.
    let unknown = fx.doc();
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&unknown)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_ne!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential, None);

    let rotate = ImportFlags {
        rotate_jwt_key: true,
        ..Default::default()
    };
    let plan =
        plan_bundle_import(&fx.bundle(), &ctx(Some(&doc)), Some(&existing), &rotate).unwrap();
    assert_ne!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential.as_deref(), Some("credential"));

    let given = super::super::vta_setup::generate_ed25519_multibase();
    let set = ImportFlags {
        jwt_key: Some(given.clone()),
        ..Default::default()
    };
    let plan = plan_bundle_import(&fx.bundle(), &ctx(Some(&doc)), Some(&existing), &set).unwrap();
    assert_eq!(plan.secrets.jwt_signing_key, given);

    // A bare pair is not tied to the held identity: a fresh JWT key.
    let plan = plan_pair_import(
        sk(&fx.op),
        sk(&fx.msg),
        Some(&existing),
        &ImportFlags::default(),
        &Default::default(),
        Some(&[]),
        NOW,
        RETAIN,
    )
    .unwrap();
    assert_ne!(plan.secrets.jwt_signing_key, existing.jwt_signing_key);
    assert_eq!(plan.secrets.vta_credential, None);
}

/// A re-key files the replaced key-agreement keys into `retired`, with an
/// expiry, instead of dropping them; replaced signing keys are not kept
/// (retired material only decrypts).
#[test]
fn a_rekey_retires_only_the_replaced_key_agreement_keys() {
    let fx = Level2::new();
    let doc = fx.doc();
    let mut existing = fx.existing();
    // Ties the held secrets to the identity: the bundle carries it too.
    existing.operating_keys.push(OperatingKey {
        kid: kid("msg"),
        role: super::super::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: sk(&fx.msg),
    });
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_eq!(plan.secrets.signing_key, sk(&fx.op));
    assert_eq!(plan.secrets.retired.len(), 1);
    let retired = &plan.secrets.retired[0];
    // The held pair is not the document's (it already names the new keys),
    // so it is filed under the level-1 kids, until the grace period passes.
    assert_eq!(retired.ka_kid, kid("key-1"));
    assert_eq!(retired.key_agreement_key, sk(&fx.old_ka));
    assert_eq!(retired.signing_key, "", "a retired signing key is not kept");
    assert_eq!(retired.expires_at, Some(NOW + RETAIN));
    assert_eq!(
        plan.secrets.jwt_signing_key, existing.jwt_signing_key,
        "the held identity's JWT key is kept"
    );

    // Importing the same bundle again retires nothing more.
    let again = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&plan.secrets),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_eq!(again.secrets.retired.len(), 1);
}

/// A raise staged on a level-1 document keeps the held pair; extra keys the
/// bundle drops are retired if they decrypt, and not kept if they sign.
#[test]
fn a_staged_raise_retires_dropped_key_agreement_extras_only() {
    let fx = Level2::new();
    let doc = level1_doc(&fx.old_signing, &fx.old_ka);
    let mut existing = fx.existing();
    let gone_ka = Secret::generate_x25519(None, None).unwrap();
    let gone_sig = Secret::generate_ed25519(None, None);
    for (frag, role, key_type, secret) in [
        (
            "gone-ka",
            super::super::secret_store::OperatingKeyRole::Messaging,
            KeyType::X25519,
            &gone_ka,
        ),
        (
            "gone-sig",
            super::super::secret_store::OperatingKeyRole::Operational,
            KeyType::Ed25519,
            &gone_sig,
        ),
    ] {
        existing.operating_keys.push(OperatingKey {
            kid: kid(frag),
            role,
            key_type,
            private: sk(secret),
        });
    }
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_eq!(plan.secrets.signing_key, sk(&fx.old_signing), "staged");
    assert_eq!(plan.secrets.retired.len(), 1);
    let retired = &plan.secrets.retired[0];
    assert_eq!(retired.ka_kid, kid("key-1"));
    assert_eq!(
        retired
            .operating_keys
            .iter()
            .map(|k| k.kid.as_str())
            .collect::<Vec<_>>(),
        vec![kid("gone-ka").as_str()]
    );
    assert_eq!(retired.signing_key, "");
}

/// A new key may not reuse a retired kid with other material.
#[test]
fn a_key_reusing_a_retired_kid_is_refused() {
    let fx = Level2::new();
    let doc = fx.doc();
    let mut existing = fx.existing();
    existing.retired.push(RetiredKeys {
        ka_kid: kid("msg"),
        key_agreement_key: sk(&Secret::generate_x25519(None, None).unwrap()),
        signing_kid: kid("key-0"),
        signing_key: sk(&fx.old_signing),
        operating_keys: Default::default(),
        expires_at: None,
    });
    let err = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .err()
    .expect("refused");
    assert!(err.contains(&kid("msg")), "{err}");
}

/// VTI-VTA-033: a bundle key the hosted log commits to by a next-key hash
/// is refused at every level, and one it lists in `updateKeys` too — but at
/// level 1 the document's own signing key is the update key by design. At
/// level 2 an unreadable hosted log refuses the bundle.
#[test]
fn a_bundle_carrying_an_update_key_is_refused() {
    let fx = Level2::new();
    let doc = fx.doc();
    let update = Secret::generate_ed25519(None, None);
    let with_update = bundle(
        DID,
        &[
            ("op", KeyType::Ed25519, &fx.op),
            ("msg", KeyType::X25519, &fx.msg),
            ("upd", KeyType::Ed25519, &update),
        ],
    );
    let hash = || vec![Secret::base58_hash_string(&pk(&update)).unwrap()];
    let refused = |c: &ImportContext<'_>, b: &DidSecretsBundle| {
        plan_bundle_import(b, c, None, &ImportFlags::default())
            .err()
            .expect("refused")
    };
    let err = refused(
        &ctx_with(Some(&doc), vec![pk(&update)], vec![]),
        &with_update,
    );
    assert!(err.contains("VTI-VTA-033"), "{err}");
    let err = refused(&ctx_with(Some(&doc), vec![], hash()), &with_update);
    assert!(err.contains("nextKeyHashes"), "{err}");

    // Level 2, the hosted log unreadable: refused, saying why.
    let unread = ImportContext {
        hosted_log: Err("the store cannot be opened: locked".into()),
        ..ctx(Some(&doc))
    };
    let err = refused(&unread, &fx.bundle());
    assert!(err.contains("locked"), "{err}");

    // Level 1: the document's signing key may be the update key; any other
    // listed or committed key is refused.
    let l1 = level1_doc(&fx.old_signing, &fx.old_ka);
    let l1_bundle = bundle(
        DID,
        &[
            ("key-0", KeyType::Ed25519, &fx.old_signing),
            ("key-1", KeyType::X25519, &fx.old_ka),
        ],
    );
    plan_bundle_import(
        &l1_bundle,
        &ctx_with(Some(&l1), vec![pk(&fx.old_signing)], vec![]),
        None,
        &ImportFlags::default(),
    )
    .expect("level 1 imports");
    let mut l1_with_update = l1_bundle.clone();
    l1_with_update
        .secrets
        .extend(with_update.secrets[2..].iter().cloned());
    refused(
        &ctx_with(Some(&l1), vec![pk(&fx.old_signing), pk(&update)], vec![]),
        &l1_with_update,
    );
    refused(
        &ctx_with(Some(&l1), vec![pk(&fx.old_signing)], hash()),
        &l1_with_update,
    );
    // Level 1, the log unreadable: the document's roles are all there is.
    let unread_l1 = ImportContext {
        hosted_log: Err("no log".into()),
        ..ctx(Some(&l1))
    };
    let plan = plan_bundle_import(&l1_bundle, &unread_l1, None, &ImportFlags::default())
        .expect("level 1, log unread");
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("Not checked") && n.contains("no log")),
        "the skipped check is said: {:?}",
        plan.notes
    );
}

/// MUST-1: a re-key whose current document marks the replaced key-agreement
/// key `revoked` does not hold it over — a revoked key never decrypts — and
/// a bundle carrying a revoked key is refused.
#[test]
fn a_revoked_key_agreement_key_is_never_held_over() {
    let l2 = Level2::new();
    let public = l2.old_ka.get_public_keymultibase().unwrap();
    let revoke = |doc: &mut serde_json::Value, public: &str| {
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": format!("{DID}#key-1"), "type": "Multikey", "controller": DID,
                "publicKeyMultibase": public, "revoked": "2026-12-23T00:00:00Z",
            }));
    };
    let plain = l2.doc();
    let mut revoked = l2.doc();
    revoke(&mut revoked, &public);
    let mut existing = l2.existing();
    // Ties the held secrets to the identity: the bundle carries it too.
    existing.operating_keys.push(OperatingKey {
        kid: kid("msg"),
        role: super::super::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: sk(&l2.msg),
    });
    let kept = |doc: &serde_json::Value| {
        plan_bundle_import(
            &l2.bundle(),
            &ctx(Some(doc)),
            Some(&existing),
            &ImportFlags::default(),
        )
        .expect("imports")
        .secrets
        .retired
        .iter()
        .any(|r| r.key_agreement_key == l2.old_ka.get_private_keymultibase().unwrap())
    };
    assert!(kept(&plain), "an unrevoked replaced key is held over");
    assert!(!kept(&revoked), "a revoked one is not");

    let mut bundle_key_revoked = l2.doc();
    revoke(
        &mut bundle_key_revoked,
        &l2.msg.get_public_keymultibase().unwrap(),
    );
    let err = plan_bundle_import(
        &l2.bundle(),
        &ctx(Some(&bundle_key_revoked)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .err()
    .expect("refused");
    assert!(err.contains("revoked"), "{err}");
}

/// A replaced key a halt refused is never filed into the retired set, where
/// its grace period's expiry would delete it: it never decrypts again, and
/// the import replacing it drops it, as it drops a replaced signing key.
#[test]
fn a_halted_key_is_never_retired_by_an_import() {
    let l2 = Level2::new();
    let doc = l2.doc();
    let mut existing = l2.existing();
    // Ties the held secrets to the identity: the bundle carries it too.
    existing.operating_keys.push(OperatingKey {
        kid: kid("msg"),
        role: super::super::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: sk(&l2.msg),
    });
    // A held key-agreement operating key the bundle drops, halted too.
    let old_msg = Secret::generate_x25519(None, None).unwrap();
    existing.operating_keys.push(OperatingKey {
        kid: kid("old-msg"),
        role: super::super::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: sk(&old_msg),
    });
    let mut halted = RevokedSet::default();
    halted.add_halted([pk(&l2.old_ka), pk(&old_msg)]);
    let plan = plan_bundle_import(
        &l2.bundle(),
        &ImportContext {
            revoked_seen: halted,
            ..ctx(Some(&doc))
        },
        Some(&existing),
        &ImportFlags::default(),
    )
    .expect("imports");
    assert!(
        !plan
            .secrets
            .retired
            .iter()
            .any(|r| r.key_agreement_key == sk(&l2.old_ka)
                || r.operating_keys.iter().any(|k| k.private == sk(&old_msg))),
        "{:?}",
        plan.secrets.retired.len()
    );
    assert!(
        !plan
            .secrets
            .operating_keys
            .iter()
            .any(|k| k.private == sk(&old_msg))
    );
    assert!(
        plan.notes.iter().any(|n| n.contains("a halt refused")),
        "{:?}",
        plan.notes
    );
}

/// LOW: a held post-quantum key is found in the update keys and the
/// commitment under either of its encodings (`u` / `z`).
#[test]
fn update_keys_match_every_encoding_of_a_post_quantum_key() {
    use crate::server::revocation::multikey_forms;
    let key = Secret::generate_ml_dsa_65(None, None);
    let public = key.get_public_keymultibase().unwrap();
    let forms = multikey_forms(&public);
    assert_eq!(forms.len(), 2, "{forms:?}");
    for listed in &forms {
        let hash = Secret::base58_hash_string(listed).unwrap();
        let material = UpdateKeyMaterial {
            update_keys: vec![listed.clone()],
            next_key_hashes: vec![hash],
            revoked_keys: Vec::new(),
        };
        for held in &forms {
            assert!(material.lists(held), "{listed} lists {held}");
            assert!(material.commits_to(held), "{listed} commits to {held}");
        }
    }
}

/// MUST-2: a bare pair the service knows revoked is refused, like a bundle.
#[test]
fn a_pair_import_refuses_a_revoked_key() {
    use crate::server::revocation::RevokedSet;
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let revoked = RevokedSet::from_keys([ka.get_public_keymultibase().unwrap()]);
    let refused = plan_pair_import(
        signing.get_private_keymultibase().unwrap(),
        ka.get_private_keymultibase().unwrap(),
        None,
        &ImportFlags::default(),
        &revoked,
        Some(&[]),
        NOW,
        RETAIN,
    );
    assert!(matches!(refused, Err(e) if e.contains("revoked")));
}

/// A suspended key is refused by an import, as a pair and in a bundle; a held
/// one the import replaces is kept retired (refused until lifted), unlike a
/// revoked one.
#[test]
fn an_import_refuses_a_suspended_key_and_keeps_a_held_one() {
    let l2 = Level2::new();
    let doc = l2.doc();
    let mut existing = l2.existing();
    existing.operating_keys.push(OperatingKey {
        kid: kid("msg"),
        role: super::super::secret_store::OperatingKeyRole::Messaging,
        key_type: KeyType::X25519,
        private: sk(&l2.msg),
    });
    let suspended = |key: &Secret| {
        let mut set = RevokedSet::default();
        set.add_suspended([pk(key)]);
        set
    };
    let plan = |set: RevokedSet| {
        plan_bundle_import(
            &l2.bundle(),
            &ImportContext {
                revoked_seen: set,
                ..ctx(Some(&doc))
            },
            Some(&existing),
            &ImportFlags::default(),
        )
    };
    let refused = plan(suspended(&l2.msg)).err().expect("refused");
    assert!(refused.contains("suspended"), "{refused}");
    let kept = plan(suspended(&l2.old_ka)).expect("imports");
    assert!(
        kept.secrets
            .retired
            .iter()
            .any(|r| r.key_agreement_key == sk(&l2.old_ka))
    );

    let signing = Secret::generate_ed25519(None, None);
    let refused = plan_pair_import(
        sk(&signing),
        sk(&l2.msg),
        None,
        &ImportFlags::default(),
        &suspended(&signing),
        Some(&[]),
        NOW,
        RETAIN,
    );
    assert!(matches!(refused, Err(e) if e.contains("suspended")));
}

/// A generation of the identity being left, naming `ka_kid`.
fn generation(ka_kid: &str, expires_at: Option<u64>) -> IdentityGeneration {
    IdentityGeneration {
        id: 1,
        did: DID.into(),
        signing_kid: kid("key-0"),
        ka_kid: ka_kid.into(),
        ka_public_multibase: None,
        signing_public_multibase: None,
        key_roles: false,
        doc_version: None,
        older_log_accepted: None,
        key_agreement_set: Vec::new(),
        pq_signing_set: Vec::new(),
        mediator_did: None,
        protocols: Default::default(),
        created_at: 0,
        retired_at: expires_at.map(|_| NOW - 1),
        expires_at,
    }
}

/// A retired entry a rotation filed has no expiry: it ends with its
/// generation. Carried into an import that leaves the identity (a new
/// identity's bundle, or a bare pair) it gets one, its generation's, so a
/// message in flight decrypts as long as it was promised and the key does not
/// stay after. Entries with an expiry keep it.
#[test]
fn retired_keys_carried_into_another_identity_expire() {
    let fx = Level2::new();
    let entry = |frag: &str, expires_at: Option<u64>| RetiredKeys {
        ka_kid: kid(frag),
        key_agreement_key: sk(&Secret::generate_x25519(None, None).unwrap()),
        signing_kid: String::new(),
        signing_key: String::new(),
        operating_keys: Default::default(),
        expires_at,
    };
    let mut existing = fx.existing();
    existing.retired = vec![
        entry("in-grace", None),
        entry("current", None),
        entry("over", None),
        entry("dated", Some(NOW + 7)),
    ];
    let generations = vec![
        generation(&kid("in-grace"), Some(NOW + 60)),
        generation(&kid("current"), None),
    ];
    let expiries = |secrets: &ServerSecrets| -> Vec<Option<u64>> {
        secrets.retired.iter().map(|r| r.expires_at).collect()
    };
    let known = vec![Some(NOW + 60), Some(NOW + RETAIN), Some(NOW), Some(NOW + 7)];
    let unread = vec![
        Some(NOW + RETAIN),
        Some(NOW + RETAIN),
        Some(NOW + RETAIN),
        Some(NOW + 7),
    ];
    let other = "did:webvh:QmOther:example.net";
    let theirs = bundle(
        other,
        &[
            ("op", KeyType::Ed25519, &fx.op),
            ("msg", KeyType::X25519, &fx.msg),
        ],
    );
    let new_identity = ImportFlags {
        new_identity: true,
        ..Default::default()
    };
    for (read, expected) in [(Some(generations), known), (None, unread)] {
        let moved = ImportContext {
            server_did: Some(other),
            generations: read.clone(),
            ..ctx(None)
        };
        let plan = plan_bundle_import(&theirs, &moved, Some(&existing), &new_identity).unwrap();
        assert_eq!(expiries(&plan.secrets), expected);
        let plan = plan_pair_import(
            sk(&fx.op),
            sk(&fx.msg),
            Some(&existing),
            &ImportFlags::default(),
            &Default::default(),
            read.as_deref(),
            NOW,
            RETAIN,
        )
        .unwrap();
        assert_eq!(expiries(&plan.secrets), expected);
    }

    // The held identity's own import leaves its generations to end them.
    let doc = level1_doc(&fx.old_signing, &fx.old_ka);
    let plan = plan_bundle_import(
        &fx.bundle(),
        &ctx(Some(&doc)),
        Some(&existing),
        &ImportFlags::default(),
    )
    .unwrap();
    assert_eq!(expiries(&plan.secrets)[..3], [None, None, None]);
}
