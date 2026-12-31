//! Tests for [`super`]: DID shapes, template selection and the setup flows.

use super::*;

/// Mint a plain `vta_sdk::sealed_transfer::BootstrapRequest` and
/// persist its seed to a file. Used by the export/import-migration
/// tests, which seal to a *plain* recipient request (not the
/// VP-framed shape the offline-setup wizard now produces).
fn write_plain_bootstrap_request_for_test(
    request_path: &Path,
    seed_path: &Path,
    label: Option<&str>,
) {
    use rand::RngExt;
    use vta_sdk::sealed_transfer::{BootstrapRequest, generate_ed25519_keypair};

    let (seed, ed_pub) = generate_ed25519_keypair();
    let mut nonce = [0u8; 16];
    rand::rng().fill(&mut nonce);
    let request = BootstrapRequest::new(ed_pub, nonce, label.map(String::from));
    let request_json = serde_json::to_string_pretty(&request).expect("serialize request");
    std::fs::write(request_path, request_json).expect("write request");
    let seed_bytes: [u8; 32] = *seed;
    std::fs::write(seed_path, seed_bytes).expect("write seed");
}

/// A post-quantum (v2, X-Wing) `BootstrapRequest` and its seed file, the
/// suite recorded beside the seed.
fn write_v2_bootstrap_request_for_test(request_path: &Path, seed_path: &Path) {
    use rand::RngExt;
    use vta_sdk::sealed_transfer::{BootstrapRequest, generate_ed25519_keypair};

    let (seed, _) = generate_ed25519_keypair();
    let mut nonce = [0u8; 16];
    rand::rng().fill(&mut nonce);
    let request = BootstrapRequest::new_v2(&seed, nonce, None);
    std::fs::write(
        request_path,
        serde_json::to_string_pretty(&request).expect("serialize request"),
    )
    .expect("write request");
    let file = encode_seed_file(&BootstrapSeed::new(*seed, Some(SealedSuite::V2XWing)));
    std::fs::write(seed_path, file.as_slice()).expect("write seed");
}

/// A service's keys as `export-sealed` bundles them: the signing and
/// key-agreement keys under their document kids, and — with `pq` — an
/// ML-DSA-65 operational and an ML-KEM-1024 messaging key.
fn export_bundle_for_test(did: &str, pq: bool) -> vta_sdk::did_secrets::DidSecretsBundle {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
    use vta_sdk::keys::KeyType;
    let entry = |frag: &str, key_type, s: Secret| SecretEntry {
        key_id: format!("{did}#{frag}"),
        key_type,
        private_key_multibase: s.get_private_keymultibase().unwrap(),
    };
    let mut secrets = vec![
        entry(
            "op-ed",
            KeyType::Ed25519,
            Secret::generate_ed25519(None, None),
        ),
        entry(
            "msg-x",
            KeyType::X25519,
            Secret::generate_x25519(None, None).unwrap(),
        ),
    ];
    if pq {
        secrets.push(entry(
            "op-pq",
            KeyType::MlDsa65,
            Secret::generate_ml_dsa_65(None, None),
        ));
        secrets.push(entry(
            "msg-pq",
            KeyType::MlKem1024,
            Secret::generate_ml_kem_1024(None, None),
        ));
    }
    DidSecretsBundle {
        did: did.to_string(),
        secrets,
    }
}

#[tokio::test]
async fn offline_request_produces_valid_bootstrap_request_and_in_memory_seed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");

    let ask = build_webvh_provision_ask(
        "webvh-test-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        Some("did-hosting-control-test"),
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");

    // Request file: VP-framed BootstrapRequest as produced by
    // `ProvisionRequestBuilder::sign_ephemeral`.
    let raw = std::fs::read_to_string(&request_path).expect("read request");
    let parsed: vta_sdk::provision_integration::BootstrapRequest =
        serde_json::from_str(&raw).expect("parse VP request");
    assert!(
        parsed.holder.starts_with("did:key:z6Mk"),
        "holder must be an Ed25519 did:key, got {}",
        parsed.holder
    );
    assert_eq!(parsed.label.as_deref(), Some("did-hosting-control-test"));
    // Nonce is base64url(16 bytes) — 22 chars no padding.
    assert_eq!(parsed.nonce.len(), 22, "nonce length");

    // Returned info matches the written artifact, and the seed is
    // returned in memory only — the helper doesn't touch disk for
    // it.
    assert_eq!(info.client_did, parsed.holder);
    assert_eq!(info.nonce, parsed.nonce);
    assert_eq!(info.request_path, request_path);
    assert_ne!(info.seed, [0u8; 32], "seed must not be all zeros");
}

/// The offline request's `validUntil` is 7 days out, not the ask's online
/// 15-minute default: the operator needs headroom for the manual
/// seal-and-return round-trip.
#[tokio::test]
async fn offline_request_is_valid_for_seven_days() {
    use std::time::Duration;

    const SEVEN_DAYS: Duration = Duration::from_secs(7 * 24 * 60 * 60);
    assert_eq!(super::offline::OFFLINE_REQUEST_VALIDITY, SEVEN_DAYS);

    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let ask = build_webvh_provision_ask(
        "webvh-validity-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        None,
    );
    assert!(
        ask.validity < SEVEN_DAYS,
        "the online default must stay shorter than the offline window"
    );

    let before = affinidi_time::now();
    write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");
    let after = affinidi_time::now();

    let raw = std::fs::read_to_string(&request_path).expect("read request");
    let parsed: vta_sdk::provision_integration::BootstrapRequest =
        serde_json::from_str(&raw).expect("parse VP request");
    let valid_until = affinidi_time::parse_rfc3339(&parsed.valid_until).expect("validUntil");
    // `validUntil` may be written at whole seconds; allow for the truncation.
    let earliest = before + SEVEN_DAYS - Duration::from_secs(1);
    let latest = after + SEVEN_DAYS + Duration::from_secs(1);
    assert!(
        valid_until >= earliest && valid_until <= latest,
        "validUntil {} is not 7 days after the request was written",
        parsed.valid_until
    );
}

/// Full webvh ↔ VTA sealed-bootstrap roundtrip in-process.
///
/// Phase 1 (webvh): `write_offline_bootstrap_request` produces the
/// VP-framed BootstrapRequest the operator hands to the VTA admin.
/// Phase 2 (simulated VTA): we verify that VP, build a synthetic
/// `TemplateBootstrapPayload`, and seal it to whom the request names
/// (`recipient()` + `seal_payload_to`) — what `vta bootstrap
/// provision-integration` does on the VTA side, so a request carrying
/// `kemKey` comes back as a v2 (X-Wing) bundle. Phase 3 (webvh): `open_offline_bootstrap_response`
/// opens the armored bundle, verifies the OOB digest, and surfaces
/// the integration DID + signing keys + key-agreement keys + admin
/// material + VTA trust bundle.
///
/// This is the contract test for the end-to-end offline-bootstrap
/// shape did-hosting-server, did-hosting-control, and webvh-witness setup
/// wizards depend on. A regression in any of:
/// - the VP-framed request sign/verify path (provision_integration);
/// - HPKE seal / open (sealed_transfer), under the suite the request
///   asked for;
/// - `TemplateBootstrapPayload` field shape;
/// - SHA-256 digest binding;
/// - Ed25519→X25519 derivation symmetry between consumer and
///   producer;
/// would surface here rather than the next time an operator runs
/// the wizard against a real VTA.
#[tokio::test]
async fn offline_bootstrap_full_webvh_to_vta_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");

    // -------- Phase 1: webvh produces the VP-framed request ----------
    let ask = build_webvh_provision_ask(
        "webvh-roundtrip-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        Some("roundtrip-full"),
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");
    // `sign_ephemeral` (since vta-sdk 0.108) asks for the post-quantum suite, and
    // phase 1 records what the written request asked for.
    assert_eq!(info.suite, SealedSuite::V2XWing);
    let seed = info.bootstrap_seed();
    assert_eq!(seed.suite, Some(SealedSuite::V2XWing));

    // -------- Phase 2: simulated VTA verifies, builds, seals ---------
    let raw_vp = std::fs::read_to_string(&request_path).expect("read request");
    let sealed = seal_as_vta(&raw_vp).await;
    // Sanity: the consumer-side info matches what the VTA would see, and
    // the VTA sealed under the suite the request named.
    assert_eq!(sealed.holder, info.client_did);
    assert_eq!(sealed.version, SealedSuite::V2XWing.version());

    // -------- Phase 3: webvh opens the bundle ------------------------
    let result = open_offline_bootstrap_response(&sealed.armored, &sealed.digest, &seed)
        .expect("open sealed response");

    // Round-trip assertions: every operator-facing field must survive
    // the seal/open trip intact.
    assert_eq!(result.did, ROUNDTRIP_INTEGRATION_DID);
    assert_eq!(result.signing_key_multibase, "zSigningPriv");
    assert_eq!(result.key_agreement_multibase, "zKaPriv");
    assert_eq!(result.vta_did, "did:webvh:vta.example.com");
    assert_eq!(result.vta_url.as_deref(), Some("https://vta.example.com"));
    // `WebvhLog` output → log entry surfaces under `log_entry` for
    // the webvh wizard to write to disk.
    assert_eq!(
        result.log_entry.as_deref(),
        Some("{\"versionId\":\"1-roundtrip\"}\n")
    );
    // Admin rollover material — the original bug silently dropped
    // these on the floor. The wizard needs them to seed the ACL
    // with the operator's long-term identity.
    assert_eq!(result.admin_did.as_deref(), Some(ROUNDTRIP_ADMIN_DID));
    assert_eq!(
        result.admin_signing_key_multibase.as_deref(),
        Some("zAdminPriv")
    );

    // Bad digest must reject in constant time. Flip the first hex
    // character; constant-time-eq still rejects, and the failure
    // path is what the operator sees if the OOB digest was tampered.
    let mut bad = sealed.digest.clone();
    bad.replace_range(0..1, if bad.starts_with('0') { "1" } else { "0" });
    let err = open_offline_bootstrap_response(&sealed.armored, &bad, &seed)
        .expect_err("bad digest must reject");
    let msg = err.to_string();
    assert!(
        msg.contains("digest") || msg.contains("Digest"),
        "expected digest-mismatch error, got: {msg}"
    );
}

/// A request that asked for v2 refuses a v1 bundle, even one sealed to its
/// own X25519 key with the right digest: accepting it would let whoever
/// relays the request have the bundle sealed under the classical suite
/// alone.
#[tokio::test]
async fn offline_bootstrap_v2_request_refuses_a_v1_bundle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let ask = build_webvh_provision_ask(
        "webvh-roundtrip-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        None,
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");
    assert_eq!(info.suite, SealedSuite::V2XWing);

    let raw_vp = std::fs::read_to_string(&request_path).expect("read request");
    let verified = parse_and_verify(&raw_vp);
    let x25519 = verified.decode_client_x25519_pub().expect("X25519 pub");
    let sealed = seal_to(
        &vta_sdk::sealed_transfer::Recipient::X25519(x25519),
        verified.decode_nonce().expect("nonce"),
    )
    .await;

    let err =
        open_offline_bootstrap_response(&sealed.armored, &sealed.digest, &info.bootstrap_seed())
            .expect_err("a v2 request must refuse a v1 bundle");
    let downgrade = err
        .downcast_ref::<vta_sdk::sealed_transfer::SealedTransferError>()
        .is_some_and(|e| {
            matches!(
                e,
                vta_sdk::sealed_transfer::SealedTransferError::Downgrade { asked: 2, got: 1 }
            )
        });
    assert!(downgrade, "expected a downgrade refusal, got: {err}");
}

/// A request that asked for v1 (an older build, or a VTA serving only
/// `provision/integration/0.3`) still opens its v1 bundle, and refuses a v2
/// one it never asked for.
#[tokio::test]
async fn offline_bootstrap_v1_request_opens_its_v1_bundle() {
    use vta_sdk::provision_integration::ProvisionRequestBuilder;

    let signed = ProvisionRequestBuilder::new("did-hosting-server")
        .context_hint("webvh-roundtrip-ctx")
        .var("MEDIATOR_DID", "did:key:z6MkMockMediator")
        .sealed_transfer_v1()
        .sign_ephemeral()
        .await
        .expect("sign v1 request");
    assert_eq!(
        SealedSuite::of_request(&signed.request),
        SealedSuite::V1X25519
    );
    let seed = BootstrapSeed::new(*signed.seed, Some(SealedSuite::V1X25519));

    let raw_vp = serde_json::to_string(&signed.request).expect("serialize request");
    let sealed = seal_as_vta(&raw_vp).await;
    assert_eq!(sealed.version, SealedSuite::V1X25519.version());
    let result = open_offline_bootstrap_response(&sealed.armored, &sealed.digest, &seed)
        .expect("a v1 request opens its v1 bundle");
    assert_eq!(result.did, ROUNDTRIP_INTEGRATION_DID);

    // A v2 bundle to the same seed's X-Wing key was never asked for.
    let (_, kem) = vta_sdk::sealed_transfer::derive_xwing_keypair(&seed.seed);
    let v2 = seal_to(&vta_sdk::sealed_transfer::Recipient::XWing(kem), [7u8; 16]).await;
    open_offline_bootstrap_response(&v2.armored, &v2.digest, &seed)
        .expect_err("a v1 request must not open a v2 bundle");
}

/// A seed an older build persisted carries no suite: the in-flight setup it
/// belongs to still completes, whichever suite its request asked for.
#[tokio::test]
async fn offline_bootstrap_seed_without_a_recorded_suite_still_opens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let ask = build_webvh_provision_ask(
        "webvh-roundtrip-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        None,
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");
    let legacy = BootstrapSeed::new(info.seed, None);

    let raw_vp = std::fs::read_to_string(&request_path).expect("read request");
    let v2 = seal_as_vta(&raw_vp).await;
    assert_eq!(v2.version, SealedSuite::V2XWing.version());
    open_offline_bootstrap_response(&v2.armored, &v2.digest, &legacy)
        .expect("an unrecorded seed opens a v2 bundle");

    let verified = parse_and_verify(&raw_vp);
    let v1 = seal_to(
        &vta_sdk::sealed_transfer::Recipient::X25519(
            verified.decode_client_x25519_pub().expect("X25519 pub"),
        ),
        [8u8; 16],
    )
    .await;
    open_offline_bootstrap_response(&v1.armored, &v1.digest, &legacy)
        .expect("an unrecorded seed opens a v1 bundle");
}

/// The `vta-request` seed file keeps the suite beside the seed, and a bare
/// 32-byte file from an older build reads as unrecorded.
#[test]
fn offline_seed_file_round_trips_the_suite() {
    for suite in [SealedSuite::V1X25519, SealedSuite::V2XWing] {
        let bytes = encode_seed_file(&BootstrapSeed::new([3u8; 32], Some(suite)));
        assert_eq!(bytes.len(), 33);
        let back = decode_seed_file(&bytes).expect("decode");
        assert_eq!(back.seed, [3u8; 32]);
        assert_eq!(back.suite, Some(suite));
    }
    let legacy = decode_seed_file(&[3u8; 32]).expect("legacy decode");
    assert_eq!(legacy.suite, None);

    let mut unknown = [3u8; 33];
    unknown[32] = 9;
    assert!(decode_seed_file(&unknown).is_err());
    assert!(decode_seed_file(&[3u8; 31]).is_err());
}

const ROUNDTRIP_INTEGRATION_DID: &str = "did:webvh:roundtrip:integration.example.com";
const ROUNDTRIP_ADMIN_DID: &str = "did:key:z6MkAdminRotated";

/// What the simulated VTA hands back: the armored bundle, its OOB digest,
/// the wire version it was sealed under, and the request's holder.
struct SealedResponse {
    armored: String,
    digest: String,
    version: u8,
    holder: String,
}

fn parse_and_verify(raw_vp: &str) -> vta_sdk::provision_integration::VerifiedBootstrapRequest {
    let request: vta_sdk::provision_integration::BootstrapRequest =
        serde_json::from_str(raw_vp).expect("parse VP");
    request.verify().expect("VP verifies")
}

/// Seal the synthetic payload as a real VTA does (`vta-service`'s
/// `provision_integration` and `bootstrap seal`): verify the VP, then seal to
/// whom it names (`VerifiedBootstrapRequest::recipient`) with
/// `seal_payload_to` — the `kemKey` under v2 when the request carries one,
/// the holder's X25519 key under v1 otherwise.
async fn seal_as_vta(raw_vp: &str) -> SealedResponse {
    let verified = parse_and_verify(raw_vp);
    let recipient = verified.recipient().expect("recipient");
    let bundle_id = verified.decode_nonce().expect("decode nonce");
    let mut sealed = seal_to(&recipient, bundle_id).await;
    sealed.holder = verified.holder().to_string();
    sealed
}

/// Seal the synthetic payload to `recipient`, under the suite its key names.
async fn seal_to(
    recipient: &vta_sdk::sealed_transfer::Recipient,
    bundle_id: [u8; 16],
) -> SealedResponse {
    use vta_sdk::sealed_transfer::bundle::AssertionProof;
    use vta_sdk::sealed_transfer::{
        InMemoryNonceStore, ProducerAssertion, armor, bundle_digest, seal_payload_to,
    };

    // PinnedOnly producer assertion: the consumer trusts the
    // out-of-band digest as the integrity anchor. Mirrors the
    // simplest VTA configuration.
    let producer = ProducerAssertion {
        producer_did: "did:key:z6MkProducerSyntheticForTest".into(),
        proof: AssertionProof::PinnedOnly,
    };
    let bundle = seal_payload_to(
        recipient,
        bundle_id,
        producer,
        &synthetic_bootstrap_payload(),
        &InMemoryNonceStore::default(),
    )
    .await
    .expect("seal");
    SealedResponse {
        digest: bundle_digest(&bundle),
        armored: armor::encode(&bundle),
        version: bundle.version,
        holder: String::new(),
    }
}

/// Synthetic VTA-issued material. Keys are placeholders — the sealing flow
/// doesn't crypto-verify the inner secrets, only the envelope. The
/// webvh-side consumer is responsible for using the returned multibase
/// strings to reconstruct working `Secret`s.
fn synthetic_bootstrap_payload() -> vta_sdk::sealed_transfer::SealedPayloadV1 {
    use std::collections::BTreeMap;
    use vta_sdk::provision_integration::payload::{
        DidKeyMaterial, KeyPair, TemplateBootstrapConfig, TemplateBootstrapPayload, TemplateOutput,
        VtaTrustBundle,
    };

    let integration_did = ROUNDTRIP_INTEGRATION_DID;
    let admin_did = ROUNDTRIP_ADMIN_DID;
    let mut secrets = BTreeMap::new();
    secrets.insert(
        integration_did.to_string(),
        DidKeyMaterial {
            did: integration_did.into(),
            signing_key: KeyPair {
                key_id: format!("{integration_did}#key-0"),
                public_key_multibase: "z6MkSigningPub".into(),
                private_key_multibase: "zSigningPriv".into(),
            },
            ka_key: KeyPair {
                key_id: format!("{integration_did}#key-1"),
                public_key_multibase: "z6LSKaPub".into(),
                private_key_multibase: "zKaPriv".into(),
            },
        },
    );
    secrets.insert(
        admin_did.to_string(),
        DidKeyMaterial {
            did: admin_did.into(),
            signing_key: KeyPair {
                key_id: format!("{admin_did}#key-0"),
                public_key_multibase: "z6MkAdminPub".into(),
                private_key_multibase: "zAdminPriv".into(),
            },
            ka_key: KeyPair {
                key_id: format!("{admin_did}#key-1"),
                public_key_multibase: "z6LSAdminKa".into(),
                private_key_multibase: "zAdminKaPriv".into(),
            },
        },
    );
    let payload = TemplateBootstrapPayload {
        authorization: serde_json::json!({
            "type": ["VerifiableCredential", "VtaAuthorizationCredential"],
            "credentialSubject": { "id": admin_did, "vtaContext": "webvh-roundtrip-ctx" },
        }),
        secrets,
        config: TemplateBootstrapConfig {
            template_name: "did-hosting-server".into(),
            template_kind: "integration".into(),
            did_document: serde_json::json!({ "id": integration_did }),
            outputs: vec![TemplateOutput::WebvhLog {
                did: integration_did.into(),
                log: "{\"versionId\":\"1-roundtrip\"}\n".into(),
            }],
            vta_url: Some("https://vta.example.com".into()),
            vta_trust: VtaTrustBundle {
                vta_did: "did:webvh:vta.example.com".into(),
                vta_did_document: serde_json::json!({ "id": "did:webvh:vta.example.com" }),
                vta_did_log: None,
            },
        },
    };
    vta_sdk::sealed_transfer::SealedPayloadV1::TemplateBootstrap(Box::new(payload))
}

#[tokio::test]
async fn sealed_did_secrets_export_open_roundtrip_pinned_only() {
    // PinnedOnly path: exporter emits no signature, opener trusts
    // only the OOB digest.
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let seed_path = tmp.path().join("seed.bin");
    let bundle_path = tmp.path().join("sealed.txt");

    // Migration / export-sealed seals to a *plain* BootstrapRequest
    // (created by `pnm bootstrap request` on the recipient side),
    // not the VP-framed shape the offline-setup wizard produces.
    write_plain_bootstrap_request_for_test(&request_path, &seed_path, Some("roundtrip-test"));

    let producer_did = "did:webvh:QmPROD:producer.example.com".to_string();
    let exported_did = "did:webvh:QmEXP:example.com:services/export".to_string();
    let bundle = export_bundle_for_test(&exported_did, false);
    let signing_mb = bundle.secrets[0].private_key_multibase.clone();
    let ka_mb = bundle.secrets[1].private_key_multibase.clone();

    // A revoked key in the bundle refuses the export: the last check
    // before a key leaves the service.
    let mut revoked = crate::server::revocation::RevokedSet::default();
    revoked.add([
        affinidi_tdk::secrets_resolver::secrets::Secret::from_multibase(&ka_mb, None)
            .unwrap()
            .get_public_keymultibase()
            .unwrap(),
    ]);
    let err = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        &producer_did,
        bundle.clone(),
        ExportAssertionMode::PinnedOnly,
        &revoked,
    )
    .await
    .expect_err("a revoked key is never exported");
    assert!(err.to_string().contains("revoked"), "{err}");
    assert!(!bundle_path.exists(), "nothing written");

    let export = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        &producer_did,
        bundle,
        ExportAssertionMode::PinnedOnly,
        &crate::server::revocation::RevokedSet::default(),
    )
    .await
    .expect("export");

    assert_eq!(export.out_path, bundle_path);
    assert_eq!(export.digest.len(), 64, "SHA-256 hex");
    assert!(export.recipient_did.starts_with("did:key:z6Mk"));
    assert_eq!(export.bundle_id_hex.len(), 32, "16 bytes hex");

    let armor = std::fs::read_to_string(&bundle_path).expect("read bundle");
    let opened = open_sealed_did_secrets(&armor, &export.digest, &seed_path, None).expect("open");

    assert_eq!(opened.did, exported_did);
    assert_eq!(opened.signing_key_multibase, signing_mb);
    assert_eq!(opened.key_agreement_multibase, ka_mb);
    assert_eq!(opened.operating_keys.len(), 2);
    assert_eq!(
        opened.operating_keys[0].kid,
        format!("{exported_did}#op-ed"),
        "the real kid, never #key-0"
    );
    assert_eq!(opened.producer_did, producer_did);
    assert!(
        !opened.assertion_verified,
        "PinnedOnly should not report verified"
    );

    // Digest binding: a flipped digest must reject the bundle.
    let mut bad = export.digest.clone();
    bad.replace_range(0..1, if bad.starts_with('0') { "1" } else { "0" });
    let err = open_sealed_did_secrets(&armor, &bad, &seed_path, None).expect_err("bad digest");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("digest"),
        "expected digest mismatch error, got {msg}"
    );
}

/// Post-quantum keys are sealed only under a post-quantum suite: a v1
/// request refuses them; a v2 request carries every one, signed and
/// verified under the v2 domain tag; and a seed whose request asked for v2
/// refuses a bundle sealed v1 (a downgrade), while a v1 seed opens it.
#[tokio::test]
async fn sealed_did_secrets_carry_post_quantum_keys_only_post_quantum() {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let seed_path = tmp.path().join("seed.bin");
    let bundle_path = tmp.path().join("sealed.txt");
    let producer = "did:webvh:QmPROD:producer.example.com";
    let did = "did:webvh:QmEXP:example.com:services/export";

    write_plain_bootstrap_request_for_test(&request_path, &seed_path, None);
    let err = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        producer,
        export_bundle_for_test(did, true),
        ExportAssertionMode::PinnedOnly,
        &crate::server::revocation::RevokedSet::default(),
    )
    .await
    .expect_err("PQ keys under v1");
    assert!(err.to_string().contains("post-quantum"), "{err}");

    // v2: every key, the signature verified.
    write_v2_bootstrap_request_for_test(&request_path, &seed_path);
    let signer = Secret::generate_ed25519(None, None);
    let (_, raw) = multibase::decode(signer.get_public_keymultibase().unwrap()).unwrap();
    let signer_pub: [u8; 32] = raw[2..].try_into().unwrap();
    let bundle = export_bundle_for_test(did, true);
    let kids: Vec<String> = bundle.secrets.iter().map(|e| e.key_id.clone()).collect();
    let export = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        producer,
        bundle,
        ExportAssertionMode::DidSigned {
            signing_key_multibase: signer.get_private_keymultibase().unwrap(),
            verification_method: format!("{producer}#op-ed"),
        },
        &crate::server::revocation::RevokedSet::default(),
    )
    .await
    .expect("v2 export");
    let armor = std::fs::read_to_string(&bundle_path).expect("read bundle");
    let opened = open_sealed_did_secrets(&armor, &export.digest, &seed_path, Some(&signer_pub))
        .expect("a v2 seed opens its v2 bundle");
    assert!(opened.assertion_verified);
    let opened_kids: Vec<String> = opened
        .operating_keys
        .iter()
        .map(|k| k.kid.clone())
        .collect();
    assert_eq!(opened_kids, kids, "every key round-trips");

    // The same seed without the suite byte: the bundle's version decides, and
    // the signature is still checked under the v2 domain tag.
    let recorded = std::fs::read(&seed_path).expect("read seed");
    assert_eq!(recorded.len(), 33);
    std::fs::write(&seed_path, &recorded[..32]).expect("write bare seed");
    let opened = open_sealed_did_secrets(&armor, &export.digest, &seed_path, Some(&signer_pub))
        .expect("a bare seed opens its v2 bundle");
    assert!(opened.assertion_verified);
    assert_eq!(opened.operating_keys.len(), kids.len());
    // Under the names `pnm bootstrap request` gives it, too; a version this
    // command cannot open is refused.
    let named = |v: &str| {
        let p = tmp
            .path()
            .join(format!("00112233445566778899aabbccddeeff.{v}.key"));
        std::fs::write(&p, &recorded[..32]).expect("write named seed");
        p
    };
    open_sealed_did_secrets(&armor, &export.digest, &named("v2"), None)
        .expect("a seed named for v2 opens its v2 bundle");
    let err = open_sealed_did_secrets(&armor, &export.digest, &named("v3"), None)
        .expect_err("a seed named for v3");
    assert!(err.to_string().contains("v3"), "{err}");

    // Recorded as v1, it does not: what was asked for is what opens.
    let v1 = encode_seed_file(&BootstrapSeed::new(
        recorded[..32].try_into().unwrap(),
        Some(SealedSuite::V1X25519),
    ));
    std::fs::write(&seed_path, v1.as_slice()).expect("write v1 seed");
    open_sealed_did_secrets(&armor, &export.digest, &seed_path, None)
        .expect_err("a v1 seed must refuse a v2 bundle");

    // A v1 bundle to a seed that asked for v2: refused.
    write_plain_bootstrap_request_for_test(&request_path, &seed_path, None);
    let export = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        producer,
        export_bundle_for_test(did, false),
        ExportAssertionMode::PinnedOnly,
        &crate::server::revocation::RevokedSet::default(),
    )
    .await
    .expect("v1 export");
    let armor = std::fs::read_to_string(&bundle_path).expect("read bundle");
    let seed: [u8; 32] = std::fs::read(&seed_path)
        .expect("read seed")
        .try_into()
        .expect("32-byte seed");
    let v2 = encode_seed_file(&BootstrapSeed::new(seed, Some(SealedSuite::V2XWing)));
    std::fs::write(&seed_path, v2.as_slice()).expect("write v2 seed");
    open_sealed_did_secrets(&armor, &export.digest, &seed_path, None)
        .expect_err("a v2 seed must refuse a v1 DID-secrets bundle");
    let named = tmp.path().join("00112233445566778899aabbccddeeff.v2.key");
    std::fs::write(&named, seed).expect("write named seed");
    open_sealed_did_secrets(&armor, &export.digest, &named, None)
        .expect_err("so must a seed whose name records v2");

    let v1 = encode_seed_file(&BootstrapSeed::new(seed, Some(SealedSuite::V1X25519)));
    std::fs::write(&seed_path, v1.as_slice()).expect("write v1 seed");
    open_sealed_did_secrets(&armor, &export.digest, &seed_path, None)
        .expect("a v1 seed opens its v1 bundle");
}

/// An unrecorded suite is taken from the request file phase 1 wrote, when it
/// is the request this seed signed; any other request supplies nothing.
#[tokio::test]
async fn an_unrecorded_suite_is_taken_from_the_seeds_own_request() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let ask = build_webvh_provision_ask(
        "webvh-roundtrip-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        None,
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");

    let resolved = BootstrapSeed::new(info.seed, None).or_suite_from_request(&request_path);
    assert_eq!(resolved.suite, Some(SealedSuite::V2XWing));

    // A recorded suite is never overridden by the file.
    let kept = BootstrapSeed::new(info.seed, Some(SealedSuite::V1X25519))
        .or_suite_from_request(&request_path);
    assert_eq!(kept.suite, Some(SealedSuite::V1X25519));

    // Another seed's request, or no request at all, supplies nothing.
    let other = BootstrapSeed::new([9u8; 32], None).or_suite_from_request(&request_path);
    assert_eq!(other.suite, None);
    let missing =
        BootstrapSeed::new(info.seed, None).or_suite_from_request(&tmp.path().join("absent.json"));
    assert_eq!(missing.suite, None);
}

/// The request info's `Debug` never prints the seed.
#[tokio::test]
async fn offline_request_info_debug_redacts_the_seed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let ask = build_webvh_provision_ask(
        "webvh-roundtrip-ctx",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMockMediator",
        },
        None,
    );
    let info = write_offline_bootstrap_request(&request_path, &ask)
        .await
        .expect("write request");
    let dbg = format!("{info:?}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
    assert!(!dbg.contains(&format!("{:?}", info.seed)), "{dbg}");
}

#[tokio::test]
async fn sealed_did_secrets_export_open_roundtrip_did_signed() {
    // DidSigned path: exporter signs with a real Ed25519 key; opener
    // pins the matching pubkey and verifies the assertion.
    use affinidi_tdk::secrets_resolver::secrets::Secret;

    let tmp = tempfile::tempdir().expect("tempdir");
    let request_path = tmp.path().join("bootstrap-request.json");
    let seed_path = tmp.path().join("seed.bin");
    let bundle_path = tmp.path().join("sealed.txt");

    // Same migration path as the PinnedOnly test — plain
    // BootstrapRequest, not VP-framed.
    write_plain_bootstrap_request_for_test(&request_path, &seed_path, Some("ds-test"));

    // Producer-side signing key — generate fresh so we have both
    // halves available for the round-trip.
    let signer = Secret::generate_ed25519(None, None);
    let signer_priv = signer.get_private_keymultibase().expect("priv mb");
    let signer_pub_mb = signer.get_public_keymultibase().expect("pub mb");

    // Decode the pub multibase back to raw [u8; 32] for the opener.
    let (_, pub_raw) = multibase::decode(&signer_pub_mb).expect("decode pub mb");
    let signer_pub_bytes: [u8; 32] =
        if pub_raw.len() == 34 && pub_raw[0] == 0xed && pub_raw[1] == 0x01 {
            pub_raw[2..].try_into().expect("32 bytes")
        } else {
            pub_raw[..].try_into().expect("32 bytes")
        };

    let producer_did = "did:webvh:QmPROD:producer.example.com".to_string();
    let exported_did = "did:webvh:QmEXP:example.com:services/export".to_string();

    let export = export_sealed_did_secrets(
        &request_path,
        &bundle_path,
        &producer_did,
        export_bundle_for_test(&exported_did, false),
        ExportAssertionMode::DidSigned {
            signing_key_multibase: signer_priv.clone(),
            verification_method: format!("{producer_did}#key-0"),
        },
        &crate::server::revocation::RevokedSet::default(),
    )
    .await
    .expect("export");

    let armor = std::fs::read_to_string(&bundle_path).expect("read bundle");

    // With the correct pinned pubkey, verification succeeds.
    let opened =
        open_sealed_did_secrets(&armor, &export.digest, &seed_path, Some(&signer_pub_bytes))
            .expect("open");
    assert!(opened.assertion_verified, "DidSigned should verify");
    assert_eq!(opened.producer_did, producer_did);

    // With a wrong pinned pubkey, verification fails.
    let mut wrong = signer_pub_bytes;
    wrong[0] ^= 0x01;
    let err = open_sealed_did_secrets(&armor, &export.digest, &seed_path, Some(&wrong))
        .expect_err("wrong pubkey");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("didsigned") || msg.contains("signature") || msg.contains("verify"),
        "expected signature verification failure, got {msg}"
    );
}

#[tokio::test]
async fn offline_request_unique_client_did_per_call() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let r1 = tmp.path().join("r1.json");
    let r2 = tmp.path().join("r2.json");

    let ask = || {
        build_webvh_provision_ask(
            "webvh-test-ctx",
            &WebvhDidShape::DidcommOnly {
                mediator_did: "did:key:z6MkMockMediator",
            },
            None,
        )
    };
    let a = write_offline_bootstrap_request(&r1, &ask()).await.unwrap();
    let b = write_offline_bootstrap_request(&r2, &ask()).await.unwrap();

    // Each call mints a fresh Ed25519 seed → different did:key,
    // different nonce, different seed.
    assert_ne!(a.client_did, b.client_did, "new keypair per call");
    assert_ne!(a.nonce, b.nonce, "new nonce per call");
    assert_ne!(a.seed, b.seed, "new seed per call");
}

#[test]
fn build_ask_hosted_serverless_folds_path_no_webvh_vars() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://did.example.com",
            did_path: "services/control",
            mediator_did: Some("did:key:z6MkMed"),
            transport: TransportSelection::Both,
            remote: None,
        },
        Some("lbl"),
    );
    // Mediator-configured → the no-WebVHHosting DIDComm template. The DID
    // is still URL-hosted: the `URL` var is set so the VTA publishes the
    // log at the folded path, even though it isn't advertised as a service.
    assert_eq!(
        ask.integration_template.as_deref(),
        Some("did-host-didcomm")
    );
    assert_eq!(
        ask.integration_template_vars.get("URL"),
        Some(&serde_json::Value::String(
            "https://did.example.com/services/control".into()
        )),
    );
    assert_eq!(
        ask.integration_template_vars.get("MEDIATOR_DID"),
        Some(&serde_json::Value::String("did:key:z6MkMed".into())),
    );
    assert!(!ask.integration_template_vars.contains_key("WEBVH_SERVER"));
    assert_eq!(ask.label.as_deref(), Some("lbl"));
}

/// A service that serves its own log says so: null, which the SDK never
/// replaces with the server registered at the VTA.
#[test]
fn serving_the_own_log_is_said_in_the_ask() {
    let ask = serve_own_log(build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://did.example.com",
            did_path: "",
            mediator_did: None,
            transport: TransportSelection::Both,
            remote: None,
        },
        None,
    ));
    assert_eq!(
        ask.integration_template_vars.get("WEBVH_SERVER"),
        Some(&serde_json::Value::Null)
    );
}

#[test]
fn build_ask_hosted_tsp_only_uses_tsp_template() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://did.example.com",
            did_path: "services/control",
            mediator_did: Some("did:key:z6MkMed"),
            transport: TransportSelection::Tsp,
            remote: None,
        },
        None,
    );
    assert_eq!(ask.integration_template.as_deref(), Some("did-host-tsp"));
    assert_eq!(
        ask.integration_template_vars.get("MEDIATOR_DID"),
        Some(&serde_json::Value::String("did:key:z6MkMed".into())),
    );
    // URL-hosted even though TSP-only advertises no HTTP endpoint.
    assert_eq!(
        ask.integration_template_vars.get("URL"),
        Some(&serde_json::Value::String(
            "https://did.example.com/services/control".into()
        )),
    );
}

#[test]
fn build_ask_hosted_didcomm_selection_advertises_tsp_and_didcomm() {
    // Both/Didcomm map to did-host-didcomm, which advertises TSP + DIDComm
    // and NO WebVHHosting endpoint.
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://did.example.com",
            did_path: "services/control",
            mediator_did: Some("did:key:z6MkMed"),
            transport: TransportSelection::Didcomm,
            remote: None,
        },
        None,
    );
    assert_eq!(
        ask.integration_template.as_deref(),
        Some("did-host-didcomm")
    );
}

#[test]
fn build_ask_hosted_no_mediator_uses_daemon_template() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://did.example.com",
            did_path: ".well-known",
            mediator_did: None,
            transport: TransportSelection::Both,
            remote: None,
        },
        None,
    );
    assert_eq!(ask.integration_template.as_deref(), Some("did-host-http"));
    // `.well-known` carries no path segment, so the URL is the origin.
    assert_eq!(
        ask.integration_template_vars.get("URL"),
        Some(&serde_json::Value::String("https://did.example.com".into())),
    );
}

#[test]
fn build_ask_hosted_server_managed_injects_webvh_vars_and_keeps_origin() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://daemon.example.com",
            // ignored for the URL in server-managed mode
            did_path: "ignored",
            mediator_did: None,
            transport: TransportSelection::Both,
            remote: Some(WebvhRemoteTarget {
                server_id: "srv-1",
                domain: Some("hosting.example.com"),
                path: Some("acme"),
            }),
        },
        None,
    );
    // URL stays the daemon's own origin (not folded with did_path).
    assert_eq!(
        ask.integration_template_vars.get("URL"),
        Some(&serde_json::Value::String(
            "https://daemon.example.com".into()
        )),
    );
    assert_eq!(
        ask.integration_template_vars.get("WEBVH_SERVER"),
        Some(&serde_json::Value::String("srv-1".into())),
    );
    assert_eq!(
        ask.integration_template_vars.get("WEBVH_DOMAIN"),
        Some(&serde_json::Value::String("hosting.example.com".into())),
    );
    assert_eq!(
        ask.integration_template_vars.get("WEBVH_PATH"),
        Some(&serde_json::Value::String("acme".into())),
    );
}

#[test]
fn build_ask_server_managed_omits_domain_when_none() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::Hosted {
            origin: "https://daemon.example.com",
            did_path: ".well-known",
            mediator_did: None,
            transport: TransportSelection::Both,
            remote: Some(WebvhRemoteTarget {
                server_id: "srv-1",
                domain: None,
                path: Some("acme"),
            }),
        },
        None,
    );
    assert!(ask.integration_template_vars.contains_key("WEBVH_SERVER"));
    assert!(!ask.integration_template_vars.contains_key("WEBVH_DOMAIN"));
    assert!(ask.integration_template_vars.contains_key("WEBVH_PATH"));
}

#[test]
fn build_ask_didcomm_only_uses_server_template_no_url() {
    let ask = build_webvh_provision_ask(
        "webvh",
        &WebvhDidShape::DidcommOnly {
            mediator_did: "did:key:z6MkMed",
        },
        None,
    );
    assert_eq!(
        ask.integration_template.as_deref(),
        Some("did-host-didcomm")
    );
    assert!(!ask.integration_template_vars.contains_key("URL"));
    assert_eq!(
        ask.integration_template_vars.get("MEDIATOR_DID"),
        Some(&serde_json::Value::String("did:key:z6MkMed".into())),
    );
}

/// Setup records a context only when the VTA says that the DID just minted is
/// the context's own; otherwise it says how to get there.
#[test]
fn a_context_is_recorded_only_with_the_minted_did() {
    let minted = "did:webvh:abc:service.example";
    let check = |answer| super::online::check_context("shared", minted, answer);
    assert_eq!(check(Ok(Some(minted.into()))), Ok(()));
    let spelled = "did:scid:vh:1:abc?src=service.example";
    assert_eq!(check(Ok(Some(spelled.into()))), Ok(()));
    let other = "did:webvh:def:other.example";
    let why = check(Ok(Some(other.into()))).unwrap_err();
    assert!(
        why.contains(other) && why.contains("a context of its own"),
        "{why}"
    );
    for answer in [Ok(None), Err("no answer".to_string())] {
        let why = check(answer).unwrap_err();
        assert!(
            why.contains(minted) && why.contains("context_id = \"shared\""),
            "{why}"
        );
    }
}

/// Setup records the context in the config it wrote before, and only when the
/// VTA confirms it. The rest of the file stays as it is.
#[test]
fn the_context_is_written_into_the_saved_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let minted = "did:webvh:abc:service.example";
    let context = super::online::MintedContext {
        credential: vta_sdk::credentials::CredentialBundle {
            did: "did:key:zAdmin".into(),
            private_key_multibase: "z".into(),
            vta_did: "did:web:vta.example".into(),
            vta_url: None,
        },
        context_id: "own".into(),
        minted: minted.into(),
    };
    let saved = "[secrets]\nplaintext = \"kept\"\n\n[vta]\ndid = \"did:web:vta.example\"\n";
    std::fs::write(&path, saved).unwrap();
    for answer in [
        Err("no answer".to_string()),
        Ok(None),
        Ok(Some("did:web:other.example".into())),
    ] {
        context.record_answer(answer, &path);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
    }
    context.record_answer(Ok(Some(minted.into())), &path);
    let config: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(config["vta"]["context_id"].as_str(), Some("own"));
    assert_eq!(config["vta"]["did"].as_str(), Some("did:web:vta.example"));
    assert_eq!(config["secrets"]["plaintext"].as_str(), Some("kept"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    // A setup that fails after saving names the context and the setting.
    let todo = context.saved(&path).left_to_do().unwrap();
    for says in ["pnm contexts get own", minted, "context_id = \"own\""] {
        assert!(todo.contains(says), "{todo}");
    }
}
