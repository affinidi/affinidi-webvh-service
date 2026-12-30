//! Offline export: sealing an already-provisioned DID's secrets for migration
//! or onboarding elsewhere, and opening such a bundle.

use super::*;

// ---------------------------------------------------------------------------
// Offline export (sealed outbound for migration / onboarding)
//
// The inverse of the offline bootstrap: take an already-provisioned webvh
// identity (DID + signing + KA keys) and hand it to another party through
// an HPKE-sealed bundle that matches the format their `open_bundle` path
// expects. The receiver must have already produced a
// `bootstrap-request.json` (same shape `write_offline_bootstrap_request`
// writes), containing their ephemeral did:key + nonce.
//
// Two assertion modes. `PinnedOnly` relies on the OOB digest as the
// sole integrity anchor; `DidSigned` additionally signs a domain-tagged
// message (`b"vta-sealed-transfer/v1\0" || client_x25519_pub ||
// bundle_id`) with the producer's Ed25519 key so the receiver can verify
// against the producer DID's `#key-0` pubkey. Prefer DidSigned when both
// sides have the pubkey available; fall back to PinnedOnly for
// pinned-digest-only deployments.
// ---------------------------------------------------------------------------

/// How the exporter builds its `ProducerAssertion`.
#[derive(Debug, Clone)]
pub enum ExportAssertionMode {
    /// No in-band proof. The receiver must verify the SHA-256 digest
    /// out-of-band — that's the only trust anchor.
    PinnedOnly,
    /// Sign a domain-tagged assertion with the exporter's Ed25519 key.
    /// `signing_key_multibase` is the private key (raw seed in multibase
    /// form, same shape we persist to the secret store). `verification_method`
    /// goes on the assertion verbatim — typically `{producer_did}#key-0`.
    DidSigned {
        signing_key_multibase: String,
        verification_method: String,
    },
}

/// Result of a successful export. Use `digest` as the OOB value the
/// receiver will pass as `--expect-digest` when opening the bundle.
#[derive(Debug, Clone)]
pub struct SealedExportInfo {
    /// Where the armored sealed bundle was written.
    pub out_path: std::path::PathBuf,
    /// SHA-256 of the bundle ciphertext, lowercase hex. Communicate
    /// this to the receiver out-of-band (email, phone, etc.). For a
    /// `PinnedOnly` producer assertion this is the *only* integrity
    /// anchor protecting the seal.
    pub digest: String,
    /// The receiver's ephemeral did:key (for the operator to
    /// eyeball-check which request they just sealed to).
    pub recipient_did: String,
    /// Hex-encoded 16-byte bundle id (same as the receiver's nonce).
    pub bundle_id_hex: String,
}

/// Seal a DID's secrets — `secrets`, every key under the kid its DID
/// document gives it (`cli::exportable_bundle` builds it from the secret
/// store) — as a `DidSecrets` payload directed at the receiver described in
/// `request_path`.
///
/// `producer_did` goes into the `ProducerAssertion::producer_did` field —
/// typically the exporting service's own DID (e.g. `config.server_did`).
///
/// Sealed under the suite the request asks for (`BootstrapRequest::recipient`:
/// v1 X25519, v2 X-Wing, v3 ML-KEM-1024), never a weaker one. A bundle
/// carrying a post-quantum key is refused for a v1 request: sealing it under
/// the classical suite alone would leave the key exactly as exposed as the
/// classical keys it exists to back up.
///
/// A key in `revoked` is never sealed, nor signs the producer assertion:
/// the last check before a key leaves the service, whatever its caller
/// checked already.
pub async fn export_sealed_did_secrets(
    request_path: &Path,
    out_path: &Path,
    producer_did: &str,
    secrets: vta_sdk::did_secrets::DidSecretsBundle,
    assertion: ExportAssertionMode,
    revoked: &crate::server::revocation::RevokedSet,
) -> Result<SealedExportInfo, Box<dyn std::error::Error>> {
    if let Some(entry) = secrets
        .secrets
        .iter()
        .find(|e| revoked.contains_private(&e.private_key_multibase))
    {
        return Err(format!(
            "{} is revoked by the DID log, or suspended: it is never exported",
            entry.key_id
        )
        .into());
    }
    if let ExportAssertionMode::DidSigned {
        signing_key_multibase,
        verification_method,
    } = &assertion
        && revoked.contains_private(signing_key_multibase)
    {
        return Err(format!(
            "{verification_method} is revoked by the DID log, or suspended: it signs no producer \
             assertion"
        )
        .into());
    }
    use vta_sdk::keys::KeyType;
    use vta_sdk::sealed_transfer::bundle::{AssertionProof, DidSignedAssertion, ProducerAssertion};
    use vta_sdk::sealed_transfer::verify::did_signed_message_for;
    use vta_sdk::sealed_transfer::{
        BootstrapRequest, InMemoryNonceStore, Recipient, SealedPayloadV1, armor, bundle_digest,
        seal_payload_to,
    };

    let req_json = std::fs::read_to_string(request_path)
        .map_err(|e| format!("read {}: {e}", request_path.display()))?;
    let request: BootstrapRequest = serde_json::from_str(&req_json)
        .map_err(|e| format!("parse {}: {e}", request_path.display()))?;

    let recipient_x25519 = request.decode_client_x25519_pub()?;
    let bundle_id = request.decode_nonce()?;
    let recipient = request.recipient()?;

    if matches!(recipient, Recipient::X25519(_))
        && let Some(pq) = secrets.secrets.iter().find(|e| {
            matches!(
                e.key_type,
                KeyType::MlDsa44
                    | KeyType::MlDsa65
                    | KeyType::MlDsa87
                    | KeyType::MlKem1024
                    | KeyType::MlKem768X25519
            )
        })
    {
        return Err(format!(
            "{} holds post-quantum keys ({} is {:?}), and {} asks for classical (v1) sealing: \
             refusing to seal post-quantum keys under X25519 alone. Ask the receiver for a \
             post-quantum (v2) request",
            secrets.did,
            pq.key_id,
            pq.key_type,
            request_path.display()
        )
        .into());
    }

    let payload = SealedPayloadV1::DidSecrets(Box::new(secrets));

    let proof = match &assertion {
        ExportAssertionMode::PinnedOnly => AssertionProof::PinnedOnly,
        ExportAssertionMode::DidSigned {
            signing_key_multibase,
            verification_method,
        } => {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
            use ed25519_dalek::{Signer, SigningKey};

            // Extract the raw 32-byte Ed25519 seed from the multibase
            // private key string. We go through the affinidi-tdk Secret
            // helper so the multicodec framing matches however the key
            // was persisted at setup time.
            let signer_secret = Secret::from_multibase(signing_key_multibase, None)
                .map_err(|e| format!("invalid signing key: {e}"))?;
            let seed_bytes: [u8; 32] = signer_secret
                .get_private_bytes()
                .try_into()
                .map_err(|_| "signing key is not a 32-byte Ed25519 seed")?;
            let sk = SigningKey::from_bytes(&seed_bytes);

            // Domain-tagged message for the suite sealed under — what the
            // receiver's `verify_producer_assertion*_with_pubkey` checks.
            let msg = did_signed_message_for(&recipient, &recipient_x25519, &bundle_id);
            let sig = sk.sign(&msg);

            AssertionProof::DidSigned(DidSignedAssertion {
                did: producer_did.to_string(),
                signature_b64: B64URL.encode(sig.to_bytes()),
                verification_method: verification_method.clone(),
            })
        }
    };

    let producer = ProducerAssertion {
        producer_did: producer_did.to_string(),
        proof,
    };

    // Each export is a one-shot operation, so a fresh in-memory nonce
    // store is sufficient — we only need the "is this bundle_id reused
    // within this call?" check, not cross-invocation history (the
    // receiver's nonce is a fresh 16-byte value anyway).
    let nonce_store = InMemoryNonceStore::new();

    let sealed = seal_payload_to(&recipient, bundle_id, producer, &payload, &nonce_store).await?;
    let digest = bundle_digest(&sealed);
    let armored = armor::encode(&sealed);

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, &armored).map_err(|e| format!("write {}: {e}", out_path.display()))?;

    Ok(SealedExportInfo {
        out_path: out_path.to_path_buf(),
        digest,
        recipient_did: request.client_did,
        bundle_id_hex: hex::encode(bundle_id),
    })
}

/// Result of opening a sealed `DidSecrets` migration bundle — the inverse
/// of [`export_sealed_did_secrets`]. Carries just the DID + key material
/// the exporter included (no DID document, no VTA trust bundle — those
/// live in a `TemplateBootstrap` bundle, not a `DidSecrets` one).
// `Debug` is manual: the private keys are never printed.
#[derive(Clone)]
pub struct SealedDidSecretsResult {
    pub did: String,
    pub signing_key_multibase: String,
    pub key_agreement_multibase: String,
    /// Every key the bundle carries, under its kid
    /// (`identity::operating_keys_from_bundle`): what `import-sealed` stores
    /// as the service's operating keys.
    pub operating_keys: Vec<crate::server::secret_store::OperatingKey>,
    /// The bundle as opened, every key under the kid the exporter gave it:
    /// what `import-sealed` reads against the identity's DID document.
    pub bundle: vta_sdk::did_secrets::DidSecretsBundle,
    /// The producer DID the sealer claimed. With `PinnedOnly` assertions
    /// this is informational only; with `DidSigned` + a caller-supplied
    /// pubkey it has been cryptographically verified and `assertion_verified`
    /// is true.
    pub producer_did: String,
    /// True when the producer assertion was `DidSigned` and successfully
    /// verified against `expected_producer_pubkey`. False when the
    /// assertion was `PinnedOnly` (digest-only trust) or when no
    /// expected pubkey was supplied and the assertion was informational.
    pub assertion_verified: bool,
}

impl std::fmt::Debug for SealedDidSecretsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedDidSecretsResult")
            .field("did", &self.did)
            .field("signing_key_multibase", &"<redacted>")
            .field("key_agreement_multibase", &"<redacted>")
            .field("operating_keys", &self.operating_keys)
            .field("bundle", &self.bundle)
            .field("producer_did", &self.producer_did)
            .field("assertion_verified", &self.assertion_verified)
            .finish()
    }
}

/// The suite the name of a seed file `pnm bootstrap request` keeps records:
/// `<bundle id>.v2.key` for sealed transfer v2. `None` for any other name; a
/// version this command cannot open is refused by name.
fn suite_of_seed_name(path: &Path) -> Result<Option<SealedSuite>, String> {
    let Some(version) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".key"))
        .and_then(|n| n.rsplit_once(".v"))
        .and_then(|(_, v)| v.parse::<u8>().ok())
    else {
        return Ok(None);
    };
    match SealedSuite::from_version(version) {
        Some(suite) => Ok(Some(suite)),
        None => Err(format!(
            "{} is the seed of a request for sealed transfer v{version}, which this command \
             cannot open; make the request with the default suite",
            path.display()
        )),
    }
}

/// Open a sealed migration bundle produced by
/// [`export_sealed_did_secrets`] and surface the private key material
/// the exporter included.
///
/// Reads the ephemeral seed the receiver persisted at
/// `write_offline_bootstrap_request` time, verifies the OOB digest,
/// opens the HPKE-sealed payload, and asserts it is the `DidSecrets`
/// variant carrying one Ed25519 (signing) + one X25519 (key agreement)
/// entry keyed to the same DID.
///
/// `expected_producer_pubkey` enables `DidSigned` verification: when
/// supplied, the assertion MUST be `DidSigned`, its `producer_did` must
/// match the chunk header, and its signature must verify against the
/// given 32-byte Ed25519 pubkey. When `None`, the opener accepts both
/// `PinnedOnly` and `DidSigned` assertions and treats the producer
/// identity as informational (the OOB digest is the only anchor).
pub fn open_sealed_did_secrets(
    bundle_armor: &str,
    expect_digest: &str,
    seed_path: &Path,
    expected_producer_pubkey: Option<&[u8; 32]>,
) -> Result<SealedDidSecretsResult, Box<dyn std::error::Error>> {
    use vta_sdk::didcomm_light::ed25519_pub_to_x25519_pub;
    use vta_sdk::sealed_transfer::verify::{
        VerifiedAssertion, verify_producer_assertion_v2_with_pubkey,
        verify_producer_assertion_with_pubkey,
    };
    use vta_sdk::sealed_transfer::{
        PinnedOnlyPolicy, RequestedSuite, SealedPayloadV1, armor, derive_xwing_keypair,
        open_requested_bundle,
    };

    let seed_bytes = zeroize::Zeroizing::new(std::fs::read(seed_path).map_err(|e| {
        format!(
            "failed to read ephemeral seed at {}: {e}",
            seed_path.display()
        )
    })?);
    let seed = decode_seed_file(&seed_bytes)
        .map_err(|e| format!("ephemeral seed at {}: {e}", seed_path.display()))?;

    let bundles = armor::decode(bundle_armor)?;
    let bundle = match bundles.as_slice() {
        [one] => one,
        other => {
            return Err(format!(
                "expected exactly 1 sealed bundle in armor, got {}",
                other.len()
            )
            .into());
        }
    };

    // The bundle is opened under the suite the request asked for, and no
    // other: a v2 request never accepts these private keys sealed under the
    // classical suite alone. A `vta-request` seed file records the suite; a
    // bare 32-byte seed from `pnm bootstrap request` records it in its name
    // (`<bundle id>.v2.key`). Under any other name nothing is recorded, and the
    // bundle's own version decides.
    let recorded = match seed.suite {
        Some(suite) => Some(suite),
        None => suite_of_seed_name(seed_path)?,
    };
    let suite = match recorded.or_else(|| SealedSuite::from_version(bundle.version)) {
        Some(SealedSuite::V2XWing) => RequestedSuite::V2,
        Some(SealedSuite::V1X25519) | None => RequestedSuite::V1,
    };

    let opened = open_requested_bundle(
        &seed.seed,
        suite,
        bundle,
        Some(expect_digest),
        PinnedOnlyPolicy::RequireOobDigest,
    )?;
    if recorded.is_none() && matches!(suite, RequestedSuite::V1) {
        eprintln!(
            "  Warning: this bundle is sealed with X25519 alone, and the seed file does not record \
             which seal was asked for. If you did not ask for a classical one \
             (`pnm bootstrap request --classical`), make a new request, check that it reaches \
             the exporter unchanged, and rotate the keys of this bundle."
        );
    }

    // If the caller pinned the producer's Ed25519 pubkey, demand a
    // DidSigned assertion and verify the signature, under the suite's domain
    // tag. Otherwise the OOB digest stays the only anchor.
    let mut assertion_verified = false;
    if let Some(expected_pubkey) = expected_producer_pubkey {
        // The client X25519 key the producer signed over: the Montgomery
        // form of our seed's Ed25519 verifying key.
        use ed25519_dalek::SigningKey;
        let client_ed_pub = SigningKey::from_bytes(&seed.seed)
            .verifying_key()
            .to_bytes();
        let client_x_pub = ed25519_pub_to_x25519_pub(&client_ed_pub)
            .map_err(|e| format!("derive client X25519 pubkey: {e}"))?;
        let verified = match suite {
            RequestedSuite::V2 => {
                let (_, kem_key) = derive_xwing_keypair(&seed.seed);
                verify_producer_assertion_v2_with_pubkey(
                    &opened.producer,
                    &client_x_pub,
                    &kem_key,
                    &opened.bundle_id,
                    Some(expected_pubkey),
                )
            }
            _ => verify_producer_assertion_with_pubkey(
                &opened.producer,
                &client_x_pub,
                &opened.bundle_id,
                Some(expected_pubkey),
            ),
        }
        .map_err(|e| format!("DidSigned verification failed: {e}"))?;
        match verified {
            VerifiedAssertion::DidSignedVerified(_) => assertion_verified = true,
            VerifiedAssertion::PinnedOnlyAcknowledged(_) => {
                return Err(
                    "expected DidSigned producer assertion but bundle carries PinnedOnly — \
                     either drop the expected pubkey to accept PinnedOnly, or ask the \
                     exporter to sign"
                        .into(),
                );
            }
            VerifiedAssertion::AttestedNeedsNitroCheck(_) => {
                return Err(
                    "expected DidSigned producer assertion but bundle carries Attested (Nitro); \
                     not supported in this flow"
                        .into(),
                );
            }
        }
    }

    let did_secrets = match opened.payload {
        SealedPayloadV1::DidSecrets(boxed) => *boxed,
        _ => return Err("sealed bundle was not a DidSecrets payload".into()),
    };

    // By role and `key_id`, not by position (VTI-KEY-081). No document here:
    // the bundle's lead key, which boot then holds to the document.
    let (signing, ka) = crate::server::identity::identity_keys_from_bundle(&did_secrets, None)?;
    let operating_keys = crate::server::identity::operating_keys_from_bundle(&did_secrets, None)?;

    Ok(SealedDidSecretsResult {
        did: did_secrets.did.clone(),
        signing_key_multibase: signing,
        key_agreement_multibase: ka,
        operating_keys,
        bundle: did_secrets,
        producer_did: opened.producer.producer_did,
        assertion_verified,
    })
}
