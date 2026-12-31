//! Freshness bounds for signed messages and documents, and verification of a
//! SIOPv2 self-issued `id_token` against its issuer's resolved DID document.

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::did_common::DocumentExt;
use affinidi_tdk::didcomm::jws::envelope::JwsProtectedHeader;
use base64::Engine;

use super::error::AppError;
use super::trust_tasks::verifier::StaleKeyRefresh;

/// Maximum age of a signed message or document accepted, in seconds.
/// Older ones are refused as stale; replay caches keep entries at least
/// this long, so one still fresh enough to accept is still tracked for
/// replay detection.
pub const FRESHNESS_WINDOW_SECS: u64 = 300;

/// How far into the future a signed message or document's timestamp may sit
/// and still be accepted, absorbing ordinary clock skew between peers.
pub const FUTURE_SKEW_SECS: u64 = 60;

/// A public key a SIOPv2 `id_token` may be signed with, decoded from the
/// Multikey or AKP `publicKeyJwk` its issuer's DID document publishes, or
/// from an ML-DSA `did:key` itself.
///
/// The key decides the algorithm: the JWS `alg` header must name the one
/// algorithm its key verifies under ([`TokenKey::verifies_alg`]), never pick
/// one. Any other key type is refused when it is decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKey {
    /// Ed25519: JWS `EdDSA` (RFC 8037) or the fully specified `Ed25519`
    /// (RFC 9864).
    Ed25519([u8; 32]),
    /// ML-DSA-44 (FIPS 204), multicodec `0x1210`: JWS `ML-DSA-44` (RFC 9964).
    MlDsa44(Vec<u8>),
    /// ML-DSA-65, multicodec `0x1211`: JWS `ML-DSA-65`.
    MlDsa65(Vec<u8>),
    /// ML-DSA-87, multicodec `0x1212`: JWS `ML-DSA-87`.
    MlDsa87(Vec<u8>),
}

/// The longest Multikey [`TokenKey::from_multikey`] decodes: an ML-DSA-87
/// key (2592 bytes and a 2-byte multicodec header) is 3543 base58 characters
/// and the `z`. Anything longer is refused before it is decoded, because
/// base58 decoding costs the square of the input's length and the value comes
/// from a document the token's issuer controls.
const MAX_TOKEN_MULTIKEY_CHARS: usize = 3600;

impl TokenKey {
    /// Decode a `publicKeyMultibase`, enforcing the key length its multicodec
    /// fixes. Ed25519 and ML-DSA-44/65/87 only; any other codec is refused.
    fn from_multikey(multikey: &str) -> Result<Self, AppError> {
        if multikey.len() > MAX_TOKEN_MULTIKEY_CHARS {
            return Err(AppError::Authentication(
                "verification method key is longer than any supported key".into(),
            ));
        }
        let (codec, bytes) = affinidi_encoding::decode_multikey_checked(multikey).map_err(|e| {
            AppError::Authentication(format!("verification method key is not a Multikey: {e}"))
        })?;
        Self::from_codec(codec, bytes)
    }

    /// The key `bytes` are under the multicodec `codec`. Ed25519 and
    /// ML-DSA-44/65/87 only; any other codec is refused.
    fn from_codec(codec: affinidi_encoding::Codec, bytes: Vec<u8>) -> Result<Self, AppError> {
        use affinidi_encoding::Codec;
        match codec {
            Codec::Ed25519Pub => bytes.try_into().map(Self::Ed25519).map_err(|_| {
                AppError::Authentication("Ed25519 public key must be 32 bytes".into())
            }),
            Codec::MlDsa44Pub => Ok(Self::MlDsa44(bytes)),
            Codec::MlDsa65Pub => Ok(Self::MlDsa65(bytes)),
            Codec::MlDsa87Pub => Ok(Self::MlDsa87(bytes)),
            other => Err(AppError::Authentication(format!(
                "verification method key type {other:?} cannot sign an id_token; \
                 Ed25519 or ML-DSA-44/65/87 is required"
            ))),
        }
    }

    /// Whether a JWS whose header names `alg` may be verified with this key.
    /// Exactly the algorithm the key is for: an ML-DSA-44 key verifies only
    /// `ML-DSA-44`, never `ML-DSA-65` or `EdDSA`. An `alg` this service does
    /// not know matches no key, so it is refused.
    fn verifies_alg(&self, alg: &str) -> bool {
        match self {
            Self::Ed25519(_) => matches!(alg, "EdDSA" | "Ed25519"),
            Self::MlDsa44(_) => alg == "ML-DSA-44",
            Self::MlDsa65(_) => alg == "ML-DSA-65",
            Self::MlDsa87(_) => alg == "ML-DSA-87",
        }
    }

    /// Verify `signature` over `signing_input` (the ASCII `header.payload`).
    /// ML-DSA is pure ML-DSA with an empty context string, as RFC 9964 signs.
    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), AppError> {
        use affinidi_crypto::ml_dsa;
        let failed = || AppError::Authentication("id_token signature verification failed".into());
        match self {
            Self::Ed25519(public_key) => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                let verifying_key = VerifyingKey::from_bytes(public_key).map_err(|e| {
                    AppError::Authentication(format!("invalid Ed25519 public key: {e}"))
                })?;
                let signature = Signature::from_slice(signature).map_err(|e| {
                    AppError::Authentication(format!("id_token signature malformed: {e}"))
                })?;
                verifying_key
                    .verify(signing_input, &signature)
                    .map_err(|_| failed())
            }
            Self::MlDsa44(public_key) => {
                ml_dsa::verify_ml_dsa_44(public_key, signing_input, signature).map_err(|_| failed())
            }
            Self::MlDsa65(public_key) => {
                ml_dsa::verify_ml_dsa_65(public_key, signing_input, signature).map_err(|_| failed())
            }
            Self::MlDsa87(public_key) => {
                ml_dsa::verify_ml_dsa_87(public_key, signing_input, signature).map_err(|_| failed())
            }
        }
    }
}

/// Resolve the key a SIOPv2 `id_token` is verified with from its issuer's DID
/// document, given its `kid` (a DID URL).
///
/// The method must be listed under `authentication` and be either a
/// `Multikey` whose `publicKeyMultibase` is an Ed25519 or ML-DSA-44/65/87 key
/// ([`TokenKey::from_multikey`]), or a `JsonWebKey` / `JsonWebKey2020` whose
/// `publicKeyJwk` is an RFC 9964 AKP (ML-DSA) key ([`akp_token_key`]). Any
/// other JWK is refused, as before.
///
/// An ML-DSA `did:key` is read from the identifier ([`ml_dsa_did_key`]): the
/// DID resolver cannot resolve one yet.
///
/// Verification methods whose `type` declares them X25519 key-agreement keys
/// are refused by name first, so a `kid` pointing at the wrong key class gets
/// a precise error rather than a decoding one.
async fn resolve_verifying_key(
    did_resolver: &DIDCacheClient,
    kid: &str,
) -> Result<TokenKey, AppError> {
    let base_did = kid.split('#').next().unwrap_or(kid);

    if let Some(key) = ml_dsa_did_key(base_did, kid)? {
        return Ok(key);
    }
    let document = resolve_document(did_resolver, base_did).await?;
    listed_verifying_key(&document, base_did, kid)
}

/// The DID document of `did`, from the cache when it holds one.
async fn resolve_document(
    did_resolver: &DIDCacheClient,
    did: &str,
) -> Result<affinidi_tdk::did_common::Document, AppError> {
    let resolved = did_resolver
        .resolve(did)
        .await
        .map_err(|e| AppError::Authentication(format!("failed to resolve DID {did}: {e}")))?;
    Ok(resolved.doc)
}

/// The key `kid` names in `document`, the DID document of `base_did`, by the
/// rules of [`resolve_verifying_key`].
fn listed_verifying_key(
    document: &affinidi_tdk::did_common::Document,
    base_did: &str,
    kid: &str,
) -> Result<TokenKey, AppError> {
    // Signing in is authentication, so the key must be one the DID lists under
    // `authentication` — not merely any key in its document (an
    // `assertionMethod` key is for attestations, a `keyAgreement` key for
    // encryption).
    let fragment = kid.find('#').map(|i| &kid[i..]);
    let refers = |id: &str| id == kid || fragment.is_some_and(|f| id == f);
    let listed = document.authentication.iter().any(|r| {
        match r {
        affinidi_tdk::did_common::verification_method::VerificationRelationship::Reference(id) => {
            refers(id)
        }
        affinidi_tdk::did_common::verification_method::VerificationRelationship::VerificationMethod(
            m,
        ) => refers(m.id.as_str()),
        _ => false,
    }
    });
    if !listed {
        return Err(AppError::Authentication(format!(
            "verification method {kid} is not an authentication key of {base_did}"
        )));
    }

    let vm = document.get_verification_method(kid).ok_or_else(|| {
        AppError::Authentication(format!(
            "verification method {kid} not found in DID document"
        ))
    })?;

    // Reject obvious key-agreement (X25519) types by name.
    let vm_type = vm.type_.as_str();
    if matches!(
        vm_type,
        "X25519KeyAgreementKey2020" | "X25519KeyAgreementKey2019"
    ) {
        return Err(AppError::Authentication(format!(
            "verification method {kid} is an X25519 key-agreement key; expected a signing key"
        )));
    }
    if matches!(vm_type, "JsonWebKey" | "JsonWebKey2020") {
        return akp_token_key(kid, vm);
    }
    if vm_type != "Multikey" {
        return Err(AppError::Authentication(format!(
            "verification method {kid} is a {vm_type}; an id_token key must be a Multikey \
             or an AKP JsonWebKey"
        )));
    }
    let multikey = vm
        .property_set
        .get("publicKeyMultibase")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Authentication(format!(
                "verification method {kid} is a Multikey without publicKeyMultibase"
            ))
        })?;
    TokenKey::from_multikey(multikey)
}

/// The longest `publicKeyJwk` `pub` [`akp_token_key`] decodes: an ML-DSA-87
/// key (2592 bytes) is 3456 base64url characters. Decoding is linear; the
/// bound only keeps an issuer-chosen value from being decoded at any size.
const MAX_AKP_PUB_CHARS: usize = 3500;

/// The ML-DSA key of an RFC 9964 AKP `publicKeyJwk` method. `alg` names the
/// parameter set and `pub` must have its length (affinidi-did-common decodes
/// it); a JWK carrying `priv` is refused, as is any JWK that is not AKP.
fn akp_token_key(
    kid: &str,
    vm: &affinidi_tdk::did_common::verification_method::VerificationMethod,
) -> Result<TokenKey, AppError> {
    let jwk = vm.property_set.get("publicKeyJwk").ok_or_else(|| {
        AppError::Authentication(format!(
            "verification method {kid} is a JsonWebKey without publicKeyJwk"
        ))
    })?;
    if jwk.get("kty").and_then(|v| v.as_str()) != Some("AKP") {
        return Err(AppError::Authentication(format!(
            "verification method {kid} is a JsonWebKey that is not AKP (ML-DSA); an \
             Ed25519 id_token key must be a Multikey"
        )));
    }
    // `decode_public_key` prefers a `publicKeyMultibase`: a method carrying
    // both is ambiguous, so it is refused rather than read by either.
    if vm.property_set.contains_key("publicKeyMultibase") {
        return Err(AppError::Authentication(format!(
            "verification method {kid} carries both publicKeyJwk and publicKeyMultibase"
        )));
    }
    if jwk
        .get("pub")
        .and_then(|v| v.as_str())
        .is_some_and(|p| p.len() > MAX_AKP_PUB_CHARS)
    {
        return Err(AppError::Authentication(
            "verification method key is longer than any supported key".into(),
        ));
    }
    let (codec, bytes) = vm
        .decode_public_key()
        .map_err(|e| AppError::Authentication(format!("verification method {kid}: {e}")))?;
    TokenKey::from_codec(affinidi_encoding::Codec::from_u64(codec), bytes)
}

/// The key of an ML-DSA `did:key` (`did`), when `kid` names it.
///
/// A `did:key` is self-certifying: its one verification method, listed under
/// `authentication`, is `did:key:<multikey>#vm` for an ML-DSA key
/// (w3c-ccg/did-key-spec#78; the pre-#78 `#<multikey>` is still accepted), and
/// its key is the identifier's. The multikey must be base64url (`u`), the
/// header did:key requires for ML-DSA. The DID resolver cannot resolve an ML-DSA one
/// (affinidi-did-common 0.6.2 mints and parses it, but its `did:key`
/// resolution still refuses the ML-DSA multicodecs), so it is read here, by
/// the same rules. `None` for any other DID or key type, which the resolver
/// handles as before.
///
/// TODO(TDK): drop this once the resolver cache resolves an ML-DSA `did:key`.
fn ml_dsa_did_key(did: &str, kid: &str) -> Result<Option<TokenKey>, AppError> {
    let Some(multikey) = did.strip_prefix("did:key:") else {
        return Ok(None);
    };
    let key = match TokenKey::from_multikey(multikey) {
        Ok(key @ (TokenKey::MlDsa44(_) | TokenKey::MlDsa65(_) | TokenKey::MlDsa87(_))) => key,
        _ => return Ok(None),
    };
    // The kid must be this DID's own method, with the fragment and header
    // did:key fixes for the key type.
    let names_this_did = kid
        .split_once('#')
        .is_some_and(|(kid_did, _)| kid_did == did);
    if !names_this_did || affinidi_encoding::did_key::decode_vm(kid, true).is_err() {
        return Err(AppError::Authentication(format!(
            "verification method {kid} is not an authentication key of {did}"
        )));
    }
    Ok(Some(key))
}

// ---------------------------------------------------------------------------
// SIOPv2 self-issued `id_token` verification
// ---------------------------------------------------------------------------

/// Verified claims of a SIOPv2 self-issued `id_token`.
///
/// Only constructable via [`verify_siop_id_token`]. A function that
/// takes this type is guaranteed to be looking at a token whose
/// signature was verified against the `iss` DID's resolved
/// authentication key (Ed25519 or ML-DSA-44/65/87), under the one JWS
/// algorithm that key is for, with `iss == sub`. Caller-relevant claims are
/// surfaced eagerly so consumers don't re-parse the JWS.
#[derive(Debug, Clone)]
pub struct VerifiedSiopIdToken {
    /// `iss` (== `sub`): the self-issued `did:key`. This is the
    /// authenticated subject DID.
    pub issuer: String,
    /// `aud`: the relying-party identifier the wallet targeted.
    pub audience: String,
    /// `nonce`: must be matched against the challenge by the caller.
    pub nonce: String,
    /// `iat`: issued-at (unix seconds).
    pub issued_at: u64,
    /// `exp`: expiry (unix seconds).
    pub expires_at: u64,
}

/// Pre-verification view of the `id_token` payload JSON. Anyone with
/// the compact JWS can produce this; nothing here is trustworthy until
/// the signature is verified.
#[derive(serde::Deserialize)]
struct SiopClaims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<String>,
    nonce: Option<String>,
    iat: Option<u64>,
    exp: Option<u64>,
}

/// The key a `did:key` identifier encodes: the multibase tail of `did`,
/// decoded as [`TokenKey::from_multikey`] decodes a published key.
fn token_key_from_did_key(did: &str) -> Result<TokenKey, AppError> {
    let multikey = did
        .strip_prefix("did:key:")
        .ok_or_else(|| AppError::Authentication("id_token `iss` is not a did:key".into()))?;
    TokenKey::from_multikey(multikey)
}

/// The `iss` a compact SIOPv2 `id_token` claims, read without verifying
/// anything — so a caller can refuse a token naming a DID it would never
/// accept before [`verify_siop_id_token`] resolves that DID. `None` when the
/// token is not a compact JWS with a JSON payload carrying `iss`.
pub fn siop_id_token_claimed_issuer(id_token: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload_b64 = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice::<SiopClaims>(&bytes).ok()?.iss
}

/// Verify a SIOPv2 self-issued `id_token`: a compact JWS signed with an
/// Ed25519 (`EdDSA` / `Ed25519`) or ML-DSA-44/65/87 (RFC 9964) key.
///
/// Performs the cryptographic security checks; envelope/session/TTL
/// checks (`nonce` ↔ challenge, session state, `iss` ↔ session DID,
/// `aud` ↔ RP id) are the caller's responsibility because they need
/// session and config state this module does not own.
///
/// Steps:
/// 1. Split the compact JWS into `header.payload.signature`.
/// 2. Parse the payload JSON (pre-verify) and require `iss` present and
///    `iss == sub`.
/// 3. Resolve the authentication key for `iss`. The `kid` is honoured
///    for the verification-method lookup (resolved via
///    `resolve_verifying_key`, which also requires the key to be listed
///    under `authentication`), and the resolved
///    key's base DID must equal `iss`. Works for any DID method the
///    resolver supports — `did:key` (in-tree) and `did:webvh` (DID
///    document fetched) alike. For `did:key`, which is self-certifying,
///    the resolved key is *additionally* pinned against the key encoded
///    in the DID string, so a header pointing at a foreign DID's key
///    cannot impersonate the `iss`. For document-based methods the
///    resolved DID document is the authority.
/// 4. Require the header's `alg` to be the algorithm the resolved key is
///    for: the key fixes the algorithm, and the
///    header only has to agree with it. An unknown `alg`, or one naming
///    another algorithm or parameter set, is refused before the signature is
///    looked at.
/// 5. Verify the signature over the ASCII `header.payload` with that key.
///
/// Returns the [`VerifiedSiopIdToken`] with eagerly-parsed claims.
pub async fn verify_siop_id_token(
    id_token: &str,
    did_resolver: &DIDCacheClient,
) -> Result<VerifiedSiopIdToken, AppError> {
    verify_siop_id_token_with(id_token, did_resolver, None).await
}

/// [`verify_siop_id_token`], which with a `refresher` reads the issuer's DID
/// document once more when the token does not verify against the cached one:
/// the issuer may have changed its key since. Only a failure that another
/// document could cure is worth it, so not a DID that cannot be resolved, and
/// not a `did:key`, whose document never changes.
pub(crate) async fn verify_siop_id_token_with(
    id_token: &str,
    did_resolver: &DIDCacheClient,
    refresher: Option<&dyn StaleKeyRefresh>,
) -> Result<VerifiedSiopIdToken, AppError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // 1. Split the compact JWS.
    let mut parts = id_token.split('.');
    let (header_b64, payload_b64, sig_b64) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s), None) => (h, p, s),
            _ => {
                return Err(AppError::Authentication(
                    "id_token is not a compact JWS (header.payload.signature)".into(),
                ));
            }
        };

    // 2. Parse the payload JSON (pre-verify) and check iss == sub.
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| AppError::Authentication(format!("id_token payload not base64url: {e}")))?;
    let claims: SiopClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AppError::Authentication(format!("id_token payload not JSON: {e}")))?;

    let iss = claims
        .iss
        .ok_or_else(|| AppError::Authentication("id_token missing `iss`".into()))?;
    let sub = claims
        .sub
        .ok_or_else(|| AppError::Authentication("id_token missing `sub`".into()))?;
    if iss != sub {
        return Err(AppError::Authentication(
            "id_token `iss` does not equal `sub`".into(),
        ));
    }

    // 3. Resolve the signing key. The header `kid` drives the
    //    verification-method lookup; the resolved key's base DID must be
    //    `iss`. We additionally pin against the key encoded directly in
    //    the `iss` did:key so a `kid` pointing at a foreign DID can't
    //    sneak past resolution.
    let header = read_compact_header(header_b64)?;
    let kid = header
        .kid
        .ok_or_else(|| AppError::Authentication("id_token header missing kid".into()))?;
    let kid_base = kid.split('#').next().unwrap_or(&kid);
    if kid_base != iss {
        return Err(AppError::Authentication(
            "id_token header `kid` DID does not match `iss`".into(),
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| AppError::Authentication(format!("id_token signature not base64url: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let verify_with = |key: TokenKey| {
        // 4. The key fixes the algorithm; the header must name exactly it.
        if !key.verifies_alg(&header.alg) {
            return Err(AppError::Authentication(format!(
                "id_token header `alg` {:?} is not the algorithm its key verifies",
                header.alg
            )));
        }
        // 5. Verify the signature over the ASCII `header.payload`.
        key.verify(signing_input.as_bytes(), &sig_bytes)
    };

    // Resolve `iss`'s authentication key. The resolver handles any DID
    // method it supports — `did:key` in-tree, `did:webvh` by fetching
    // the DID document, etc. For `did:key` (self-certifying) we
    // additionally pin the resolved key against the key encoded directly
    // in the DID string, so a `kid` can't point at a foreign key. For
    // document-based methods (`did:webvh`, `did:peer`) the resolved DID
    // document is the authority — there is no in-string key to pin to.
    if iss.starts_with("did:key:") {
        let resolved_key = resolve_verifying_key(did_resolver, &kid).await?;
        if resolved_key != token_key_from_did_key(&iss)? {
            return Err(AppError::Authentication(
                "id_token `iss` did:key does not match its resolved authentication key".into(),
            ));
        }
        verify_with(resolved_key)?;
    } else {
        let document = resolve_document(did_resolver, &iss).await?;
        if let Err(stale) = listed_verifying_key(&document, &iss, &kid).and_then(verify_with) {
            let Some(refresher) = refresher else {
                return Err(stale);
            };
            if !refresher.refresh(&iss).await {
                return Err(stale);
            }
            tracing::debug!(
                iss,
                error = %stale,
                "id_token failed against the cached DID document; retrying fresh"
            );
            let document = resolve_document(did_resolver, &iss).await?;
            listed_verifying_key(&document, &iss, &kid).and_then(verify_with)?;
        }
    }

    Ok(VerifiedSiopIdToken {
        issuer: iss,
        audience: claims
            .aud
            .ok_or_else(|| AppError::Authentication("id_token missing `aud`".into()))?,
        nonce: claims
            .nonce
            .ok_or_else(|| AppError::Authentication("id_token missing `nonce`".into()))?,
        issued_at: claims
            .iat
            .ok_or_else(|| AppError::Authentication("id_token missing `iat`".into()))?,
        expires_at: claims
            .exp
            .ok_or_else(|| AppError::Authentication("id_token missing `exp`".into()))?,
    })
}

/// Parse a base64url-encoded compact-JWS protected header, the compact
/// serialization SIOPv2 uses. `alg` is required by the header's type.
fn read_compact_header(header_b64: &str) -> Result<JwsProtectedHeader, AppError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| AppError::Authentication(format!("id_token header not base64url: {e}")))?;
    serde_json::from_slice(&header_bytes)
        .map_err(|e| AppError::Authentication(format!("id_token header not JSON: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- SIOPv2 id_token helpers ----

    /// A 32-byte Ed25519 public key encodes to a `did:key:z6Mk…` whose
    /// multibase tail decodes back to the same key bytes. Round-trips
    /// the exact `0xed01 ‖ 32-byte` multicodec shape the verifier pins
    /// `iss` against.
    #[test]
    fn token_key_from_did_key_round_trips() {
        let pk = [7u8; 32];
        // 0xed01 multicodec prefix + raw key, base58btc multibase.
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(&pk);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        assert!(multibase.starts_with("z6Mk"), "got {multibase}");
        let did = format!("did:key:{multibase}");
        let decoded = token_key_from_did_key(&did).unwrap();
        assert_eq!(decoded, TokenKey::Ed25519(pk));
    }

    #[test]
    fn token_key_from_did_key_rejects_non_did_key() {
        assert!(token_key_from_did_key("did:web:example.com").is_err());
    }

    /// A did:key whose multicodec prefix is X25519 (`0xec01`) must be
    /// rejected — only signing keys (Ed25519, ML-DSA) are admissible
    /// issuers.
    #[test]
    fn token_key_from_did_key_rejects_x25519_multicodec() {
        let mut multicodec = vec![0xec, 0x01];
        multicodec.extend_from_slice(&[9u8; 32]);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        let did = format!("did:key:{multibase}");
        assert!(token_key_from_did_key(&did).is_err());
    }

    #[test]
    fn read_compact_header_reads_header_kid() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": "did:key:z6MkABC#z6MkABC",
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let header = read_compact_header(&header_b64).unwrap();
        assert_eq!(header.kid.as_deref(), Some("did:key:z6MkABC#z6MkABC"));
        assert_eq!(header.alg, "EdDSA");
    }

    #[test]
    fn a_header_without_alg_is_refused() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({ "typ": "JWT", "kid": "did:key:z6MkABC#z6MkABC" });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        assert!(read_compact_header(&header_b64).is_err());
    }

    /// End-to-end: a wallet-shaped token (EdDSA over `header.payload`,
    /// `iss == sub`, header `kid` == `<iss>#<multibase>`) verifies, and
    /// the eagerly-parsed claims surface. Uses the in-crate `did:key`
    /// resolver so no network is touched.
    #[tokio::test]
    async fn verify_siop_id_token_accepts_well_formed_token() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(&pk);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        let did = format!("did:key:{multibase}");

        let header = serde_json::json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": format!("{did}#{multibase}"),
        });
        let payload = serde_json::json!({
            "iss": did,
            "sub": did,
            "aud": "did:key:server-rp",
            "nonce": "deadbeef",
            "iat": 1_700_000_000u64,
            "exp": 1_700_003_600u64,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = sk.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        let token = format!("{signing_input}.{sig_b64}");

        let resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("did:key resolver");
        let verified = verify_siop_id_token(&token, &resolver)
            .await
            .expect("well-formed token verifies");
        assert_eq!(verified.issuer, did);
        assert_eq!(verified.audience, "did:key:server-rp");
        assert_eq!(verified.nonce, "deadbeef");
        assert_eq!(verified.issued_at, 1_700_000_000);
        assert_eq!(verified.expires_at, 1_700_003_600);
    }

    /// A flipped signature must be rejected even though everything else
    /// is well-formed — the EdDSA check is the security boundary.
    #[tokio::test]
    async fn verify_siop_id_token_rejects_bad_signature() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(&pk);
        let multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec);
        let did = format!("did:key:{multibase}");

        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": format!("{did}#{multibase}") });
        let payload = serde_json::json!({
            "iss": did, "sub": did, "aud": "rp", "nonce": "n", "iat": 1u64, "exp": 2u64,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let sig = sk.sign(format!("{header_b64}.{payload_b64}").as_bytes());
        let mut sig_bytes = sig.to_bytes();
        sig_bytes[0] ^= 0xff; // tamper
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
        let token = format!("{header_b64}.{payload_b64}.{sig_b64}");

        let resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("did:key resolver");
        assert!(verify_siop_id_token(&token, &resolver).await.is_err());
    }

    /// A signed sign-in or refresh must use a key the DID lists under
    /// `authentication`; an `assertionMethod`-only key is refused.
    #[tokio::test]
    async fn sign_in_keys_must_be_authentication_keys() {
        use affinidi_secrets_resolver::secrets::Secret;
        let secret = Secret::generate_ed25519(None, Some(&[4u8; 32]));
        let pk = secret.get_public_keymultibase().unwrap();
        let mut resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        for (did, rel) in [
            ("did:web:auth.example", "authentication"),
            ("did:web:assert.example", "assertionMethod"),
        ] {
            let doc: affinidi_tdk::did_common::Document =
                serde_json::from_value(serde_json::json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": format!("{did}#key-1"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": pk,
                    }],
                    rel: [format!("{did}#key-1")],
                }))
                .unwrap();
            resolver.add_did_document(did, doc).await;
        }
        resolve_verifying_key(&resolver, "did:web:auth.example#key-1")
            .await
            .expect("authentication key accepted");
        let err = resolve_verifying_key(&resolver, "did:web:assert.example#key-1")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not an authentication key"),
            "{err}"
        );
    }

    /// Puts `next` into the cache in place of the document there, when allowed.
    struct NewDocument {
        client: DIDCacheClient,
        next: affinidi_tdk::did_common::Document,
        allow: bool,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl StaleKeyRefresh for NewDocument {
        async fn refresh(&self, did: &str) -> bool {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.allow {
                self.client.remove(did).await;
                self.client
                    .clone()
                    .add_did_document(did, self.next.clone())
                    .await;
            }
            self.allow
        }
    }

    /// An issuer that has changed its key signs in with the new one while the
    /// cache still holds its former document: the document is read once more,
    /// when the allowance permits. A token that no document verifies is refused
    /// after one more reading, and one that verifies causes none.
    #[tokio::test]
    async fn a_changed_key_is_looked_up_once_more() {
        use affinidi_secrets_resolver::secrets::Secret;
        use ed25519_dalek::{Signer, SigningKey};

        let did = "did:web:changed.example";
        let multikey = |seed: u8| {
            Secret::generate_ed25519(None, Some(&[seed; 32]))
                .get_public_keymultibase()
                .unwrap()
        };
        let token = |seed: u8| {
            id_token(did, "EdDSA", |input| {
                SigningKey::from_bytes(&[seed; 32])
                    .sign(input)
                    .to_bytes()
                    .to_vec()
            })
        };
        let next = resolver_with_key(did, &multikey(22))
            .await
            .resolve(did)
            .await
            .unwrap()
            .doc;
        // (key that signs, refresh allowed, accepted, documents read again)
        for (seed, allow, accepted, calls) in [
            (22, true, true, 1),
            (22, false, false, 1),
            (23, true, false, 1),
            (21, true, true, 0),
        ] {
            let client = resolver_with_key(did, &multikey(21)).await;
            let refresher = NewDocument {
                client: client.clone(),
                next: next.clone(),
                allow,
                calls: Default::default(),
            };
            let verified = verify_siop_id_token_with(&token(seed), &client, Some(&refresher)).await;
            assert_eq!(verified.is_ok(), accepted, "key {seed}, allowed {allow}");
            assert_eq!(
                refresher.calls.load(std::sync::atomic::Ordering::SeqCst),
                calls,
                "key {seed}, allowed {allow}"
            );
        }
    }

    // ---- ML-DSA id_tokens ----

    /// Signs `data` with an ML-DSA seed, as `affinidi_crypto::ml_dsa` does.
    type MlDsaSign = fn(&[u8], &[u8]) -> Result<Vec<u8>, affinidi_crypto::CryptoError>;

    /// One ML-DSA parameter set: its JWS `alg` (RFC 9964), its multicodec,
    /// and how to make a key pair and sign with it.
    struct MlDsaSet {
        alg: &'static str,
        codec: u64,
        generate: fn(Option<&[u8; 32]>) -> affinidi_crypto::ml_dsa::KeyPair,
        sign: MlDsaSign,
    }

    fn ml_dsa_sets() -> [MlDsaSet; 3] {
        use affinidi_crypto::ml_dsa;
        [
            MlDsaSet {
                alg: "ML-DSA-44",
                codec: affinidi_encoding::ML_DSA_44_PUB,
                generate: ml_dsa::generate_ml_dsa_44,
                sign: ml_dsa::sign_ml_dsa_44,
            },
            MlDsaSet {
                alg: "ML-DSA-65",
                codec: affinidi_encoding::ML_DSA_65_PUB,
                generate: ml_dsa::generate_ml_dsa_65,
                sign: ml_dsa::sign_ml_dsa_65,
            },
            MlDsaSet {
                alg: "ML-DSA-87",
                codec: affinidi_encoding::ML_DSA_87_PUB,
                generate: ml_dsa::generate_ml_dsa_87,
                sign: ml_dsa::sign_ml_dsa_87,
            },
        ]
    }

    /// A resolver holding `did`'s document, which lists `multikey` as
    /// `#key-1` under `authentication`.
    async fn resolver_with_key(did: &str, multikey: &str) -> DIDCacheClient {
        let mut resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        let doc: affinidi_tdk::did_common::Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey,
            }],
            "authentication": [format!("{did}#key-1")],
        }))
        .unwrap();
        resolver.add_did_document(did, doc).await;
        resolver
    }

    /// A compact `id_token` for `did` with the header `alg` given, signed by
    /// `sign` over `header.payload`.
    fn id_token(did: &str, alg: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({ "alg": alg, "typ": "JWT", "kid": format!("{did}#key-1") });
        let payload = serde_json::json!({
            "iss": did, "sub": did, "aud": "did:web:rp.example", "nonce": "n-1",
            "iat": 1_700_000_000u64, "exp": 1_700_003_600u64,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        let signature = sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// Each ML-DSA parameter set signs an `id_token` that verifies against
    /// the Multikey (`0x1210` / `0x1211` / `0x1212`) its issuer's document
    /// publishes, under that set's own RFC 9964 `alg`.
    #[tokio::test]
    async fn an_ml_dsa_id_token_verifies_for_each_parameter_set() {
        for set in ml_dsa_sets() {
            let did = format!("did:web:{}.example", set.alg.to_lowercase());
            let pair = (set.generate)(Some(&[3u8; 32]));
            let multikey = affinidi_encoding::encode_multikey(set.codec, &pair.public_bytes);
            let resolver = resolver_with_key(&did, &multikey).await;
            let token = id_token(&did, set.alg, |input| {
                (set.sign)(&pair.private_bytes, input).unwrap()
            });
            let verified = verify_siop_id_token(&token, &resolver)
                .await
                .unwrap_or_else(|e| panic!("{} id_token must verify: {e}", set.alg));
            assert_eq!(verified.issuer, did);
            assert_eq!(verified.nonce, "n-1");
        }
    }

    /// The key fixes the algorithm. A header naming another parameter set,
    /// EdDSA, an algorithm this service does not know, or `none` is refused
    /// even when the signature itself is the key's own.
    #[tokio::test]
    async fn an_id_token_whose_alg_is_not_its_keys_is_refused() {
        for set in ml_dsa_sets() {
            let did = format!("did:web:{}-mismatch.example", set.alg.to_lowercase());
            let pair = (set.generate)(Some(&[4u8; 32]));
            let multikey = affinidi_encoding::encode_multikey(set.codec, &pair.public_bytes);
            let resolver = resolver_with_key(&did, &multikey).await;
            let others = ml_dsa_sets().map(|other| other.alg);
            let wrong = others
                .iter()
                .copied()
                .filter(|alg| *alg != set.alg)
                .chain(["EdDSA", "Ed25519", "ML-DSA", "ES256", "none"]);
            for alg in wrong {
                let token = id_token(&did, alg, |input| {
                    (set.sign)(&pair.private_bytes, input).unwrap()
                });
                let err = verify_siop_id_token(&token, &resolver)
                    .await
                    .expect_err("a mismatched alg must be refused");
                assert!(
                    err.to_string()
                        .contains("is not the algorithm its key verifies"),
                    "{} key, alg {alg}: {err}",
                    set.alg
                );
            }
        }

        // And the converse: an Ed25519 key never verifies an ML-DSA `alg`.
        let secret =
            affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, Some(&[6u8; 32]));
        let did = "did:web:ed25519-mismatch.example";
        let resolver = resolver_with_key(did, &secret.get_public_keymultibase().unwrap()).await;
        let token = id_token(did, "ML-DSA-44", |_| vec![0u8; 2420]);
        let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("is not the algorithm its key verifies"),
            "{err}"
        );
    }

    /// A signature by another key of the same parameter set is refused: the
    /// `alg` agreeing with the key is necessary, not sufficient.
    #[tokio::test]
    async fn an_ml_dsa_id_token_signed_by_another_key_is_refused() {
        for set in ml_dsa_sets() {
            let did = format!("did:web:{}-forged.example", set.alg.to_lowercase());
            let published = (set.generate)(Some(&[5u8; 32]));
            let impostor = (set.generate)(Some(&[9u8; 32]));
            let multikey = affinidi_encoding::encode_multikey(set.codec, &published.public_bytes);
            let resolver = resolver_with_key(&did, &multikey).await;
            let token = id_token(&did, set.alg, |input| {
                (set.sign)(&impostor.private_bytes, input).unwrap()
            });
            let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
            assert!(
                err.to_string().contains("signature verification failed"),
                "{}: {err}",
                set.alg
            );
        }
    }

    /// A resolver holding `did`'s document, which lists `jwk` as a
    /// `JsonWebKey` `#key-1` under `authentication`.
    async fn resolver_with_jwk(did: &str, jwk: serde_json::Value) -> DIDCacheClient {
        let mut resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        let doc: affinidi_tdk::did_common::Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": jwk,
            }],
            "authentication": [format!("{did}#key-1")],
        }))
        .unwrap();
        resolver.add_did_document(did, doc).await;
        resolver
    }

    /// The public AKP JWK (RFC 9964) of an ML-DSA key pair.
    fn akp_public_jwk(alg: &str, public_bytes: &[u8]) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        serde_json::json!({ "kty": "AKP", "alg": alg, "pub": URL_SAFE_NO_PAD.encode(public_bytes) })
    }

    /// Each ML-DSA parameter set's key may be published as an AKP
    /// `publicKeyJwk`: its `id_token` verifies under its own `alg`, and under
    /// no other.
    #[tokio::test]
    async fn an_ml_dsa_id_token_verifies_against_an_akp_public_key_jwk() {
        for set in ml_dsa_sets() {
            let did = format!("did:web:{}-akp.example", set.alg.to_lowercase());
            let pair = (set.generate)(Some(&[10u8; 32]));
            let resolver =
                resolver_with_jwk(&did, akp_public_jwk(set.alg, &pair.public_bytes)).await;
            let token = id_token(&did, set.alg, |input| {
                (set.sign)(&pair.private_bytes, input).unwrap()
            });
            let verified = verify_siop_id_token(&token, &resolver)
                .await
                .unwrap_or_else(|e| panic!("{} AKP id_token must verify: {e}", set.alg));
            assert_eq!(verified.issuer, did);

            for other in ml_dsa_sets()
                .map(|o| o.alg)
                .into_iter()
                .filter(|a| *a != set.alg)
            {
                let token = id_token(&did, other, |input| {
                    (set.sign)(&pair.private_bytes, input).unwrap()
                });
                let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
                assert!(
                    err.to_string()
                        .contains("is not the algorithm its key verifies"),
                    "{} key, alg {other}: {err}",
                    set.alg
                );
            }
        }
    }

    /// An AKP JWK whose `alg` names another parameter set than its `pub`'s
    /// length, one carrying `priv`, and a non-AKP JWK are all refused.
    #[tokio::test]
    async fn a_malformed_or_non_akp_public_key_jwk_is_refused() {
        let sets = ml_dsa_sets();
        let pair = (sets[1].generate)(Some(&[11u8; 32]));
        let mismatched = akp_public_jwk("ML-DSA-44", &pair.public_bytes);
        let mut with_priv = akp_public_jwk("ML-DSA-65", &pair.public_bytes);
        with_priv["priv"] = serde_json::json!("AAAA");
        let okp = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" });
        for (n, jwk) in [mismatched, with_priv, okp].into_iter().enumerate() {
            let did = format!("did:web:bad-jwk-{n}.example");
            let resolver = resolver_with_jwk(&did, jwk).await;
            let token = id_token(&did, "ML-DSA-65", |input| {
                (sets[1].sign)(&pair.private_bytes, input).unwrap()
            });
            assert!(
                verify_siop_id_token(&token, &resolver).await.is_err(),
                "JWK {n} must be refused"
            );
        }
    }

    /// A compact `id_token` whose `iss`/`sub` is `did` and whose `kid` is
    /// `kid`, signed by `sign`.
    fn id_token_with_kid(
        did: &str,
        kid: &str,
        alg: &str,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({ "alg": alg, "typ": "JWT", "kid": kid });
        let payload = serde_json::json!({
            "iss": did, "sub": did, "aud": "did:web:rp.example", "nonce": "n-1",
            "iat": 1_700_000_000u64, "exp": 1_700_003_600u64,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(sign(signing_input.as_bytes()))
        )
    }

    /// An ML-DSA `did:key`, minted by affinidi-did-common, signs in for each
    /// parameter set under its own `alg`; another `alg`, another key's
    /// signature, and a `kid` that is not the did:key's one method are all
    /// refused. The resolver holds nothing: the key is the identifier's.
    #[tokio::test]
    async fn an_ml_dsa_did_key_id_token_verifies_for_each_parameter_set() {
        use affinidi_crypto::KeyType;
        use affinidi_did_common::DID;

        let resolver = DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .unwrap();
        for (set, key_type) in
            ml_dsa_sets()
                .into_iter()
                .zip([KeyType::MlDsa44, KeyType::MlDsa65, KeyType::MlDsa87])
        {
            let (did, key) = DID::generate_key(key_type).expect("did-common mints it");
            let did = did.to_string();
            let seed = key.private_bytes().to_vec();
            let sign = |input: &[u8]| (set.sign)(&seed, input).unwrap();

            let token = id_token_with_kid(&did, &key.id, set.alg, sign);
            let verified = verify_siop_id_token(&token, &resolver)
                .await
                .unwrap_or_else(|e| panic!("{} did:key id_token must verify: {e}", set.alg));
            assert_eq!(verified.issuer, did);

            let other = if set.alg == "ML-DSA-44" {
                "ML-DSA-65"
            } else {
                "ML-DSA-44"
            };
            let token = id_token_with_kid(&did, &key.id, other, sign);
            let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
            assert!(
                err.to_string()
                    .contains("is not the algorithm its key verifies"),
                "{}: {err}",
                set.alg
            );

            let impostor = (set.generate)(Some(&[12u8; 32]));
            let token = id_token_with_kid(&did, &key.id, set.alg, |input| {
                (set.sign)(&impostor.private_bytes, input).unwrap()
            });
            let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
            assert!(
                err.to_string().contains("signature verification failed"),
                "{}: {err}",
                set.alg
            );

            let token = id_token_with_kid(&did, &format!("{did}#key-1"), set.alg, sign);
            let err = verify_siop_id_token(&token, &resolver).await.unwrap_err();
            assert!(
                err.to_string().contains("is not an authentication key"),
                "{}: {err}",
                set.alg
            );

            // did-common mints the spec form, `did:key:u…#vm`
            // (w3c-ccg/did-key-spec#78); the pre-#78 `#u…` still verifies.
            assert!(did.starts_with("did:key:u"), "{}: {did}", set.alg);
            assert_eq!(key.id, format!("{did}#vm"), "{}", set.alg);
            let multikey = did.strip_prefix("did:key:").unwrap();
            let token = id_token_with_kid(&did, &format!("{did}#{multikey}"), set.alg, sign);
            verify_siop_id_token(&token, &resolver)
                .await
                .unwrap_or_else(|e| panic!("{} legacy kid must verify: {e}", set.alg));

            // The same key base58btc-encoded is not a did:key for ML-DSA.
            let z = format!(
                "did:key:{}",
                affinidi_encoding::encode_multikey(set_codec(set.alg), key.public_bytes())
            );
            let token = id_token_with_kid(&z, &format!("{z}#vm"), set.alg, sign);
            assert!(
                verify_siop_id_token(&token, &resolver).await.is_err(),
                "{}",
                set.alg
            );
        }
    }

    /// The multicodec of the ML-DSA parameter set `alg` names.
    fn set_codec(alg: &str) -> u64 {
        match alg {
            "ML-DSA-44" => affinidi_encoding::ML_DSA_44_PUB,
            "ML-DSA-65" => affinidi_encoding::ML_DSA_65_PUB,
            _ => affinidi_encoding::ML_DSA_87_PUB,
        }
    }

    /// A published key of a type that cannot sign an `id_token` is refused
    /// whatever `alg` the header names: fail closed on what is not known.
    #[tokio::test]
    async fn an_id_token_key_of_another_type_is_refused() {
        // A P-256 Multikey (compressed point) and an X25519 one.
        let mut p256 = vec![0x02u8];
        p256.extend_from_slice(&[7u8; 32]);
        for multikey in [
            affinidi_encoding::encode_multikey(affinidi_encoding::P256_PUB, &p256),
            affinidi_encoding::encode_multikey(affinidi_encoding::X25519_PUB, &[8u8; 32]),
        ] {
            let did = "did:web:other-type.example";
            let resolver = resolver_with_key(did, &multikey).await;
            for alg in ["ES256", "EdDSA", "ML-DSA-44"] {
                let token = id_token(did, alg, |_| vec![0u8; 64]);
                assert!(verify_siop_id_token(&token, &resolver).await.is_err());
            }
        }
        // A Multikey longer than any key this service reads is refused
        // before it is decoded.
        let oversized = format!("z{}", "2".repeat(MAX_TOKEN_MULTIKEY_CHARS));
        let err = TokenKey::from_multikey(&oversized).unwrap_err();
        assert!(
            err.to_string().contains("longer than any supported key"),
            "{err}"
        );
    }
}
