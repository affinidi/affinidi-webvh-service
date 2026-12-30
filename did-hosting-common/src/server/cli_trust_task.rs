//! Shared `send-trust-task` CLI logic: sign one Trust Task with the keys of a
//! `did:key`, or of a DID that lists its own (a secrets bundle),
//! `POST` it to a running control plane's `/api/trust-tasks`, verify the
//! signed reply, and print the response payload as JSON.
//!
//! Every management operation is a Trust Task (`docs/trust-tasks.md`), so this
//! is the operator's command-line path to all of them — the runbooks use it
//! for `identity/list`, `identity/retire`, `domain/assign`,
//! `registry/purge-domain` and the rest. `did-hosting-control` and
//! `did-hosting-daemon` both expose it; `fetch-metrics`
//! ([`super::cli_metrics`]) is this with a fixed type and a narrower output.
//!
//! The signer is authorised exactly as any other client is: on its own proof
//! and its ACL entry. Nothing here bypasses the gate.

use std::path::Path;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy as CacheHostPolicy;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use serde_json::Value;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::provision_client::EphemeralSetupKey;

use super::identity::{MethodRef, ed25519_signing_set, pq_signing_set, signing_secret_matches};
use super::key_pull::InstallBundle;
use super::trust_tasks::requester::{Service, send_request};
use super::trust_tasks::{HostPolicy, RequesterKeys, TransportBoundVerifier};

/// The registry prefix every Type URI this workspace speaks starts with.
const SPEC_PREFIX: &str = "https://trusttasks.org/spec/";

/// The pinned task versions, the same file the generated types are built
/// from: a `type_uri = "…"` line per task.
const LOCK: &str = include_str!("../../trust-tasks.lock");

/// Every Type URI pinned in `trust-tasks.lock`, plus the framework's own
/// discovery task.
// trust-task-discovery/0.4 is deprecated in trust-tasks-rs 0.45 in favour of
// 0.5. Moving to 0.5 changes what peers see on the wire, so it is its own
// change; until then the 0.4 types stay in use on purpose.
#[allow(deprecated)]
pub fn known_type_uris() -> Vec<String> {
    let mut uris: Vec<String> = LOCK
        .lines()
        .filter_map(|line| line.trim().strip_prefix("type_uri = "))
        .map(|v| v.trim().trim_matches('"').to_owned())
        .collect();
    uris.push(
        <trust_tasks_rs::specs::trust_task_discovery::v0_4::Payload as trust_tasks_rs::Payload>::TYPE_URI
            .to_owned(),
    );
    uris
}

/// Resolve `--type`: a full Type URI, or its `<slug>/<version>` short form
/// (`identity/list/0.1` for `…/spec/did-management/identity/list/0.1`, or the
/// full slug `did-management/identity/list/0.1`). Refuses a type this
/// workspace does not pin, and an ambiguous short form, naming the candidates.
pub fn resolve_type_uri(input: &str) -> Result<String, String> {
    let known = known_type_uris();
    let input = input.trim();
    if input.contains('#') {
        return Err(format!(
            "`{input}` names a response; give the request's Type URI or slug/version"
        ));
    }
    if input.starts_with("https://") {
        return known
            .iter()
            .find(|u| *u == input)
            .cloned()
            .ok_or_else(|| format!("`{input}` is not a Trust Task this workspace speaks"));
    }
    let short = input.trim_start_matches('/');
    let exact = format!("{SPEC_PREFIX}{short}");
    if known.contains(&exact) {
        return Ok(exact);
    }
    let suffix = format!("/{short}");
    let matches: Vec<&String> = known.iter().filter(|u| u.ends_with(&suffix)).collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(format!(
            "`{input}` is not a Trust Task this workspace speaks (see docs/trust-tasks.md; \
             give `<slug>/<version>`, e.g. `identity/list/0.1`)"
        )),
        many => Err(format!(
            "`{input}` is ambiguous; give the full slug: {}",
            many.iter()
                .map(|u| u.trim_start_matches(SPEC_PREFIX))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Parse the request payload: `--payload` JSON, or the contents of
/// `--payload-file`, or `{}` when neither is given. It must be a JSON object.
pub fn parse_payload(inline: Option<&str>, file: Option<&Path>) -> Result<Value, String> {
    let text = match (inline, file) {
        (Some(_), Some(_)) => return Err("give --payload or --payload-file, not both".into()),
        (Some(s), None) => s.to_owned(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?,
        (None, None) => "{}".to_owned(),
    };
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("the payload is not JSON: {e}"))?;
    if !value.is_object() {
        return Err("the payload must be a JSON object".into());
    }
    Ok(value)
}

/// Sign `payload` as a `type_uri` request with the keys in the `--key` file,
/// POST it to `server_did`'s `/api/trust-tasks`, verify the reply is `server_did`'s own
/// signed `#response`, and return its payload. A signed `trust-task-error`
/// (and an unsigned refusal) is returned as an error naming its code.
///
/// `url` overrides the endpoint; when absent the base is derived from
/// `default_host` / `default_port` (a wildcard bind is dialled as loopback).
pub async fn send_signed_task(
    server_did: &str,
    key_path: &Path,
    url: Option<String>,
    default_host: &str,
    default_port: u16,
    type_uri: &str,
    payload: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let base = url.unwrap_or_else(|| loopback_base_url(default_host, default_port));
    let endpoint = format!("{}/api/trust-tasks", base.trim_end_matches('/'));

    // Resolve `server_did` to verify its signed reply — proves the answer came
    // from the real service DID, not another process holding the port.
    // `AllowPrivate`: this command dials a loopback/private endpoint by
    // default, and a service provisioned on `localhost` serves its DID log
    // from a host the default `PublicOnly` policy would refuse.
    let resolver = DIDCacheClient::new(
        DIDCacheConfigBuilder::default()
            .with_host_policy(CacheHostPolicy::AllowPrivate)
            .build(),
    )
    .await
    .map_err(|e| format!("could not build a DID resolver: {e}"))?;
    let verifier = TransportBoundVerifier::with_did_cache_and_host_policy(
        resolver.clone(),
        HostPolicy::AllowPrivate,
    );

    let (from, keys) = load_signer(key_path, &resolver).await?;
    let service = Service {
        did: server_did,
        url: &endpoint,
        resolver: &resolver,
        verifier: &verifier,
    };
    let reply = send_request(type_uri, &from, &keys, &service, payload)
        .await
        .map_err(|e| format!("request to {endpoint} failed: {e}"))?;

    // A verified document from the real service DID. `read_reply` demands it
    // be this task's `#response` and reports a signed `trust-task-error` by
    // its code.
    let payload: Value = crate::witness_client::read_reply(type_uri, reply)
        .map_err(|e| format!("request to {endpoint}: {e}"))?;
    Ok(payload)
}

/// The DID and keys in the `--key` file: the did:key JSON `setup
/// --setup-key-out` writes, or a DID secrets bundle (`did` and `secrets`) of a
/// DID that lists its own keys. Of a bundle, the keys used are the ones the
/// DID's current document lists for its own requests.
async fn load_signer(
    path: &Path,
    resolver: &DIDCacheClient,
) -> Result<(String, RequesterKeys), Box<dyn std::error::Error>> {
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?,
    );
    // Not the parser's own words, which can quote the file.
    if let Ok(bundle) = serde_json::from_str::<DidSecretsBundle>(&text) {
        let bundle = InstallBundle(bundle);
        let document = resolver
            .resolve(&bundle.0.did)
            .await
            .map_err(|e| format!("could not resolve {}: {e}", bundle.0.did))?
            .doc;
        return bundle_signer(&bundle.0, &serde_json::to_value(&document)?);
    }

    let key = EphemeralSetupKey::load_from(path)?;
    let from = key.did.clone();
    let mut signer = Secret::from_multibase(key.private_key_multibase(), None)
        .map_err(|e| format!("the key is not a usable signing key: {e}"))?;
    // Pin the signer's verificationMethod to the did:key's own VM
    // (`did:key:<mb>#<mb>`). `from_multibase` leaves a hash-derived id the
    // issuer does not control, so the recipient would reject the proof.
    let public_mb = signer
        .get_public_keymultibase()
        .map_err(|e| format!("the key has no usable public key: {e}"))?;
    signer.id = format!("{from}#{public_mb}");
    Ok((from, signer.into()))
}

/// The keys of `bundle` that `document`, its DID's, lists for signing requests:
/// an Ed25519 one, and an ML-DSA-65 one where the document lists any ML-DSA
/// key. A bundle without it is refused rather than signed with half.
fn bundle_signer(
    bundle: &DidSecretsBundle,
    document: &Value,
) -> Result<(String, RequesterKeys), Box<dyn std::error::Error>> {
    let did = &bundle.did;
    // The first of the `listed` keys that the bundle holds, of type `wanted`.
    let held = |listed: &[MethodRef], wanted: KeyType| -> Result<Option<Secret>, String> {
        for method in listed {
            let Some(entry) = bundle.secrets.iter().find(|e| e.key_id == method.kid) else {
                continue;
            };
            let key = vta_sdk::did_key::secret_from_entry(entry)
                .map_err(|e| format!("the bundle's key {} cannot be used: {e}", method.kid))?;
            if key.get_key_type() != wanted {
                continue;
            }
            signing_secret_matches(
                &key.get_private_keymultibase().map_err(|e| e.to_string())?,
                &method.kid,
                method.public_multibase.as_deref(),
            )?;
            return Ok(Some(key));
        }
        Ok(None)
    };
    let classical =
        held(&ed25519_signing_set(did, document), KeyType::Ed25519)?.ok_or_else(|| {
            format!("the bundle holds no Ed25519 key that {did} lists to sign requests with")
        })?;
    let keys = RequesterKeys::from(classical);
    let listed = pq_signing_set(did, document);
    if listed.is_empty() {
        return Ok((did.clone(), keys));
    }
    let post_quantum = held(&listed, KeyType::MlDsa65)?.ok_or_else(|| {
        format!("{did} lists an ML-DSA key, and the bundle holds no ML-DSA-65 key it lists")
    })?;
    Ok((did.clone(), keys.with_post_quantum(post_quantum)?))
}

/// The `send-trust-task` command: resolve `--type`, parse the payload, send,
/// and print the response payload as pretty JSON on stdout.
// One argument per CLI flag; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
pub async fn run_send_trust_task(
    server_did: &str,
    key_path: &Path,
    url: Option<String>,
    default_host: &str,
    default_port: u16,
    task_type: &str,
    payload: Option<&str>,
    payload_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let type_uri = resolve_type_uri(task_type)?;
    let payload = parse_payload(payload, payload_file)?;
    let response = send_signed_task(
        server_did,
        key_path,
        url,
        default_host,
        default_port,
        &type_uri,
        payload,
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

/// The default base URL when `--url` is not given.
///
/// `host` is the service's configured bind host. A bare IPv6 literal (`::1`, a
/// global address) must be bracketed in a URL authority, and an unspecified
/// bind (`0.0.0.0` / `::`) is not itself dialable — map it to the matching
/// loopback. Parsing through `IpAddr` and formatting via `SocketAddr` gets the
/// bracketing right for every case; a non-IP host (a DNS name) is used verbatim.
pub(crate) fn loopback_base_url(host: &str, port: u16) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            let dial = match ip {
                std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                }
                std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                }
                other => other,
            };
            format!("http://{}", std::net::SocketAddr::new(dial, port))
        }
        Err(_) => format!("http://{host}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_uri_is_a_spec_uri() {
        let known = known_type_uris();
        assert!(
            known.len() > 50,
            "the lock pins every task: {}",
            known.len()
        );
        assert!(
            known.iter().all(|u| u.starts_with(SPEC_PREFIX)),
            "{known:?}"
        );
    }

    #[test]
    fn resolves_short_forms_and_full_uris() {
        let full = "https://trusttasks.org/spec/did-management/identity/list/0.1";
        assert_eq!(resolve_type_uri(full).unwrap(), full);
        assert_eq!(resolve_type_uri("identity/list/0.1").unwrap(), full);
        assert_eq!(
            resolve_type_uri("did-management/identity/list/0.1").unwrap(),
            full
        );
        assert_eq!(
            resolve_type_uri("registry/purge-domain/0.1").unwrap(),
            "https://trusttasks.org/spec/did-management/registry/purge-domain/0.1"
        );
        assert_eq!(
            resolve_type_uri("acl/list/0.3").unwrap(),
            "https://trusttasks.org/spec/acl/list/0.3"
        );
    }

    #[test]
    fn refuses_unknown_versions_responses_and_ambiguity() {
        // A version the lock does not pin.
        assert!(resolve_type_uri("identity/list/9.9").is_err());
        assert!(resolve_type_uri("https://trusttasks.org/spec/nope/0.1").is_err());
        // A reply is not something to send.
        assert!(resolve_type_uri("identity/list/0.1#response").is_err());
        // `list/0.1` is a suffix of several tasks; the error names them.
        let err = resolve_type_uri("list/0.1").unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn the_metrics_task_resolves_to_the_generated_type() {
        use crate::tasks::did_management::server::metrics::v0_1;
        use trust_tasks_rs::Payload;
        assert_eq!(
            resolve_type_uri("server/metrics/0.1").unwrap(),
            <v0_1::Payload as Payload>::TYPE_URI
        );
    }

    #[test]
    fn payload_parsing() {
        assert_eq!(parse_payload(None, None).unwrap(), serde_json::json!({}));
        assert_eq!(
            parse_payload(Some(r#"{"domain":"a.example"}"#), None).unwrap(),
            serde_json::json!({"domain": "a.example"})
        );
        assert!(parse_payload(Some("[1]"), None).is_err());
        assert!(parse_payload(Some("not json"), None).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.json");
        std::fs::write(&path, r#"{"generation": 0}"#).unwrap();
        assert_eq!(
            parse_payload(None, Some(&path)).unwrap(),
            serde_json::json!({"generation": 0})
        );
        assert!(parse_payload(Some("{}"), Some(&path)).is_err());
    }

    #[test]
    fn maps_wildcard_binds_to_loopback() {
        assert_eq!(loopback_base_url("0.0.0.0", 8530), "http://127.0.0.1:8530");
        assert_eq!(loopback_base_url("::", 8530), "http://[::1]:8530");
    }

    #[test]
    fn brackets_ipv6_literals_and_leaves_others_verbatim() {
        assert_eq!(loopback_base_url("::1", 8530), "http://[::1]:8530");
        assert_eq!(
            loopback_base_url("2001:db8::1", 443),
            "http://[2001:db8::1]:443"
        );
        assert_eq!(
            loopback_base_url("127.0.0.1", 8530),
            "http://127.0.0.1:8530"
        );
        assert_eq!(
            loopback_base_url("localhost", 8530),
            "http://localhost:8530"
        );
    }

    /// A bundle of the keys of a hybrid DID, and its document.
    async fn hybrid_bundle() -> (DidSecretsBundle, Value) {
        use crate::server::identity::ServiceIdentity;
        use vta_sdk::did_secrets::SecretEntry;
        use vta_sdk::keys::KeyType as Vta;
        const DID: &str = "did:web:operator.example";
        let (_, document) = ServiceIdentity::hybrid_for_tests(DID, 7).await.unwrap();
        let entry = |id: &str, key_type, secret: Secret| SecretEntry {
            key_id: format!("{DID}#{id}"),
            key_type,
            private_key_multibase: secret.get_private_keymultibase().unwrap(),
        };
        let bundle = DidSecretsBundle {
            did: DID.into(),
            secrets: vec![
                entry(
                    "key-2",
                    Vta::MlDsa65,
                    Secret::generate_ml_dsa_65(None, Some(&[7; 32])),
                ),
                entry(
                    "key-1",
                    Vta::Ed25519,
                    Secret::generate_ed25519(None, Some(&[7; 32])),
                ),
            ],
        };
        (bundle, serde_json::to_value(&document).unwrap())
    }

    /// A bundle signs with the keys its DID document lists, and is refused when
    /// it lacks one of them or holds another key under its name.
    #[tokio::test]
    async fn a_bundle_signs_with_the_keys_its_document_lists() {
        let (bundle, document) = hybrid_bundle().await;
        let (did, keys) = bundle_signer(&bundle, &document).unwrap();
        assert_eq!(did, bundle.did);
        assert!(keys.has_post_quantum());

        // A document without an ML-DSA key asks for the Ed25519 one only.
        let mut classical = document.clone();
        for list in ["/authentication", "/keyRoles/operational"] {
            *classical.pointer_mut(list).unwrap() = serde_json::json!([format!("{did}#key-1")]);
        }
        let (_, keys) = bundle_signer(&bundle, &classical).unwrap();
        assert!(!keys.has_post_quantum());

        let refused = |bundle: &DidSecretsBundle, why: &str| {
            let err = bundle_signer(bundle, &document).err().unwrap().to_string();
            assert!(err.contains(why), "{err}");
        };
        let mut without = bundle.clone();
        without.secrets.remove(0);
        refused(&without, "no ML-DSA-65 key it lists");
        let mut without = bundle.clone();
        without.secrets.remove(1);
        refused(&without, "no Ed25519 key");
        for (entry, other) in [
            (0, Secret::generate_ml_dsa_65(None, Some(&[8; 32]))),
            (1, Secret::generate_ed25519(None, Some(&[8; 32]))),
        ] {
            let mut replaced = bundle.clone();
            replaced.secrets[entry].private_key_multibase =
                other.get_private_keymultibase().unwrap();
            let kid = replaced.secrets[entry].key_id.clone();
            refused(&replaced, &kid);
        }
        assert!(bundle_signer(&bundle, &serde_json::json!({ "id": did })).is_err());
    }

    /// The `did:key` file `setup --setup-key-out` writes still signs, with its
    /// one key.
    #[tokio::test]
    async fn a_did_key_file_signs_with_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.json");
        let key = EphemeralSetupKey::generate().unwrap();
        key.persist_to(&path).unwrap();
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let (did, keys) = load_signer(&path, &resolver).await.unwrap();
        assert_eq!(did, key.did);
        assert!(!keys.has_post_quantum());
    }
}
