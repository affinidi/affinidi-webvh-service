//! Public resolution of mirrored DIDs: `did.jsonl` and `did-witness.json`,
//! at `.well-known` and under each slot path, with strong `ETag`s.

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use did_hosting_common::did_ops;
use did_hosting_common::server::mnemonic::validate_mnemonic;
use tracing::debug;

use crate::error::AppError;
use crate::server::AppState;
use crate::watcher_ops;

/// A strong entity tag for `content`: its SHA-256, quoted.
fn entity_tag(content: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(content);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// Whether an `If-None-Match` header names `etag` (or is `*`). Weak
/// validators match by their opaque tag, as RFC 9110 §13.1.2's weak
/// comparison allows for `If-None-Match`.
fn none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag.trim_start_matches("W/") == etag)
}

/// The members of a slot record resolution reads: whether it may be served.
///
/// Deliberately not [`WatcherRecord`](watcher_ops::WatcherRecord). The daemon's embedded watcher reads
/// the daemon's one store, whose slot rows are the hosting service's
/// `DidRecord`s (no `source_did`, an optional `did_id`), and decoding one as
/// a `WatcherRecord` failed every resolution of a hosted DID with a `500`.
/// Both shapes carry `disabled`; a `DidRecord` may also be soft-deleted.
#[derive(serde::Deserialize)]
struct SlotState {
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    deleted_at: Option<u64>,
}

/// Serve stored content for a mnemonic, from one store read when the
/// disabled slots are tracked in memory.
async fn serve_content(
    state: &AppState,
    headers: &HeaderMap,
    mnemonic: &str,
    key: &str,
    content_type: &str,
) -> Result<Response, AppError> {
    let not_found = || AppError::NotFound(format!("content not found: {mnemonic}"));
    // A disabled DID answers 404, so its state does not leak.
    let disabled = match state.disabled.is_disabled(mnemonic) {
        Some(disabled) => disabled,
        None => state
            .dids_ks
            .get::<SlotState>(watcher_ops::did_key(mnemonic))
            .await?
            .is_some_and(|s| s.disabled || s.deleted_at.is_some()),
    };
    if disabled {
        return Err(not_found());
    }

    let content = match state.dids_ks.get_raw(key).await? {
        Some(content) => content,
        None if key == watcher_ops::content_witness_key(mnemonic)
            && names_witnesses(state, mnemonic).await? =>
        {
            did_ops::NO_WITNESS_PROOFS.to_vec()
        }
        None => return Err(not_found()),
    };

    debug!(mnemonic = %mnemonic, size = content.len(), content_type, "content resolved");

    // Public DID resolution is cacheable (content-addressed via the SCID).
    // Setting Cache-Control here overrides the global `no-store` security
    // middleware so CDNs / browsers can serve mirrored DIDs without
    // hitting the watcher origin every time. The policy is
    // `[server.resolve_cache]`.
    let cache_control = if content == did_ops::NO_WITNESS_PROOFS {
        // The next version comes with the first proof, and needs it.
        "no-cache".to_string()
    } else {
        state.config.server.resolve_cache.header_value()
    };
    let etag = entity_tag(&content);
    if none_match(headers, &etag) {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag.as_str()),
                (header::CACHE_CONTROL, cache_control.as_str()),
            ],
        )
            .into_response());
    }
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control.as_str()),
            (header::ETAG, etag.as_str()),
        ],
        content,
    )
        .into_response())
}

/// Whether the log held for `mnemonic` names witnesses, read on a blocking
/// thread: a log may be long.
async fn names_witnesses(state: &AppState, mnemonic: &str) -> Result<bool, AppError> {
    let log_key = watcher_ops::content_log_key(mnemonic);
    let Some(log) = state.dids_ks.get_raw(log_key).await? else {
        return Ok(false);
    };
    tokio::task::spawn_blocking(move || {
        std::str::from_utf8(&log).is_ok_and(did_ops::log_names_witnesses)
    })
    .await
    .map_err(|e| AppError::Internal(format!("reading the log panicked: {e}")))
}

/// GET /.well-known/did.jsonl — serve the root DID log
pub async fn serve_root_did_log(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_content(
        &state,
        &headers,
        ".well-known",
        "content:.well-known:log",
        "application/jsonl+json",
    )
    .await
}

/// GET /.well-known/did-witness.json — serve the root witness
pub async fn serve_root_witness(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_content(
        &state,
        &headers,
        ".well-known",
        "content:.well-known:witness",
        "application/json",
    )
    .await
}

/// Combined fallback handler: serves DID documents for any path ending
/// in `/did.jsonl` or `/did-witness.json`.
pub async fn serve_public(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    // Resolution is read-only: anything but GET or HEAD is refused before a
    // lookup, so it neither returns the content nor counts as a resolve.
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))],
        )
            .into_response();
    }
    let path = uri.path().trim_start_matches('/');

    // Check for DID log: <mnemonic>/did.jsonl
    if let Some(mnemonic) = path.strip_suffix("/did.jsonl")
        && !mnemonic.is_empty()
    {
        if let Err(e) = validate_mnemonic(mnemonic) {
            return e.into_response();
        }
        let key = format!("content:{mnemonic}:log");
        return match serve_content(&state, &headers, mnemonic, &key, "application/jsonl+json").await
        {
            Ok(resp) => resp,
            Err(e) => e.into_response(),
        };
    }

    // Check for witness: <mnemonic>/did-witness.json
    if let Some(mnemonic) = path.strip_suffix("/did-witness.json")
        && !mnemonic.is_empty()
    {
        if let Err(e) = validate_mnemonic(mnemonic) {
            return e.into_response();
        }
        let key = format!("content:{mnemonic}:witness");
        return match serve_content(&state, &headers, mnemonic, &key, "application/json").await {
            Ok(resp) => resp,
            Err(e) => e.into_response(),
        };
    }

    // No matching DID path — return 404
    StatusCode::NOT_FOUND.into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use did_hosting_common::server::config::StoreConfig;
    use did_hosting_common::server::store::Store;
    use tower::ServiceExt;

    async fn state() -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store_config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
            ..StoreConfig::default()
        };
        let store = Store::open(&store_config).await.unwrap();
        let config = crate::config::AppConfig {
            store: store_config,
            ..crate::config::AppConfig::default()
        };
        (AppState::new(store, config, None).unwrap(), dir)
    }

    async fn get(state: &AppState, path: &str) -> StatusCode {
        crate::routes::router_public_only()
            .with_state(state.clone())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// A hosting service's `DidRecord` row, as the daemon's one store holds
    /// it: no `source_did`, so it is not a `WatcherRecord`.
    fn did_record(mnemonic: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut record = serde_json::json!({
            "owner": "did:key:z6MkOwner",
            "mnemonic": mnemonic,
            "created_at": 1,
            "updated_at": 1,
            "version_count": 1,
            "did_id": null,
            "method": "webvh",
            "domain": "example.com",
        });
        record
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        record
    }

    /// The daemon's embedded watcher shares the daemon's store: a slot the
    /// hosting service holds is served (or refused) by its `DidRecord`, not
    /// answered `500` for not being a `WatcherRecord`.
    #[tokio::test]
    async fn a_hosting_service_record_is_served_by_its_state() {
        let (state, _dir) = state().await;
        let ks = &state.dids_ks;
        for (mnemonic, extra) in [
            (".well-known", serde_json::json!({})),
            ("alice", serde_json::json!({})),
            ("off", serde_json::json!({ "disabled": true })),
            ("gone", serde_json::json!({ "deleted_at": 5 })),
        ] {
            ks.insert(watcher_ops::did_key(mnemonic), &did_record(mnemonic, extra))
                .await
                .unwrap();
            ks.insert_raw(watcher_ops::content_log_key(mnemonic), b"{}\n".to_vec())
                .await
                .unwrap();
        }

        assert_eq!(get(&state, "/.well-known/did.jsonl").await, StatusCode::OK);
        assert_eq!(get(&state, "/alice/did.jsonl").await, StatusCode::OK);
        assert_eq!(get(&state, "/off/did.jsonl").await, StatusCode::NOT_FOUND);
        assert_eq!(get(&state, "/gone/did.jsonl").await, StatusCode::NOT_FOUND);
        assert_eq!(get(&state, "/ghost/did.jsonl").await, StatusCode::NOT_FOUND);
        // No witness content is held for the root: 404, not 500.
        assert_eq!(
            get(&state, "/.well-known/did-witness.json").await,
            StatusCode::NOT_FOUND
        );
    }

    /// A signed log of `entries` versions, one of which names a witness for the
    /// first time. No proof exists for any of them.
    async fn log_naming_a_witness_at(version: usize, entries: usize) -> String {
        use affinidi_secrets_resolver::secrets::Secret;
        use didwebvh_rs::parameters::Parameters;
        use didwebvh_rs::witness::{Witness, Witnesses};
        use didwebvh_rs::{DIDWebVHState, Multibase};

        let mut key = Secret::generate_ed25519(None, None);
        let public = key.get_public_keymultibase().unwrap();
        key.id = format!("did:key:{public}#{public}");
        let mut state = DIDWebVHState::default();
        for n in 1..=entries {
            let document = state.log_entries().last().map_or_else(
                || serde_json::json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:{SCID}:example.com" }),
                |e| e.get_state().clone(),
            );
            let parameters = Parameters {
                update_keys: (n == 1).then(|| Arc::new(vec![Multibase::new(public.clone())])),
                witness: (n == version).then(|| {
                    let id = Multibase::new(format!("did:key:{public}"));
                    Arc::new(Witnesses::Value {
                        threshold: 1,
                        witnesses: vec![Witness { id }],
                    })
                }),
                ..Default::default()
            };
            let at = affinidi_time::now() - Duration::from_secs(100 - n as u64);
            state
                .create_log_entry(Some(at), &document, &parameters, &key)
                .await
                .expect("an entry");
        }
        let lines = state.log_entries().iter().map(|e| &e.log_entry);
        lines
            .map(|e| serde_json::to_string(e).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A DID with witnesses has a witness file before the first proof.
    #[tokio::test]
    async fn the_witness_file_is_empty_before_the_first_proof() {
        let (state, _dir) = state().await;
        let log = log_naming_a_witness_at(2, 2).await;
        let first = log.lines().next().unwrap().to_string();
        for (mnemonic, log) in [(".well-known", &log), ("alice", &log), ("bob", &first)] {
            let key = watcher_ops::content_log_key(mnemonic);
            let record = did_record(mnemonic, serde_json::json!({}));
            let ks = &state.dids_ks;
            ks.insert(watcher_ops::did_key(mnemonic), &record)
                .await
                .unwrap();
            ks.insert_raw(key, log.clone().into_bytes()).await.unwrap();
        }
        for path in ["/.well-known/did-witness.json", "/alice/did-witness.json"] {
            let response = crate::routes::router_public_only()
                .with_state(state.clone())
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(response.headers()["cache-control"], "no-cache", "{path}");
            let body = axum::body::to_bytes(response.into_body(), 64).await;
            assert_eq!(&body.unwrap()[..], b"[]", "{path}");
        }
        let bob = get(&state, "/bob/did-witness.json").await;
        assert_eq!(bob, StatusCode::NOT_FOUND);
    }
}
