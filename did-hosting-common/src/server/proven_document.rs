//! Reading a DID document from the network together with proof of which
//! version it is.
//!
//! A resolver answers with a document and says nothing about its age. Whoever
//! controls the web host a DID is published on, or a cache in front of it, can
//! serve an older one: every signature in it is good, and it names what the
//! DID's controller has since moved away from. A caller that must not go back
//! needs the version, and a version counts only when the DID method verifies
//! it:
//!
//! - `did:webvh`: the entry's number in the log, which `didwebvh-rs` verifies;
//! - `did:webs`: the sequence number of the last key event in the verified
//!   KERI event log. A recovery that replaces events can lower it; a document
//!   read then counts as older until the log has grown past it again;
//! - `did:web` has no history, so no version. Any other method has none here.
//!
//! The document comes from the same read as its version: two reads could give
//! an older document the newer number.

use affinidi_did_webs::WebsResolver;
use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::host_policy::HostPolicy;
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::resolve::ResolveOptions;
use serde_json::Value;

/// A document and its version, both from one verified history.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ProvenDocument {
    pub document: Value,
    pub version: u64,
}

/// Whether the method of `did` proves which version a document is.
pub(crate) fn has_proof(did: &str) -> bool {
    did.starts_with("did:webvh:") || did.starts_with("did:webs:")
}

/// Read `did`'s current document with its version. `None` when its method
/// proves none; an error when it should, and the history could not be read or
/// does not verify.
pub(crate) async fn read(did: &str) -> Result<Option<ProvenDocument>, String> {
    if !has_proof(did) {
        return Ok(None);
    }
    #[cfg(any(test, feature = "test-support"))]
    if let Some(pinned) = pinned::get(did) {
        return pinned.map(Some);
    }
    if did.starts_with("did:webvh:") {
        read_webvh(did, HostPolicy::PublicOnly).await.map(Some)
    } else {
        read_webs(did).await.map(Some)
    }
}

async fn read_webvh(did: &str, hosts: HostPolicy) -> Result<ProvenDocument, String> {
    let mut log = DIDWebVHState::default();
    let options = ResolveOptions::default().with_host_policy(hosts);
    let (entry, metadata) = log.resolve(did, options).await.map_err(|e| e.to_string())?;
    if metadata.deactivated {
        return Err("the DID is deactivated".into());
    }
    let version = super::identity::version_number(&metadata.version_id)
        .ok_or("the DID log states no version number")?;
    let document = entry.get_did_document().map_err(|e| e.to_string())?;
    Ok(ProvenDocument { document, version })
}

async fn read_webs(did: &str) -> Result<ProvenDocument, String> {
    let resolved = WebsResolver::new()
        .resolve_with_metadata(did)
        .await
        .map_err(|e| e.to_string())?;
    let version = resolved.metadata.version_id;
    let document = resolved.into_document().map_err(|e| e.to_string())?;
    Ok(ProvenDocument {
        document: serde_json::to_value(document).map_err(|e| e.to_string())?,
        version,
    })
}

/// What the network answers in a test. A test build reads no DID history from
/// the network: its DIDs name hosts that do not exist, and one not pinned is a
/// history that cannot be read.
#[cfg(any(test, feature = "test-support"))]
mod pinned {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::ProvenDocument;

    static PINNED: Mutex<Option<HashMap<String, ProvenDocument>>> = Mutex::new(None);

    pub(super) fn get(did: &str) -> Option<Result<ProvenDocument, String>> {
        let pinned = PINNED.lock().unwrap_or_else(|p| p.into_inner());
        let found = pinned.as_ref().and_then(|all| all.get(did)).cloned();
        Some(found.ok_or_else(|| "no history is pinned for this test DID".to_string()))
    }

    pub(super) fn set(did: &str, proven: ProvenDocument) {
        let mut pinned = PINNED.lock().unwrap_or_else(|p| p.into_inner());
        let all = pinned.get_or_insert_with(HashMap::new);
        all.insert(did.to_string(), proven);
    }

    pub(super) fn unset(did: &str) {
        let mut pinned = PINNED.lock().unwrap_or_else(|p| p.into_inner());
        pinned.get_or_insert_with(HashMap::new).remove(did);
    }
}

/// Let a test's network answer for `did` with `document` at `version`.
#[cfg(any(test, feature = "test-support"))]
pub fn pin_for_tests(did: &str, document: Value, version: u64) {
    pinned::set(did, ProvenDocument { document, version });
}

/// Let `did`'s history no longer be readable for a test.
#[cfg(any(test, feature = "test-support"))]
pub fn unpin_for_tests(did: &str) {
    pinned::unset(did);
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::routing::get;
    use serde_json::json;

    use super::*;

    /// A two-entry did:webvh log for a DID at `localhost:port`: the first
    /// entry lists mediator A, the second mediator B.
    async fn webvh_log(port: u16) -> (String, String) {
        use affinidi_secrets_resolver::secrets::Secret;
        use didwebvh_rs::parameters::Parameters;
        let signing = Secret::generate_ed25519(None, None);
        let public = signing.get_public_keymultibase().unwrap();
        let mut signer = signing;
        signer.id = format!("did:key:{public}#{public}");
        let mut log = DIDWebVHState::default();
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": format!("did:webvh:{{SCID}}:localhost%3A{port}:node"),
        });
        for (n, mediator) in ["did:web:mediator-a.example", "did:web:mediator-b.example"]
            .into_iter()
            .enumerate()
        {
            let id = document["id"].as_str().unwrap().to_string();
            document["service"] = json!([{
                "id": format!("{id}#tsp"), "type": "TSPTransport", "serviceEndpoint": mediator
            }]);
            let params = Parameters {
                update_keys: (n == 0).then(|| std::sync::Arc::new(vec![public.clone().into()])),
                ..Default::default()
            };
            let at = affinidi_time::now() - std::time::Duration::from_secs(60 - n as u64);
            log.create_log_entry(Some(at), &document, &params, &signer)
                .await
                .unwrap();
            let last = log.log_entries().last().unwrap();
            document = last.log_entry.get_state().clone();
        }
        let lines = log.log_entries().iter();
        let jsonl = lines
            .map(|e| serde_json::to_string(&e.log_entry).unwrap() + "\n")
            .collect();
        (document["id"].as_str().unwrap().to_string(), jsonl)
    }

    /// A did:webvh log served over HTTP gives its latest document and that
    /// entry's number; one that does not verify, or is refused, neither.
    #[tokio::test]
    async fn a_webvh_document_is_read_with_the_version_its_log_proves() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (did, log) = webvh_log(listener.local_addr().unwrap().port()).await;
        let served = std::sync::Arc::new(std::sync::Mutex::new(log.clone()));
        let answer = served.clone();
        let app = Router::new().route(
            "/node/did.jsonl",
            get(move || std::future::ready(answer.lock().unwrap().clone())),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let read = read_webvh(&did, HostPolicy::AllowPrivate).await.unwrap();
        assert_eq!(read.version, 2);
        assert_eq!(read.document["id"], json!(did));
        assert!(read.document.to_string().contains("mediator-b"));

        // Cut back to its first entry it still verifies: the number is what
        // tells it is older.
        *served.lock().unwrap() = log.lines().next().unwrap().to_string() + "\n";
        let older = read_webvh(&did, HostPolicy::AllowPrivate).await.unwrap();
        assert_eq!(older.version, 1);
        assert!(older.document.to_string().contains("mediator-a"));

        *served.lock().unwrap() = log.replace("mediator-b", "mediator-x");
        assert!(read_webvh(&did, HostPolicy::AllowPrivate).await.is_err());

        *served.lock().unwrap() = log;
        assert!(
            read_webvh(&did, HostPolicy::PublicOnly).await.is_err(),
            "a private host is refused, as the resolver refuses it"
        );
    }

    #[tokio::test]
    async fn only_a_method_with_a_verified_history_has_a_version() {
        assert_eq!(read("did:web:host.example").await, Ok(None));
        assert_eq!(read("did:key:z6MkExample").await, Ok(None));
        assert!(read("did:webs:host.example:EAid").await.is_err());
        assert!(read("did:webvh:Qm:host.example:node").await.is_err());
    }
}
