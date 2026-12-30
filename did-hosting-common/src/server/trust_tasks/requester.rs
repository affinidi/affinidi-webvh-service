//! A client's requests: signed with the keys of the DID it asks as, answered
//! by a reply that is verified before it is believed.
//!
//! What [`super::DocumentSigner`] is for a service's own identity,
//! [`RequesterKeys`] is for a caller that holds keys and no store: the
//! `WebVHClient`, the `WitnessClient` and the command line.

use std::sync::atomic::{AtomicBool, Ordering};

use affinidi_did_common::posture::CryptoPosture;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::secrets_resolver::secrets::{KeyType, Secret};
use serde_json::Value;
use trust_tasks_rs::TrustTask;

use super::TransportBoundVerifier;
use super::bound::{SignError, SignsDocuments};
use super::send::{PeerRefused, SendError, build_signed_request, post_trust_task_https_verified};
use crate::server::proof_set_peers::posture_of;

/// The keys a client signs its requests with, for one service: an Ed25519 key
/// its DID lists for `authentication`, and the ML-DSA-65 key listed beside it,
/// if there is one.
///
/// With both, a request goes as a proof set where the client's own DID or the
/// service's declares `pq`, and once the service has refused one proof for
/// want of a post-quantum one. Any other request carries one Ed25519 proof,
/// which every release reads.
pub struct RequesterKeys {
    classical: Secret,
    post_quantum: Option<Secret>,
    /// The service refused one proof, so it reads two.
    wants_sets: AtomicBool,
}

impl From<Secret> for RequesterKeys {
    fn from(classical: Secret) -> Self {
        Self {
            classical,
            post_quantum: None,
            wants_sets: AtomicBool::new(false),
        }
    }
}

impl RequesterKeys {
    /// Sign with `key` too: an ML-DSA-65 key of the same DID.
    pub fn with_post_quantum(mut self, key: Secret) -> Result<Self, SignError> {
        if key.get_key_type() != KeyType::MlDsa65 {
            return Err(SignError(format!("{} is not an ML-DSA-65 key", key.id)));
        }
        let did = |id: &str| id.split('#').next().unwrap_or(id).to_string();
        if did(&key.id) != did(&self.classical.id) {
            return Err(SignError(format!(
                "{} is not a key of the DID {} belongs to",
                key.id, self.classical.id
            )));
        }
        self.post_quantum = Some(key);
        Ok(self)
    }

    /// Whether these keys can sign a proof set.
    pub fn has_post_quantum(&self) -> bool {
        self.post_quantum.is_some()
    }

    /// The post-quantum key, where a request from `did` to `service` needs it.
    async fn second_key(
        &self,
        did: &str,
        service: &str,
        resolver: &DIDCacheClient,
    ) -> Option<&Secret> {
        let key = self.post_quantum.as_ref()?;
        let needed = self.wants_sets.load(Ordering::Relaxed)
            || posture_of(resolver, did).await == Ok(CryptoPosture::Pq)
            || posture_of(resolver, service).await == Ok(CryptoPosture::Pq);
        needed.then_some(key)
    }
}

/// The keys one request is signed with.
struct RequestKeys<'a> {
    classical: &'a Secret,
    second: Option<&'a Secret>,
}

#[async_trait::async_trait]
impl SignsDocuments for RequestKeys<'_> {
    fn classical(&self) -> &Secret {
        self.classical
    }

    async fn second_key_for(&self, _doc: &TrustTask<Value>) -> Result<Option<&Secret>, SignError> {
        Ok(self.second)
    }
}

/// Where a client's requests go, and what checks the replies.
pub struct Service<'a> {
    /// The service's DID: the recipient, and the only signer believed.
    pub did: &'a str,
    /// Its `POST /trust-tasks` URL.
    pub url: &'a str,
    pub resolver: &'a DIDCacheClient,
    pub verifier: &'a TransportBoundVerifier,
}

/// Send `payload` as a `type_uri` request from `did`, signed with `keys`, and
/// return the verified reply.
///
/// A service that refuses one proof, in a reply it signed, is asked once more
/// with both: it refused the document before it ran.
pub async fn send_request(
    type_uri: &str,
    did: &str,
    keys: &RequesterKeys,
    service: &Service<'_>,
    payload: Value,
) -> Result<TrustTask<Value>, SendError> {
    loop {
        let second = keys.second_key(did, service.did, service.resolver).await;
        let signer = RequestKeys {
            classical: &keys.classical,
            second,
        };
        let doc =
            build_signed_request(type_uri, did, service.did, payload.clone(), &signer).await?;
        let sent =
            post_trust_task_https_verified(did, service.did, service.url, &doc, service.verifier)
                .await;
        match sent {
            Err(e)
                if second.is_none()
                    && keys.post_quantum.is_some()
                    && e.downcast_ref::<PeerRefused>().is_some_and(|r| r.proof) =>
            {
                // From here on `second_key` gives the key, so this runs once.
                keys.wants_sets.store(true, Ordering::Relaxed);
            }
            sent => return sent,
        }
    }
}
