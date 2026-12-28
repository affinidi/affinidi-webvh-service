//! The identities known to accept a proof set, and the posture of a recipient.
//!
//! A `hybrid` posture says an identity publishes post-quantum keys. It does not
//! say its software reads a `proof` that is an array: services released before
//! proof sets refuse one, whatever their DID document declares. A request goes
//! to a `hybrid` identity as a set only once it is known to accept one
//! (SPEC.md §4.7.4), and what shows it is a set the identity made itself: a
//! document it signed, verified here, whose `proof` is one.
//!
//! One record per identity in the identity keyspace, keyed by its DID log's
//! SCID, so every name of one log shares it. It is written once, when it is
//! learned, and holds until the identity's posture drops below `hybrid` or an
//! operator removes it (`identity-proof-sets`). A record never makes this
//! service sign with less than it would without one.

use std::time::{Duration, SystemTime};

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use serde::{Deserialize, Serialize};
use trust_tasks_rs::TrustTask;

use super::error::AppError;
use super::store::{KS_IDENTITY, KeyspaceHandle, Store};

/// Records in [`KS_IDENTITY`] start with this.
const PREFIX: &str = "proof_set_peer:";

/// How long a document waits for its recipient's DID document. The resolution
/// goes on after it, so the next one finds the answer in the cache.
const POSTURE_TIMEOUT: Duration = Duration::from_secs(5);

/// An identity known to accept a proof set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofSetPeer {
    /// The DID that signed the set.
    pub did: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub learned_at: SystemTime,
}

/// The records of one store. Clones share it.
#[derive(Clone)]
pub struct ProofSetPeers(KeyspaceHandle);

fn key(did: &str) -> String {
    let did = did.split('#').next().unwrap_or(did);
    let id = vta_sdk::did_scid::scid_of(did).unwrap_or(did);
    format!("{PREFIX}{id}")
}

impl ProofSetPeers {
    pub fn open(store: &Store) -> Result<Self, AppError> {
        Ok(Self(store.keyspace(KS_IDENTITY)?))
    }

    /// Whether `did` is known to accept a proof set. A record that cannot be
    /// read counts as none.
    pub async fn is_known(&self, did: &str) -> bool {
        match self.0.get::<ProofSetPeer>(key(did)).await {
            Ok(record) => record.is_some(),
            Err(e) => {
                tracing::error!(
                    did = %crate::log_safe(did),
                    error = %e,
                    "whether this DID accepts proof sets cannot be read"
                );
                false
            }
        }
    }

    /// Remove the record of `did`, whose posture is no longer `hybrid` or
    /// `pq`: it has no ML-DSA key to make a set with, and what its next
    /// service reads is not known.
    pub(crate) async fn drop_classical(&self, did: &str) {
        let did_safe = crate::log_safe(did);
        match self.forget(did).await {
            Ok(_) => tracing::info!(
                did = %did_safe,
                "this DID's posture is classical now: what was known of its proof sets is removed"
            ),
            Err(e) => tracing::error!(
                did = %did_safe,
                error = %e,
                "what is known of this DID's proof sets stays"
            ),
        }
    }

    /// Remove `did`'s record, readable or not. Whether there was one. `did`
    /// may be a name [`Self::list`] gave for an unreadable record.
    pub async fn forget(&self, did: &str) -> Result<bool, AppError> {
        let held = self.0.get_raw(key(did)).await?.is_some();
        if held {
            self.0.remove(key(did)).await?;
        }
        Ok(held)
    }

    /// Every record, and the names (a SCID or a DID) of those that cannot be
    /// read.
    pub async fn list(&self) -> Result<(Vec<ProofSetPeer>, Vec<String>), AppError> {
        let (mut peers, mut unreadable) = (Vec::new(), Vec::new());
        for (key, value) in self.0.prefix_iter_raw(PREFIX).await? {
            match serde_json::from_slice(&value) {
                Ok(peer) => peers.push(peer),
                Err(_) => {
                    let key = String::from_utf8_lossy(&key);
                    unreadable.push(key.strip_prefix(PREFIX).unwrap_or(&key).to_string());
                }
            }
        }
        Ok((peers, unreadable))
    }

    /// Learn from `document`, which verified whole as signed by `did` under
    /// its current DID document, that `did` accepts a proof set. Whether this
    /// is news.
    ///
    /// Only a set with a classical and an ML-DSA proof teaches it, and only of
    /// an identity whose document declares `hybrid` or `pq`. The caller answers
    /// for the verification, and for `did` being one this service deals with:
    /// nobody else may make it keep a record. A record that cannot be read is
    /// replaced.
    pub async fn learn<P>(
        &self,
        resolver: &DIDCacheClient,
        did: &str,
        document: &TrustTask<P>,
    ) -> bool {
        if !carries_hybrid_set(document) {
            return false;
        }
        let held = match self.0.get_raw(key(did)).await {
            Ok(Some(raw)) if serde_json::from_slice::<ProofSetPeer>(&raw).is_ok() => return false,
            Ok(held) => held,
            Err(e) => {
                tracing::error!(
                    did = %crate::log_safe(did),
                    error = %e,
                    "whether this DID accepts proof sets cannot be read"
                );
                return false;
            }
        };
        if !matches!(
            posture_of(resolver, did).await,
            Ok(CryptoPosture::Hybrid | CryptoPosture::Pq)
        ) {
            return false;
        }
        let record = ProofSetPeer {
            did: did.to_string(),
            learned_at: affinidi_time::now(),
        };
        let written = match serde_json::to_vec(&record) {
            Ok(value) => self.0.compare_and_swap_raw(key(did), held, value).await,
            Err(e) => Err(e.into()),
        };
        match written {
            Ok(true) => {
                tracing::info!(
                    did = %crate::log_safe(did),
                    "learned that this DID accepts proof sets"
                );
                true
            }
            Ok(false) => false,
            Err(e) => {
                tracing::error!(
                    did = %crate::log_safe(did),
                    error = %e,
                    "that this DID accepts proof sets cannot be recorded"
                );
                false
            }
        }
    }
}

/// Whether `document`'s `proof` is a set of an `eddsa-jcs-2022` proof and an
/// ML-DSA one: what a hybrid service sends.
pub fn carries_hybrid_set<P>(document: &TrustTask<P>) -> bool {
    let Some(proof) = document.proof.as_ref().filter(|p| p.is_set()) else {
        return false;
    };
    proof.iter().any(|p| p.cryptosuite == "eddsa-jcs-2022")
        && proof.iter().any(|p| p.cryptosuite.starts_with("mldsa"))
}

/// The effective posture `did`'s document declares, or why it could not be
/// read within [`POSTURE_TIMEOUT`].
pub(crate) async fn posture_of(
    resolver: &DIDCacheClient,
    did: &str,
) -> Result<CryptoPosture, String> {
    // Its document declares nothing.
    if did.starts_with("did:key:") {
        return Ok(CryptoPosture::Classical);
    }
    let resolution = {
        let (resolver, did) = (resolver.clone(), did.to_string());
        tokio::spawn(async move {
            resolver
                .resolve(&did)
                .await
                .map(|resolved| crypto_posture(&resolved.doc).effective)
        })
    };
    match tokio::time::timeout(POSTURE_TIMEOUT, resolution).await {
        Ok(Ok(Ok(posture))) => Ok(posture),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no answer in {POSTURE_TIMEOUT:?}")),
    }
}
