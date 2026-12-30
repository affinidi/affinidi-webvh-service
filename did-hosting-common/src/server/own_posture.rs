//! The service's own cryptographic posture, as its DID document gives it.
//!
//! What a service requires of a Trust Task's proof follows its own document
//! (`vta/dids/_shared/0.7` §21.5): a service whose effective posture is
//! `hybrid` or `pq` applies the published-algorithm rule of SPEC.md §4.7.4
//! ([`super::trust_tasks::TransportBoundVerifier::with_own_posture`]).
//!
//! The value is shared: [`super::identity::ServiceIdentity`] records it at
//! every read of the document, and a verifier reads it for each proof, so a
//! change to the document takes effect without a restart.

use std::sync::{Arc, Mutex};

use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
use tracing::{info, warn};

/// What is known of the service's own posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostureState {
    /// The document has not been read since the service started.
    Unread,
    /// The effective posture of the document last read.
    Known(CryptoPosture),
}

/// A shared view of the service's own posture. Clones share the value.
#[derive(Debug, Clone)]
pub struct OwnPosture(Arc<Mutex<Recorded>>);

#[derive(Debug, Clone, Copy)]
struct Recorded {
    state: PostureState,
    /// The did:webvh version of the document it was read from, when known.
    version: Option<u64>,
}

impl Default for OwnPosture {
    fn default() -> Self {
        Self::new(PostureState::Unread)
    }
}

/// Orders the postures by how much each requires.
fn strength(posture: CryptoPosture) -> u8 {
    match posture {
        CryptoPosture::Classical => 0,
        CryptoPosture::Hybrid => 1,
        CryptoPosture::Pq => 2,
    }
}

impl OwnPosture {
    pub fn new(state: PostureState) -> Self {
        Self(Arc::new(Mutex::new(Recorded {
            state,
            version: None,
        })))
    }

    /// The posture of a service with no published document to read it from.
    pub fn classical() -> Self {
        Self::new(PostureState::Known(CryptoPosture::Classical))
    }

    pub fn state(&self) -> PostureState {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).state
    }

    /// Record the effective posture of the document just read, `version` its
    /// did:webvh version when known.
    ///
    /// A document older than the one last recorded changes nothing, and one of
    /// unknown version (resolved over the network) never lowers what a
    /// document of known version set: an old document put back must not
    /// weaken what is required of a proof.
    pub fn note(&self, posture: CryptoPosture, version: Option<u64>) {
        let mut held = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let PostureState::Known(known) = held.state {
            let refused = match (version, held.version) {
                (Some(read), Some(last)) => read < last,
                (None, Some(_)) => strength(posture) < strength(known),
                (_, None) => false,
            };
            if refused {
                if known != posture {
                    warn!(
                        held = known.as_str(),
                        read = posture.as_str(),
                        read_version = ?version,
                        held_version = ?held.version,
                        "the DID document read is not known to be newer than the one the \
                         service's cryptographic posture came from; the posture stays"
                    );
                }
                return;
            }
        }
        if held.state != PostureState::Known(posture) {
            info!(
                posture = posture.as_str(),
                version = ?version,
                "cryptographic posture taken from this service's DID document"
            );
        }
        held.state = PostureState::Known(posture);
        held.version = version.or(held.version);
    }
}

/// The effective posture of `document` (JSON), or `None` for one that does not
/// parse as a DID document, which says nothing about the posture.
pub fn effective_posture(document: &serde_json::Value) -> Option<CryptoPosture> {
    match serde_json::from_value::<affinidi_did_common::Document>(document.clone()) {
        Ok(document) => Some(crypto_posture(&document).effective),
        Err(e) => {
            warn!(error = %e, "own DID document does not parse; its cryptographic posture is not known");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CryptoPosture::{Classical, Hybrid, Pq};

    fn after(notes: &[(CryptoPosture, Option<u64>)]) -> PostureState {
        let own = OwnPosture::default();
        for (posture, version) in notes {
            own.note(*posture, *version);
        }
        own.state()
    }

    #[test]
    fn a_posture_follows_the_document_and_never_an_older_one() {
        assert_eq!(after(&[]), PostureState::Unread);
        // A newer document moves it either way.
        for (notes, want) in [
            (vec![(Classical, Some(1)), (Hybrid, Some(2))], Hybrid),
            (vec![(Hybrid, Some(2)), (Classical, Some(3))], Classical),
            (vec![(Hybrid, None), (Classical, None)], Classical),
            // An older one never does, nor does an unversioned one lower it.
            (vec![(Hybrid, Some(2)), (Classical, Some(1))], Hybrid),
            (vec![(Hybrid, Some(2)), (Classical, None)], Hybrid),
            (vec![(Hybrid, Some(2)), (Pq, None)], Pq),
            // What an unversioned document raised keeps the known version.
            (
                vec![(Classical, Some(2)), (Hybrid, None), (Classical, Some(1))],
                Hybrid,
            ),
        ] {
            assert_eq!(after(&notes), PostureState::Known(want), "{notes:?}");
        }
    }

    #[test]
    fn clones_share_the_value() {
        let own = OwnPosture::classical();
        let seen = own.clone();
        own.note(Hybrid, None);
        assert_eq!(seen.state(), PostureState::Known(Hybrid));
    }
}
