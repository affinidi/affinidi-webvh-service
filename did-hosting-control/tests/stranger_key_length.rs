//! What a signer the ACL does not list can put into a signed document and into
//! its own DID document: keys and signatures are held to a length before they
//! are decoded, because base58 decoding costs the square of it.
//!
//! The control plane's own router answers on a loopback socket. The signer's
//! DID document is placed in the DID cache instead of being fetched.

use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use did_hosting_common::server::trust_tasks::TransportBoundVerifier;
use did_hosting_common::server::trust_tasks::send::build_signed_request;
use did_hosting_control::test_support::TestServer;
use serde_json::{Value, json};

const CONTROL: &str = "did:webvh:test:control.example.com";
const STRANGER: &str = "did:web:stranger.example.com";
const INFO: &str = "https://trusttasks.org/spec/did-management/server/info/0.2";
/// A wallet sign-in task: signed by a `did:key` its exchange binds.
const CLAIM: &str = "https://trusttasks.org/spec/auth/oob/claim/0.2";

/// Longer than any answer takes, and far less than decoding a long key does.
const PATIENCE: Duration = Duration::from_secs(20);

/// The member that is made long.
#[derive(Clone, Copy, Debug)]
enum Long {
    /// `publicKeyMultibase` in the signer's DID document.
    Key,
    /// `proofValue` in the signed document.
    ProofValue,
    /// The `did:key` a `server/info` request names as its issuer.
    Issuer,
    /// The `did:key` a wallet sign-in task names as its issuer.
    WalletIssuer,
}

/// The stranger's DID document, with `key` as its one key.
fn document_with(key: &str) -> Value {
    let id = format!("{STRANGER}#key-1");
    json!({
        "id": STRANGER,
        "verificationMethod": [{
            "id": id,
            "type": "Multikey",
            "controller": STRANGER,
            "publicKeyMultibase": key,
        }],
        "authentication": [id],
        "assertionMethod": [id],
    })
}

/// The stranger's signing key.
fn stranger_key() -> Secret {
    let mut key = Secret::generate_ed25519(None, Some(&[5; 32]));
    key.id = format!("{STRANGER}#key-1");
    key
}

/// `length` characters of base58btc multibase.
fn text_of(length: usize) -> String {
    format!("z6Mk{}", "2".repeat(length - 4))
}

/// Start a control plane on a thread of its own, which nothing waits for, and
/// post a `server/info` request to it that [`STRANGER`] signed. `None` when
/// there is no answer within [`PATIENCE`].
async fn answer(long: Long, length: usize) -> Option<(Duration, Value)> {
    let signer = stranger_key();
    let key = match long {
        Long::Key => text_of(length),
        _ => signer.get_public_keymultibase().unwrap(),
    };
    let document = document_with(&key);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            cache
                .add_did_document(STRANGER, serde_json::from_value(document).unwrap())
                .await;
            let mut server = TestServer::start().await;
            server.state.trust_tasks_verifier = Some(std::sync::Arc::new(
                TransportBoundVerifier::with_did_cache(cache),
            ));
            // Wallet sign-in is served only once its records are open.
            server.state.oob.open_records(&server.state).await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(listener, server.router()).await.unwrap();
        });
    });
    let address = rx.recv().unwrap();

    let task = match long {
        Long::WalletIssuer => CLAIM,
        _ => INFO,
    };
    let request = build_signed_request(task, STRANGER, CONTROL, json!({}), &signer)
        .await
        .unwrap();
    let mut request = serde_json::to_value(&request).unwrap();
    match long {
        Long::Key => {}
        Long::ProofValue => request["proof"]["proofValue"] = json!(text_of(length)),
        Long::Issuer => {
            let issuer = format!("did:key:{}", text_of(length));
            request["proof"]["verificationMethod"] = json!(format!("{issuer}#key"));
            request["issuer"] = json!(issuer);
        }
        Long::WalletIssuer => request["issuer"] = json!(format!("did:key:{}", text_of(length))),
    }
    let body = request.to_string();
    let started = Instant::now();
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        stream,
        "POST /api/trust-tasks HTTP/1.1\r\nhost: {address}\r\ncontent-type: application/json\r\n\
         connection: close\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    match stream.read_to_string(&mut reply) {
        Ok(_) => {
            let (_, body) = reply.split_once("\r\n\r\n").expect("an HTTP answer");
            Some((started.elapsed(), serde_json::from_str(body).expect(body)))
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
        Err(e) => panic!("{e}"),
    }
}

/// A genuine key is accepted, so the refusals below are about the long ones.
#[tokio::test]
async fn a_strangers_genuine_signature_is_accepted() {
    let signer = stranger_key();
    let genuine = signer.get_public_keymultibase().unwrap();
    assert_eq!(genuine.len(), 48);
    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    let document = document_with(&genuine);
    cache
        .add_did_document(STRANGER, serde_json::from_value(document).unwrap())
        .await;
    let request = build_signed_request(INFO, STRANGER, CONTROL, json!({}), &signer)
        .await
        .unwrap();
    did_hosting_common::server::trust_tasks::verify_sender_bound(
        &request,
        None,
        Some(STRANGER),
        CONTROL,
        &TransportBoundVerifier::with_did_cache(cache),
    )
    .await
    .expect("a genuine signature verifies");
}

/// The longest key and signature that fit are refused, and at once.
#[tokio::test]
async fn a_strangers_long_key_or_signature_is_refused_at_once() {
    for (long, length) in [
        (Long::Key, 8_192),
        (Long::Key, 8_193),
        (Long::Key, 1_000_000),
        (Long::ProofValue, 60_000),
        (Long::WalletIssuer, 30_000),
    ] {
        let (_, reply) = answer(long, length)
            .await
            .unwrap_or_else(|| panic!("{long:?} of {length}: no answer in {PATIENCE:?}"));
        assert!(
            reply["type"].as_str().unwrap().contains("trust-task-error"),
            "{long:?} of {length}: {reply}"
        );
        // The refusal of the proof itself, not of an earlier check.
        let code = match long {
            Long::WalletIssuer => "auth/oob:keyUnsupported",
            _ => "proofInvalid",
        };
        assert_eq!(
            reply["payload"]["code"], code,
            "{long:?} of {length}: {reply}"
        );
    }
}

/// How long the answers take. A measurement; run it alone, with
/// `--ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement"]
async fn how_long_a_stranger_waits() {
    for (long, length) in [
        (Long::Key, 48),
        (Long::Key, 8_192),
        (Long::Key, 60_000),
        (Long::Key, 200_000),
        (Long::Key, 1_000_000),
        (Long::ProofValue, 88),
        (Long::ProofValue, 8_192),
        (Long::ProofValue, 60_000),
        (Long::Issuer, 48),
        (Long::Issuer, 15_000),
        (Long::Issuer, 30_000),
        (Long::WalletIssuer, 48),
        (Long::WalletIssuer, 8_192),
        (Long::WalletIssuer, 30_000),
    ] {
        match answer(long, length).await {
            Some((time, reply)) => println!("{long:?} of {length}: {time:?}: {}", reply["payload"]),
            None => println!("{long:?} of {length}: no answer in {PATIENCE:?}"),
        }
    }
}
