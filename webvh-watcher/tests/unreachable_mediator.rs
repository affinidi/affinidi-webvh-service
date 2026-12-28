//! The webvh-watcher process with a mediator that cannot be reached: it starts,
//! serves HTTP, and stops when asked to.
#![cfg(unix)]

use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use did_hosting_common::server::secret_store::ServerSecrets;
use webvh_watcher::config::AppConfig;
use webvh_watcher::secret_store::create_secret_store;

/// The process, killed if the test fails before it has stopped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn until<T>(within: Duration, what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = ready() {
            return found;
        }
        assert!(start.elapsed() < within, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn it_starts_and_stops_while_its_mediator_cannot_be_reached() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let path = dir.path().join("config.toml");
    let config = format!(
        r#"
server_did = "did:web:node.invalid"
mediator_did = "did:web:mediator.invalid"

[features]
http_listener = true

[server]
host = "127.0.0.1"
port = {port}

[store]
data_dir = {data:?}

[secrets]
backend = "plaintext"
confirm_plaintext = true
"#,
        data = dir.path().join("data")
    );
    std::fs::write(&path, config).unwrap();
    let config = AppConfig::load(Some(path.clone())).unwrap();
    let key = |s: affinidi_secrets_resolver::secrets::Secret| s.get_private_keymultibase().unwrap();
    use affinidi_secrets_resolver::secrets::Secret;
    let secrets = ServerSecrets {
        signing_key: key(Secret::generate_ed25519(None, None)),
        key_agreement_key: key(Secret::generate_x25519(None, None).unwrap()),
        jwt_signing_key: key(Secret::generate_ed25519(None, None)),
        vta_credential: None,
        retired: Vec::new(),
        operating_keys: Default::default(),
    };
    let store = create_secret_store(&config).unwrap();
    store.set(&secrets).await.unwrap();

    let mut process = Running(
        Command::new(env!("CARGO_BIN_EXE_webvh-watcher"))
            .arg("--config")
            .arg(&path)
            .spawn()
            .unwrap(),
    );
    until(Duration::from_secs(60), "the HTTP listener", || {
        TcpStream::connect(("127.0.0.1", port)).ok()
    });
    // It is now waiting for the mediator, or has gone on without it.
    std::thread::sleep(Duration::from_secs(3));
    assert!(process.0.try_wait().unwrap().is_none(), "still running");

    let asked = Command::new("kill")
        .args(["-TERM", &process.0.id().to_string()])
        .status()
        .unwrap();
    assert!(asked.success());
    let status = until(Duration::from_secs(20), "the process to stop", || {
        process.0.try_wait().unwrap()
    });
    assert!(status.success(), "an orderly shutdown, not {status}");
}
