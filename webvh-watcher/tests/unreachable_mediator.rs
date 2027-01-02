//! The webvh-watcher process with a mediator or a VTA that cannot be reached: it
//! starts, serves HTTP, and stops when asked to.
#![cfg(unix)]

use std::net::TcpStream;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use did_hosting_common::server::secret_store::ServerSecrets;
use did_hosting_common::server::test_port::ReservedPort;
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
    let goes_on = "the service starts without a messaging connection and goes on trying";
    starts_and_stops("", None, &[goes_on]).await;
}

/// It stops in order from the moment its port is open, also when it has not
/// finished starting.
#[tokio::test]
async fn it_stops_in_order_as_soon_as_its_port_is_open() {
    starts_and_stops("", None, &[]).await;
}

/// With a VTA context and a credential the watcher fetches its own keys at
/// start; without an answer it goes on as it is.
#[tokio::test]
async fn it_asks_its_vta_for_its_keys_and_stops_while_none_answers() {
    let admin = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let key = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None)
        .get_private_keymultibase()
        .unwrap();
    let vta = "did:web:vta.invalid";
    let credential =
        did_hosting_common::server::vta_setup::build_vta_credential_b64(admin, &key, vta, None)
            .unwrap();
    let context = "[vta]\ndid = \"did:web:vta.invalid\"\ncontext_id = \"watcher\"\n";
    starts_and_stops(
        context,
        Some(credential),
        &["the runtime key pull failed; retrying after a backoff"],
    )
    .await;
}

/// Run the process with `extra` in its config and `vta_credential` held,
/// until its port is open and its log says each of `logged`, then stop it.
async fn starts_and_stops(extra: &str, vta_credential: Option<String>, logged: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let reserved_port = ReservedPort::new().unwrap();
    let port = reserved_port.port();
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

{extra}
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
        vta_credential,
        retired: Vec::new(),
        operating_keys: Default::default(),
    };
    let store = create_secret_store(&config).unwrap();
    store.set(&secrets).await.unwrap();

    let log = dir.path().join("log");
    let out = std::fs::File::create(&log).unwrap();
    let mut process = Running(
        Command::new(env!("CARGO_BIN_EXE_webvh-watcher"))
            .arg("--config")
            .arg(&path)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap(),
    );
    until(Duration::from_secs(60), "the HTTP listener", || {
        TcpStream::connect(("127.0.0.1", port)).ok()
    });
    for line in logged {
        until(Duration::from_secs(40), line, || {
            std::fs::read_to_string(&log)
                .unwrap()
                .contains(line)
                .then_some(())
        });
    }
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
