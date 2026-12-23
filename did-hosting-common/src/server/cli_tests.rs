//! Tests for [`super`].

use super::*;
use clap::Parser;

#[derive(Parser)]
struct Probe {
    #[command(subcommand)]
    cmd: Probed,
}

#[derive(Subcommand)]
enum Probed {
    #[command(flatten)]
    Vta(VtaCommand),
    #[command(flatten)]
    Keys(KeysCommand),
}

/// `vta-request` takes the control plane's old `--did-hosting-url`
/// spelling as well as `--public-url`, and needs no mediator.
#[test]
fn vta_request_accepts_both_url_spellings() {
    for flag in ["--public-url", "--did-hosting-url"] {
        let p = Probe::try_parse_from(["x", "vta-request", flag, "https://a.example/x"])
            .expect("parses");
        let Probed::Vta(VtaCommand::VtaRequest {
            public_url,
            mediator_did,
            label,
            ..
        }) = p.cmd
        else {
            panic!("not vta-request");
        };
        assert_eq!(public_url, "https://a.example/x");
        assert_eq!(mediator_did, None);
        assert_eq!(label, None);
    }
}

#[test]
fn import_secrets_takes_one_key_source() {
    assert!(
        Probe::try_parse_from([
            "x",
            "import-secrets",
            "--vta-bundle",
            "a",
            "--signing-key",
            "b"
        ])
        .is_err()
    );
}

#[test]
fn a_producer_pubkey_is_decoded_with_or_without_its_multicodec_prefix() {
    let raw = [9u8; 32];
    let bare = multibase::encode(multibase::Base::Base58Btc, raw);
    let mut prefixed = vec![0xed, 0x01];
    prefixed.extend_from_slice(&raw);
    let prefixed = multibase::encode(multibase::Base::Base58Btc, prefixed);
    assert_eq!(decode_ed25519_pubkey_multibase(&bare).unwrap(), raw);
    assert_eq!(decode_ed25519_pubkey_multibase(&prefixed).unwrap(), raw);
    assert!(decode_ed25519_pubkey_multibase("zshort").is_err());
}

#[test]
fn each_service_names_its_own_artifacts_and_next_step() {
    assert_eq!(Service::Daemon.artifact_prefix(), "daemon");
    assert!(matches!(
        Service::Control.open_next_step(),
        super::super::vta_setup::OfflineOpenNextStep::Setup { .. }
    ));
    assert!(matches!(
        Service::Daemon.open_next_step(),
        super::super::vta_setup::OfflineOpenNextStep::ImportSecrets { .. }
    ));
}

/// A raise staged ahead of its document: `import-secrets` keeps the held
/// pair only when it is the pair the current document lists, never a pair
/// the document does not name.
#[test]
fn a_staged_raise_keeps_only_the_pair_the_document_lists() {
    use super::super::secret_store::ServerSecrets;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let did = "did:webvh:QmScid:host.example:node";
    let signing = Secret::generate_ed25519(None, None);
    let ka = Secret::generate_x25519(None, None).unwrap();
    let doc = serde_json::json!({
        "id": did,
        "verificationMethod": [
            { "id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": signing.get_public_keymultibase().unwrap() },
            { "id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
              "publicKeyMultibase": ka.get_public_keymultibase().unwrap() },
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
    });
    let held = |s: &Secret, k: &Secret| ServerSecrets {
        signing_key: s.get_private_keymultibase().unwrap(),
        key_agreement_key: k.get_private_keymultibase().unwrap(),
        jwt_signing_key: String::new(),
        vta_credential: None,
        retired: Vec::new(),
        operating_keys: Vec::new(),
    };
    let (s, k) =
        staged_raise_pair(did, Some(&doc), &Some(held(&signing, &ka))).expect("the listed pair");
    assert_eq!(s, signing.get_private_keymultibase().unwrap());
    assert_eq!(k, ka.get_private_keymultibase().unwrap());

    let other = Secret::generate_ed25519(None, None);
    assert!(staged_raise_pair(did, Some(&doc), &Some(held(&other, &ka))).is_none());
    let other_ka = Secret::generate_x25519(None, None).unwrap();
    assert!(staged_raise_pair(did, Some(&doc), &Some(held(&signing, &other_ka))).is_none());
    assert!(staged_raise_pair(did, None, &Some(held(&signing, &ka))).is_none());
    assert!(staged_raise_pair(did, Some(&doc), &None).is_none());
}
