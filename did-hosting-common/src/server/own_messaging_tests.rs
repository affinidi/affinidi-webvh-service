use serde_json::json;

use super::*;

fn set(didcomm: bool, tsp: bool) -> ProtocolSet {
    ProtocolSet { didcomm, tsp }
}

fn policy(didcomm: Option<bool>, tsp: Option<bool>) -> TransportPolicy {
    TransportPolicy { didcomm, tsp }
}

fn document(services: Value) -> Value {
    json!({ "id": "did:web:service.example", "service": services })
}

fn task(type_uri: &str) -> Value {
    json!({
        "id": "urn:uuid:3c1e8f0a-58a5-4a0c-a7bb-8c6a7a9d1f10",
        "type": type_uri,
        "issuer": "did:web:peer.example",
        "recipient": "did:web:service.example",
        "payload": {}
    })
}

const REQUEST: &str = "https://trusttasks.org/spec/messaging/ping/0.1";
const RESPONSE: &str = "https://trusttasks.org/spec/messaging/ping/0.1#response";
const ERROR: &str = "https://trusttasks.org/spec/trust-task-error/0.5";

#[test]
fn a_transport_not_set_follows_the_document_and_a_set_one_does_not() {
    let listed = Some(set(true, true));
    assert_eq!(
        policy(None, None).resolve(listed, set(false, false)),
        set(true, true)
    );
    assert_eq!(
        policy(None, Some(false)).resolve(listed, set(true, true)),
        set(true, false),
        "off on purpose stays off"
    );
    assert_eq!(
        policy(Some(true), None).resolve(Some(set(false, false)), set(true, true)),
        set(true, false),
        "and on stays on"
    );
    assert_eq!(
        policy(None, Some(true)).resolve(None, set(true, false)),
        set(true, true),
        "a document that cannot be read changes nothing"
    );
}

#[test]
fn the_document_lists_a_transport_by_service_type() {
    let doc = document(json!([
        { "id": "#a", "type": "TSPTransport", "serviceEndpoint": "did:web:m.example" },
        { "id": "#b", "type": ["Other", "DIDCommMessaging"], "serviceEndpoint": [] }
    ]));
    assert_eq!(
        ListedMessaging::from_document(&doc).transports,
        set(true, true)
    );
    let doc = document(json!([{ "id": "#c", "type": "WebVHHosting" }]));
    assert_eq!(ListedMessaging::from_document(&doc), Default::default());
    assert_eq!(
        ListedMessaging::from_document(&json!({})),
        Default::default()
    );
}

#[test]
fn only_a_transport_turned_off_on_purpose_disagrees() {
    let listed = ListedMessaging {
        transports: set(true, true),
        ..Default::default()
    };
    assert!(disagreements(policy(None, None), &listed).is_empty());
    assert!(disagreements(policy(Some(true), None), &listed).is_empty());
    let found = disagreements(policy(None, Some(false)), &listed);
    assert_eq!(found, [Disagreement::TransportOff(Transport::Tsp)]);
    assert_eq!(found[0].code(), "tspListedButOff");
    assert!(found[0].to_string().contains("features.tsp is false"));
    assert!(
        disagreements(policy(Some(false), Some(false)), &Default::default()).is_empty(),
        "off and not listed is no disagreement"
    );
}

#[test]
fn a_request_over_tsp_is_refused_as_retryable_in_the_carriage_it_came_in() {
    let request = serde_json::to_vec(&task(REQUEST)).unwrap();
    for payload in [
        request.clone(),
        vta_sdk::tsp_binding::wrap_envelope(&request),
    ] {
        let TspRefusal::Answer(frame) = refuse_tsp(&payload) else {
            panic!("a request is answered");
        };
        let (_, asked) = tsp_binding::open(&payload);
        let (document, answered) = tsp_binding::open(&frame);
        assert_eq!(asked, answered);
        let reply: Value = serde_json::from_slice(&document).unwrap();
        assert_eq!(reply["payload"]["code"], "unavailable");
        assert_eq!(reply["payload"]["retryable"], true);
        assert_eq!(reply["threadId"], task(REQUEST)["id"]);
    }
}

/// Two services that both have the transport off must not refuse each other's
/// refusals for ever, and an answer to something this service sent is not a
/// request.
#[test]
fn an_answer_is_never_refused() {
    for uri in [RESPONSE, ERROR] {
        let payload = serde_json::to_vec(&task(uri)).unwrap();
        assert_eq!(refuse_tsp(&payload), TspRefusal::Pass, "{uri}");
        let message = message(trust_tasks_didcomm::ENVELOPE_TYPE, task(uri));
        assert_eq!(
            refuse_didcomm(&message, false),
            DidcommRefusal::Pass,
            "{uri}"
        );
    }
    let report = message(PROBLEM_REPORT_TYPE, json!({}));
    assert_eq!(refuse_didcomm(&report, false), DidcommRefusal::Pass);
}

#[test]
fn a_tsp_payload_that_is_no_document_has_nothing_to_answer() {
    assert_eq!(refuse_tsp(b"not json"), TspRefusal::Unanswerable);
}

#[test]
fn a_didcomm_request_is_refused_and_the_mediators_own_messages_are_not() {
    let request = message(trust_tasks_didcomm::ENVELOPE_TYPE, task(REQUEST));
    let DidcommRefusal::Answer(typ, body) = refuse_didcomm(&request, false) else {
        panic!("a request is answered");
    };
    assert_eq!(typ, trust_tasks_didcomm::ENVELOPE_TYPE);
    assert_eq!(body["payload"]["code"], "unavailable");
    assert_eq!(refuse_didcomm(&request, true), DidcommRefusal::Pass);

    let other = message("https://didcomm.org/trust-ping/2.0/ping", json!({}));
    let DidcommRefusal::Answer(typ, body) = refuse_didcomm(&other, false) else {
        panic!("answered with a problem report");
    };
    assert_eq!(typ, PROBLEM_REPORT_TYPE);
    assert_eq!(body["code"], "e.m.me.res.transport-off");
}

fn message(typ: &str, body: Value) -> Message {
    Message::build("urn:uuid:m", typ, body).finalize()
}

/// Off means off at once, though the live generation served the transport
/// until now; and what is reported as served says the same.
#[tokio::test]
async fn a_transport_turned_off_is_off_whatever_was_served_before() {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let identity = ServiceIdentity::for_didcomm_test(
        "did:web:service.example",
        Secret::generate_ed25519(None, None),
        Secret::generate_x25519(None, None).unwrap(),
        "did:web:m.example",
        set(true, true),
    )
    .await
    .unwrap();
    assert!(serves(Some(&identity), Transport::Tsp), "not set: served");
    assert_eq!(identity.protocols(), set(true, true));
    identity
        .own_messaging()
        .set_policy(policy(None, Some(false)));
    assert!(!serves(Some(&identity), Transport::Tsp));
    assert_eq!(identity.protocols(), set(true, false));
}

/// Health names a mediator that stays disconnected, not one that reconnects.
#[test]
fn a_mediator_that_stays_down_is_reported_until_it_is_back() {
    let own = OwnMessaging::default();
    let missing = || Some("did:web:m.example".to_string());
    let codes = || -> Vec<_> { own.disagreements().iter().map(|d| d.code()).collect() };
    own.note_session("did:web:s.example", missing(), 1000);
    own.note_session("did:web:s.example", missing(), 1000 + DOWN_AFTER_SECS - 1);
    assert!(codes().is_empty(), "a reconnect takes a moment");
    own.note_session("did:web:s.example", missing(), 1000 + DOWN_AFTER_SECS);
    assert_eq!(codes(), ["mediatorDown"]);
    own.note_document_unread(true);
    assert_eq!(codes(), ["mediatorDown", "didDocumentUnread"]);
    own.note_session("did:web:s.example", None, 2000);
    assert!(codes().is_empty());
}
