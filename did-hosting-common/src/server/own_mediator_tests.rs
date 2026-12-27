use serde_json::json;

use super::*;

const A: &str = "did:web:mediator-a.example";
const B: &str = "did:web:mediator-b.example";

fn listed(tsp: Option<&str>, didcomm: Option<&str>) -> ListedMessaging {
    let mut services = Vec::new();
    if let Some(m) = tsp {
        services.push(json!({ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": m }));
    }
    if let Some(m) = didcomm {
        services.push(json!({
            "id": "#didcomm", "type": "DIDCommMessaging",
            "serviceEndpoint": [{ "uri": m, "accept": ["didcomm/v2"] }]
        }));
    }
    ListedMessaging::from_document(&json!({ "service": services }))
}

const FOLLOW: TransportPolicy = TransportPolicy {
    didcomm: None,
    tsp: None,
};

#[test]
fn the_document_names_the_mediator_unless_the_config_pins_one() {
    let doc = listed(Some(B), Some(B));
    assert_eq!(choose(FOLLOW, None, &doc), (Some(B.into()), vec![]));
    assert_eq!(choose(FOLLOW, Some(B), &doc), (Some(B.into()), vec![]));

    let (chosen, found) = choose(FOLLOW, Some(A), &doc);
    assert_eq!(chosen.as_deref(), Some(A), "the pin wins");
    assert_eq!(found[0].code(), "mediatorPinned");
    assert!(found[0].to_string().contains(B), "and says what is listed");

    let nothing = listed(None, None);
    assert_eq!(choose(FOLLOW, None, &nothing), (None, vec![]));
    assert_eq!(
        choose(FOLLOW, Some(A), &nothing),
        (Some(A.into()), vec![]),
        "a document that names none disagrees with nothing"
    );
}

#[test]
fn tsps_mediator_wins_over_didcomms_and_the_difference_is_reported() {
    let doc = listed(Some(A), Some(B));
    let (chosen, found) = choose(FOLLOW, None, &doc);
    assert_eq!(chosen.as_deref(), Some(A));
    assert_eq!(found[0].code(), "mediatorsDiffer");

    let no_tsp = TransportPolicy {
        didcomm: None,
        tsp: Some(false),
    };
    assert_eq!(
        choose(no_tsp, None, &doc),
        (Some(B.into()), vec![]),
        "the mediator of a transport that is off does not count"
    );
}

#[test]
fn a_mediator_is_read_from_every_endpoint_form_and_a_url_is_none() {
    for endpoint in [json!(A), json!({ "uri": A }), json!([{ "uri": A }])] {
        let doc = json!({ "service": [{ "type": "TSPTransport", "serviceEndpoint": endpoint }] });
        assert_eq!(
            ListedMessaging::from_document(&doc).mediator(Transport::Tsp),
            Some(A)
        );
    }
    let doc = json!({ "service": [
        { "type": "DIDCommMessaging", "serviceEndpoint": "https://mediator.example/" }
    ]});
    let listed = ListedMessaging::from_document(&doc);
    assert!(listed.transports.didcomm);
    assert_eq!(listed.mediator(Transport::Didcomm), None);
}

#[test]
fn moving_drains_the_old_mediator_and_moving_back_ends_that() {
    let hold = drain_hold_secs();
    let drains = after_move(Vec::new(), Some(A), B, 100, hold);
    assert_eq!(
        drains,
        [MediatorDrain {
            mediator_did: A.into(),
            since: 100,
            until: 100 + hold
        }]
    );
    let back = after_move(drains.clone(), Some(B), A, 200, hold);
    assert_eq!(back.len(), 1, "the main listener has A's queue again");
    assert_eq!(back[0].mediator_did, B);

    let later = after_move(drains, Some(B), "did:web:c.example", 100 + hold, hold);
    assert_eq!(later.len(), 1, "a drain that is over is dropped");
    assert_eq!(later[0].mediator_did, B);
    assert!(after_move(Vec::new(), None, A, 1, hold).is_empty());
}
