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
    assert_eq!(
        choose(FOLLOW, None, &doc, true, None),
        (Some(B.into()), vec![])
    );
    assert_eq!(
        choose(FOLLOW, Some(B), &doc, true, None),
        (Some(B.into()), vec![])
    );

    let (chosen, found) = choose(FOLLOW, Some(A), &doc, true, None);
    assert_eq!(chosen.as_deref(), Some(A), "the pin wins");
    assert_eq!(found[0].code(), "mediatorPinned");
    assert!(found[0].to_string().contains(B), "and says what is listed");

    let nothing = listed(None, None);
    assert_eq!(choose(FOLLOW, None, &nothing, true, None), (None, vec![]));
    assert_eq!(
        choose(FOLLOW, Some(A), &nothing, true, None),
        (Some(A.into()), vec![]),
        "a document that names none disagrees with nothing"
    );
}

#[test]
fn tsps_mediator_wins_over_didcomms_and_the_difference_is_reported() {
    let doc = listed(Some(A), Some(B));
    let (chosen, found) = choose(FOLLOW, None, &doc, true, None);
    assert_eq!(chosen.as_deref(), Some(A));
    assert_eq!(found[0].code(), "mediatorsDiffer");

    let no_tsp = TransportPolicy {
        didcomm: None,
        tsp: Some(false),
    };
    assert_eq!(
        choose(no_tsp, None, &doc, true, None),
        (Some(B.into()), vec![]),
        "the mediator of a transport that is off does not count"
    );
}

/// Nothing proves which version of the document it is (a `did:web`, or a log
/// that could not be read): it moves nothing, and health says so. A pin does.
#[test]
fn a_document_of_unknown_version_moves_nothing() {
    let doc = listed(Some(B), Some(B));
    let (chosen, found) = choose(FOLLOW, None, &doc, false, Some(A));
    assert_eq!(chosen, None, "it stays on A");
    assert_eq!(found[0].code(), "mediatorNotProven");
    let said = found[0].to_string();
    assert!(said.contains(&format!("Set mediator_did to {B}")), "{said}");

    let (chosen, found) = choose(FOLLOW, None, &doc, false, None);
    assert_eq!(chosen, None, "nor is it a first mediator");
    assert_eq!(found[0].code(), "mediatorNotProven");

    assert_eq!(
        choose(FOLLOW, None, &doc, false, Some(B)),
        (None, vec![]),
        "it names the one in use: nothing to say"
    );
    assert_eq!(
        choose(FOLLOW, Some(B), &doc, false, Some(A)),
        (Some(B.into()), vec![])
    );
}

/// A document published over and over does not grow the connections held.
#[test]
fn at_most_four_mediators_are_drained() {
    let hold = 8 * 86_400;
    let mut drains = Vec::new();
    for n in 0..10u64 {
        let (old, new) = (
            format!("did:web:m{n}.example"),
            format!("did:web:m{}.example", n + 1),
        );
        drains = after_move(drains, Some(&old), &new, 100 + n, hold);
    }
    let left: Vec<_> = drains.iter().map(|d| d.mediator_did.as_str()).collect();
    assert_eq!(
        left,
        [
            "did:web:m6.example",
            "did:web:m7.example",
            "did:web:m8.example",
            "did:web:m9.example"
        ],
        "the latest ones"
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
    let hold = 8 * 86_400;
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
