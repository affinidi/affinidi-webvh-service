//! The VTA's key changes ([`crate::server::key_change`]): which notices the
//! service believes, what it answers and when.

use super::*;
use crate::server::key_change::{ADOPTED, CHANGED, Follow};
use vta_sdk::sealed_transfer::possession;

/// `body` signed as the VTA signs what it sends of its own accord: for
/// `authentication`, where its answers ([`signed_by`]) name `assertionMethod`.
async fn requested_by(signer: &Secret, body: Value) -> Value {
    let mut key = signer.clone();
    key.id = format!("{0}#{1}", did_key_of(signer), &did_key_of(signer)[8..]);
    let options = SignOptions::new().with_proof_purpose("authentication");
    let proof = DataIntegrityProof::sign(&body, &key, options)
        .await
        .unwrap();
    let mut doc = body;
    doc["proof"] = serde_json::to_value(&proof).unwrap();
    doc
}

/// A VTA that releases `bundle`, sends the notices put in `notices`, and keeps
/// the answers it gets.
struct Vta {
    hears: bool,
    did: String,
    bundle: StdMutex<(u64, Vec<Value>)>,
    fetches: AtomicUsize,
    listens: AtomicUsize,
    notices: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Value>>,
    notify: tokio::sync::mpsc::UnboundedSender<Value>,
    answers: StdMutex<Vec<Value>>,
    /// What the next answers get; a record of them when it is empty.
    replies: StdMutex<std::collections::VecDeque<Result<Value, String>>>,
}

impl Vta {
    fn new(did: &str, hears: bool) -> Arc<Self> {
        let (notify, notices) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            hears,
            did: did.into(),
            bundle: StdMutex::default(),
            fetches: AtomicUsize::new(0),
            listens: AtomicUsize::new(0),
            notices: tokio::sync::Mutex::new(notices),
            notify,
            answers: StdMutex::default(),
            replies: StdMutex::default(),
        })
    }
    fn releases(&self, version: u64, entries: Vec<Value>) {
        *self.bundle.lock().unwrap() = (version, entries);
    }
    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
    fn answers(&self) -> Vec<Value> {
        self.answers.lock().unwrap().clone()
    }
    fn refuses(&self, code: &str) {
        self.replies.lock().unwrap().push_back(Ok(json!({
            "type": trust_tasks_rs::TRUST_TASK_ERROR_TYPE_URI,
            "payload": { "code": format!("vta/contexts/secrets/adopted:{code}") },
        })));
    }
}

#[async_trait::async_trait]
impl KeyFetcher for Vta {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, String> {
        request.sealed.record().await?;
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let (version, entries) = self.bundle.lock().unwrap().clone();
        Ok(Fetched::Sealed(Box::new(Ok(release(
            &self.did, version, entries,
        )
        .await))))
    }
    async fn context_did(&self, _: &FetchRequest) -> Result<Option<String>, String> {
        Ok(Some(self.did.clone()))
    }
    fn hears(&self) -> bool {
        self.hears
    }
    async fn listen(&self, credential: &CredentialBundle) -> Result<Heard, String> {
        assert_eq!(credential.did, ADMIN_DID);
        self.listens.fetch_add(1, Ordering::SeqCst);
        let notice = self.notices.lock().await.recv().await;
        Ok(notice.map_or(Heard::Nothing, Heard::Notice))
    }
    async fn answer(&self, request: &AnswerRequest) -> Result<Value, String> {
        assert_eq!(request.credential.did, ADMIN_DID);
        let schema = vta_sdk::specs::schema_index::schema_for(ADOPTED).unwrap();
        trust_tasks_rs::validate::against_schema(schema, &request.payload)
            .expect("the answer matches its schema");
        self.answers.lock().unwrap().push(request.payload.clone());
        let reply = self.replies.lock().unwrap().pop_front();
        reply.unwrap_or_else(|| Ok(json!({ "type": format!("{ADOPTED}#response") })))
    }
}

/// A service that runs on its DID's keys, and the change its VTA makes to
/// them: a signing key (`#sig-3`) and a key-agreement key (`#ka-3`) added.
struct Change {
    fx: Rotation,
    vta: Arc<Vta>,
    pull: Arc<KeyPull>,
    signing: Secret,
    ka: Secret,
    now: u64,
}

const CHANGE: &str = "urn:uuid:7d1f7f3e-9f0f-4d0e-8a66-2a3f0a1b2c3d";

impl Change {
    async fn new() -> Self {
        Self::of(Rotation::new().await, true).await
    }

    async fn of(fx: Rotation, hears: bool) -> Self {
        let vta = Vta::new(&fx.did, hears);
        vta.releases(1, active(&fx));
        let pull = booting(vta.clone());
        fx.identity.attach_key_pull(pull.clone());
        let now = now_epoch();
        let outcome = pull.tick_at(&fx.ctx(), now).await;
        assert!(
            matches!(outcome, PullOutcome::Installed { .. }),
            "{outcome:?}"
        );
        fx.reload().await;
        assert!(pull.may_listen(&fx.ctx(), now).await == hears);
        let change = Self {
            signing: Secret::generate_ed25519(None, None),
            ka: Secret::generate_x25519(None, None).unwrap(),
            fx,
            vta,
            pull,
            now,
        };
        change.stage(2);
        change
    }

    /// The VTA releases the new keys, staged, beside the ones in use.
    fn stage(&self, version: u64) {
        let mut entries = active(&self.fx);
        entries.push(self.fx.entry("sig-3", &self.signing, "staged"));
        entries.push(self.fx.entry("ka-3", &self.ka, "staged"));
        self.vta.releases(version, entries);
    }

    fn kid(&self, fragment: &str) -> String {
        format!("{}#{fragment}", self.fx.did)
    }

    /// A notice of `phase` as the VTA makes it, unsigned.
    fn body(&self, phase: &str) -> Value {
        let mut payload = json!({
            "changeId": CHANGE,
            "did": self.fx.did,
            "contextId": "svc-context",
            "phase": phase,
            "add": [self.kid("sig-3"), self.kid("ka-3")],
            "adoptBefore": crate::server::time::rfc3339_at(self.now + 86_400),
        });
        if phase == "deliver" {
            let value = possession::fresh_value();
            let public = self.ka.get_public_keymultibase().unwrap();
            let s = possession::seal_value(&KeyType::X25519, &public, CHANGE, &value).unwrap();
            payload["challenges"] = json!([
                { "keyId": self.kid("sig-3"), "nonce": possession::fresh_nonce() },
                { "keyId": self.kid("ka-3"), "suite": s.suite, "enc": s.enc,
                  "ciphertext": s.ciphertext },
            ]);
        }
        envelope(CHANGED, payload, self.now)
    }

    async fn notice(&self, phase: &str) -> Value {
        requested_by(&vta_secret(), self.body(phase)).await
    }

    async fn hear(&self, notice: &Value) -> bool {
        self.pull
            .hear(&self.fx.ctx(), notice.clone(), self.now)
            .await
    }

    /// What the loop does on a tick at `at`: fetch if due, reload when keys
    /// came, follow the change.
    async fn tick(&self, at: u64) {
        let ctx = self.fx.ctx();
        if let PullOutcome::Installed { .. } = self.pull.tick_at(&ctx, at).await {
            self.fx.reload().await;
        }
        if self.pull.follow_change(&ctx, at).await == Follow::Reload {
            self.fx.reload().await;
            assert_eq!(self.pull.follow_change(&ctx, at).await, Follow::Done);
        }
    }

    /// `answer` proves both keys to the challenges of `notice`, as the VTA
    /// checks it.
    fn proves(&self, answer: &Value, notice: &Value) -> bool {
        let challenges = &notice["payload"]["challenges"];
        let input = possession::signing_input(
            CHANGE,
            &self.fx.did,
            &self.kid("sig-3"),
            challenges[0]["nonce"].as_str().unwrap(),
        )
        .unwrap();
        let ka: [u8; 32] = self.ka.get_private_bytes().try_into().unwrap();
        let text = |m: &str| challenges[1][m].as_str().unwrap();
        let value = possession::open_value(
            &possession::OpeningKey::X25519(&ka),
            CHANGE,
            text("suite"),
            text("enc"),
            text("ciphertext"),
        )
        .unwrap();
        let proofs = &answer["proofs"];
        answer["changeId"] == CHANGE
            && answer["phase"] == "loaded"
            && proofs[0]["keyId"] == self.kid("sig-3")
            && possession::signature_verifies(
                &KeyType::Ed25519,
                &self.signing.get_public_keymultibase().unwrap(),
                &input,
                proofs[0]["signature"].as_str().unwrap(),
            )
            && proofs[1]
                == json!({ "keyId": self.kid("ka-3"),
                                    "value": BASE64.encode(value.as_slice()) })
    }

    async fn row(&self) -> Option<Value> {
        let key = format!("key-pull:change:{}", self.fx.did).into_bytes();
        let ks = self.fx.store.keyspace(KS_IDENTITY).unwrap();
        ks.get(key).await.unwrap()
    }
}

/// The keys [`Rotation`]'s document lists, active.
fn active(fx: &Rotation) -> Vec<Value> {
    vec![
        fx.entry("key-0", &fx.signing, "active"),
        fx.entry("key-2", &fx.new_ka, "active"),
    ]
}

/// A delivered change is answered once: after the keys are fetched, in the
/// secret store, and decrypt; not before, and not again.
#[tokio::test]
async fn a_delivered_change_is_answered_once_the_keys_are_loaded() {
    let c = Change::new().await;
    let ctx = c.fx.ctx();
    let notice = c.notice("deliver").await;
    assert!(c.hear(&notice).await);
    c.pull.follow_change(&ctx, c.now).await;
    assert!(c.vta.answers().is_empty(), "nothing is loaded yet");

    let outcome = c.pull.tick_at(&ctx, c.now).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert!(!c.fx.decrypts(&c.kid("ka-3")).await);
    assert_eq!(c.pull.follow_change(&ctx, c.now).await, Follow::Reload);
    assert!(c.vta.answers().is_empty(), "stored, and not decrypting yet");

    c.fx.reload().await;
    assert_eq!(c.pull.follow_change(&ctx, c.now).await, Follow::Done);
    let answers = c.vta.answers();
    assert_eq!(answers.len(), 1);
    assert!(c.proves(&answers[0], &notice));
    let (version, entries) = c.vta.bundle.lock().unwrap().clone();
    let expected = release(&c.fx.did, version, entries).await;
    assert_eq!(answers[0]["bundleDigest"], expected.bundle_digest());
    assert!(c.fx.signs(), "with the key the document lists");

    for later in [15, 3600] {
        c.tick(c.now + later).await;
    }
    assert_eq!(c.vta.answers().len(), 1);
    // The same document again does nothing.
    assert!(!c.hear(&notice).await);
}

/// Without the reload the keys decrypt nothing, so the answer waits.
#[tokio::test]
async fn keys_that_do_not_decrypt_are_not_answered_for() {
    let c = Change::new().await;
    let ctx = c.fx.ctx();
    assert!(c.hear(&c.notice("deliver").await).await);
    c.pull.tick_at(&ctx, c.now).await;
    assert_eq!(c.pull.follow_change(&ctx, c.now).await, Follow::Reload);
    // The reload did not take the key up.
    assert_eq!(c.pull.follow_change(&ctx, c.now).await, Follow::Done);
    assert!(c.vta.answers().is_empty());
    c.fx.reload().await;
    c.tick(c.now + 60).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// The loop does it all, from the notice on.
#[tokio::test]
async fn the_loop_hears_a_change_and_answers_it() {
    let c = Change::new().await;
    let notice = c.notice("deliver").await;
    let service = Service {
        fx: Arc::new(c.fx),
        config: Arc::default(),
        reloads: Arc::default(),
        panics: Arc::default(),
    };
    let (stop, run) = service.start();
    c.vta.notify.send(notice).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while c.vta.answers().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("answered without waiting for a tick of its own");
    assert!(service.reloads.load(Ordering::SeqCst) >= 1);
    stop.send(true).unwrap();
    run.await.unwrap();
    assert_eq!(c.vta.answers().len(), 1);
}

/// A VTA whose discovery does not list the answer is never listened to, and
/// gets nothing it did not get before.
#[tokio::test]
async fn a_vta_that_asks_nothing_sees_nothing_new() {
    let c = Change::of(Rotation::new().await, false).await;
    let service = Service {
        fx: Arc::new(c.fx),
        config: Arc::default(),
        reloads: Arc::default(),
        panics: Arc::default(),
    };
    let before = c.vta.fetches();
    let (stop, run) = service.start();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    stop.send(true).unwrap();
    run.await.unwrap();
    assert_eq!(c.vta.listens.load(Ordering::SeqCst), 0);
    assert_eq!(c.vta.fetches(), before);
    assert!(c.vta.answers().is_empty());
}

/// Only the VTA's own notice, to the held credential, about this service, has
/// the service do anything.
#[tokio::test]
async fn a_notice_is_believed_only_from_the_vta_about_this_service() {
    let c = Change::new().await;
    let fetches = c.vta.fetches();
    // All under the genuine one's id: one not believed does not stand in for it.
    let id = json!("urn:uuid:5a0c6d1e-33f4-4b0e-9d5b-1f5f5a7c9b10");
    let edit = |edit: &dyn Fn(&mut Value)| {
        let mut body = c.body("deliver");
        body["id"] = id.clone();
        edit(&mut body);
        body
    };
    let stranger = Secret::generate_ed25519(None, None);
    let mut refused = vec![
        ("no proof", edit(&|_| {})),
        (
            "a proof for another purpose",
            signed_by(&vta_secret(), edit(&|_| {})).await,
        ),
        (
            "a stranger's proof under the VTA's name",
            requested_by(&stranger, edit(&|_| {})).await,
        ),
        (
            "a stranger's own notice",
            requested_by(
                &stranger,
                edit(&|b| b["issuer"] = json!(did_key_of(&stranger))),
            )
            .await,
        ),
    ];
    type Edit<'a> = &'a dyn Fn(&mut Value);
    let edits: [(&str, Edit); 7] = [
        ("no issuer", &|b| {
            b.as_object_mut().unwrap().remove("issuer");
        }),
        ("to somebody else", &|b| b["recipient"] = json!(vta_did())),
        ("another DID", &|b| b["payload"]["did"] = json!(SVC_DID)),
        ("another context", &|b| {
            b["payload"]["contextId"] = json!("other")
        }),
        ("from the future", &|b| {
            b["issuedAt"] = json!(crate::server::time::rfc3339_at(c.now + 3600))
        }),
        ("a day old", &|b| {
            b["issuedAt"] = json!(crate::server::time::rfc3339_at(c.now - 86_401))
        }),
        ("another task", &|b| b["type"] = json!(ADOPTED)),
    ];
    for (what, change) in edits {
        refused.push((what, requested_by(&vta_secret(), edit(change)).await));
    }
    let genuine = requested_by(&vta_secret(), edit(&|_| {})).await;
    let mut altered = genuine.clone();
    altered["payload"]["adoptBefore"] = json!(crate::server::time::rfc3339_at(c.now + 1));
    refused.push(("altered after it was signed", altered));
    for (what, notice) in refused {
        assert!(!c.hear(&notice).await, "{what}");
        assert!(c.row().await.is_none(), "{what}");
    }
    c.tick(c.now).await;
    assert_eq!(c.vta.fetches(), fetches, "nobody else has the VTA asked");
    assert!(c.hear(&genuine).await);
}

/// A repeated notice brings new challenges, and the answer proves the keys to
/// those.
#[tokio::test]
async fn the_newest_challenges_are_answered() {
    let c = Change::new().await;
    let (first, second) = (c.notice("deliver").await, c.notice("deliver").await);
    assert!(c.hear(&first).await);
    assert!(c.hear(&second).await);
    c.tick(c.now).await;
    let answers = c.vta.answers();
    assert_eq!(answers.len(), 1);
    assert!(c.proves(&answers[0], &second));
    assert!(!c.proves(&answers[0], &first));
    // The VTA did not get it, and asks again.
    let third = c.notice("deliver").await;
    assert!(c.hear(&third).await);
    c.tick(c.now).await;
    assert!(c.proves(&c.vta.answers()[1], &third));
}

/// The later phases fetch the keys and are not answered; a notice of an
/// earlier phase that arrives after them does nothing.
#[tokio::test]
async fn later_phases_fetch_and_are_not_answered() {
    let c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    assert_eq!(c.vta.answers().len(), 1);
    for phase in ["switch", "retire"] {
        let fetches = c.vta.fetches();
        assert!(c.hear(&c.notice(phase).await).await, "{phase}");
        c.tick(c.now).await;
        assert_eq!(c.vta.fetches(), fetches + 1, "{phase}");
    }
    assert!(!c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    assert_eq!(c.vta.answers().len(), 1);
    // A revocation is a change of its own.
    let fetches = c.vta.fetches();
    let mut revoke = c.body("revoke");
    revoke["payload"]["changeId"] = json!("urn:another");
    revoke["payload"]["revoke"] = json!([c.kid("key-2")]);
    revoke["payload"]["add"] = json!([]);
    assert!(c.hear(&requested_by(&vta_secret(), revoke).await).await);
    c.tick(c.now).await;
    assert_eq!(c.vta.fetches(), fetches + 1);
    assert_eq!(c.vta.answers().len(), 1);
}

/// A notice with members this release does not know, such as a raise's, has
/// the keys fetched and is not answered: what it asks is not known.
#[tokio::test]
async fn a_notice_this_release_cannot_follow_is_not_answered() {
    let c = Change::new().await;
    let fetches = c.vta.fetches();
    let mut raise = c.body("deliver");
    raise["payload"]["somethingNew"] = json!([c.kid("key-0")]);
    assert!(c.hear(&requested_by(&vta_secret(), raise).await).await);
    c.tick(c.now).await;
    assert_eq!(c.vta.fetches(), fetches + 1);
    assert!(c.row().await.is_none());
    assert!(c.vta.answers().is_empty());
}

/// A service that stops between the notice and the answer still gives it.
#[tokio::test]
async fn a_restart_does_not_lose_the_change() {
    for loaded in [false, true] {
        let mut c = Change::new().await;
        let notice = c.notice("deliver").await;
        assert!(c.hear(&notice).await);
        if loaded {
            c.pull.tick_at(&c.fx.ctx(), c.now).await;
        }
        c.pull = booting(c.vta.clone());
        c.fx.restart().await;
        c.fx.identity.attach_key_pull(c.pull.clone());
        assert!(c.pull.may_listen(&c.fx.ctx(), c.now).await);
        c.tick(c.now).await;
        let answers = c.vta.answers();
        assert_eq!(answers.len(), 1, "loaded: {loaded}");
        assert!(c.proves(&answers[0], &notice));
    }
}

/// An answer that does not arrive is sent again after a wait. One the VTA
/// refuses for a bundle or proofs out of date is made again from a new fetch;
/// one it refuses for good is not sent again.
#[tokio::test]
async fn each_refusal_has_its_consequence() {
    let c = Change::new().await;
    c.vta
        .replies
        .lock()
        .unwrap()
        .push_back(Err("no connection".into()));
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.tick(c.now + 15).await;
    assert_eq!(c.vta.answers().len(), 1, "it waits first");
    c.tick(c.now + 30).await;
    assert_eq!(c.vta.answers().len(), 2);

    for code in ["bundleMismatch", "proofFailed"] {
        let c = Change::new().await;
        c.vta.refuses(code);
        assert!(c.hear(&c.notice("deliver").await).await);
        c.tick(c.now).await;
        let fetches = c.vta.fetches();
        c.stage(3);
        c.tick(c.now + 30).await;
        assert_eq!(c.vta.fetches(), fetches + 1, "{code}");
        assert_eq!(c.vta.answers().len(), 2, "{code}");
        assert_ne!(c.vta.answers()[0]["bundleDigest"], Value::Null, "{code}");
    }
    for code in [
        "unknownChange",
        "phaseOutOfOrder",
        "notHolderOfRecord",
        "notReady",
    ] {
        let c = Change::new().await;
        c.vta.refuses(code);
        assert!(c.hear(&c.notice("deliver").await).await);
        for later in [0, 30, 7200] {
            c.tick(c.now + later).await;
        }
        assert_eq!(c.vta.answers().len(), 1, "{code}");
    }
}

/// A bundle without every new key is not answered for.
#[tokio::test]
async fn a_bundle_that_lacks_a_new_key_is_not_answered_for() {
    let c = Change::new().await;
    let mut entries = active(&c.fx);
    entries.push(c.fx.entry("ka-3", &c.ka, "staged"));
    c.vta.releases(2, entries);
    assert!(c.hear(&c.notice("deliver").await).await);
    for later in [0, 30, 7200] {
        c.tick(c.now + later).await;
    }
    assert!(c.vta.answers().is_empty());
    // The VTA repeats its notice, and the bundle is whole by then.
    c.stage(3);
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now + 7200).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// Nodes that share a store: one listens and answers, once every node holds
/// the keys.
#[tokio::test]
async fn the_answer_waits_for_every_node_on_the_store() {
    let mut fx = Rotation::new().await;
    fx.store = fx.store.shared_for_tests();
    let c = Change::of(fx, true).await;
    let pull = booting(c.vta.clone());
    pull.state().probe_pending = false;
    let secrets = c.fx.secret_store.snapshot();
    let other = Rotation {
        did: c.fx.did.clone(),
        signing: c.fx.signing.clone(),
        old_ka: c.fx.old_ka.clone(),
        new_ka: c.fx.new_ka.clone(),
        store: c.fx.store.clone(),
        secret_store: MemSecretStore::new(secrets.clone()),
        identity: load_identity(Some(&c.fx.did), None, protocols(), &secrets, &c.fx.store)
            .await
            .unwrap(),
    };
    other.identity.attach_key_pull(pull.clone());
    other.reload().await;
    assert!(!pull.may_listen(&other.ctx(), c.now).await, "one listens");
    assert!(c.pull.may_listen(&c.fx.ctx(), c.now + 30).await, "renewed");
    assert!(!pull.may_listen(&other.ctx(), c.now + 80).await);

    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    assert!(c.vta.answers().is_empty(), "the other node has to be seen");
    assert_eq!(
        pull.follow_change(&other.ctx(), c.now + 61).await,
        Follow::Done
    );
    c.tick(c.now + 61).await;
    assert!(c.vta.answers().is_empty(), "the other node lacks the keys");

    let outcome = pull.tick_at(&other.ctx(), c.now + 61).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        pull.follow_change(&other.ctx(), c.now + 61).await,
        Follow::Reload
    );
    c.tick(c.now + 61).await;
    assert!(
        c.vta.answers().is_empty(),
        "the other node has not loaded them"
    );
    other.reload().await;
    pull.follow_change(&other.ctx(), c.now + 61).await;
    assert!(c.vta.answers().is_empty(), "the listening node answers");
    c.tick(c.now + 75).await;
    assert_eq!(c.vta.answers().len(), 1);

    // The listening node stopped: the other takes over.
    assert!(pull.may_listen(&other.ctx(), c.now + 100).await);
    assert!(!c.pull.may_listen(&c.fx.ctx(), c.now + 100).await);
}

/// A node that stopped is not waited for longer than its report is fresh.
#[tokio::test]
async fn a_stopped_node_does_not_hold_the_answer() {
    let mut fx = Rotation::new().await;
    fx.store = fx.store.shared_for_tests();
    let c = Change::of(fx, true).await;
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    let stopped = json!({ "at": c.now, "change_id": CHANGE, "loaded": false });
    ks.insert(b"key-pull:node:stopped".to_vec(), &stopped)
        .await
        .unwrap();
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.tick(c.now + 180).await;
    assert!(c.vta.answers().is_empty());
    c.tick(c.now + 181).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// What the service keeps about a change is its own, not a backup's: the VTA
/// repeats what it has no answer to.
#[tokio::test]
async fn a_backup_carries_no_open_change() {
    let c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    assert!(c.row().await.is_some());
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    let rows = state_rows(&ks).await.unwrap();
    assert!(!rows.iter().any(|(k, _)| k.starts_with(b"key-pull:change:")));
    assert!(is_state_row(
        format!("key-pull:change:{}", c.fx.did).as_bytes()
    ));
}

/// The notice is read out of both shapes a message comes in, and nothing
/// else is taken for one.
#[test]
fn a_notice_is_read_from_either_transport() {
    let notice = json!({ "type": CHANGED, "id": "1" });
    let read = |v: Value| super::super::notice_in(&v.to_string());
    assert_eq!(read(notice.clone()), Some(notice.clone()));
    assert_eq!(
        read(json!({ "type": "envelope", "body": notice })),
        Some(notice)
    );
    assert_eq!(
        read(json!({ "type": "x", "body": { "type": ADOPTED } })),
        None
    );
    assert_eq!(super::super::notice_in("not JSON"), None);
}

/// Listening gives the one connection up to an exchange that wants it, and
/// takes it again afterwards.
#[tokio::test]
async fn listening_gives_way_to_an_exchange() {
    let link = Arc::new(Link::default());
    let mut wanted = link.wanted.subscribe();
    let listening = link.turn.clone().lock_owned().await;
    let exchange = tokio::spawn({
        let link = link.clone();
        async move { drop(link.turn().await) }
    });
    wanted.wait_for(|n| *n == 1).await.unwrap();
    assert!(!exchange.is_finished(), "it waits for the listener");
    drop(listening);
    exchange.await.unwrap();
    assert_eq!(*link.wanted.borrow(), 0);
    // An exchange given up while it waits wants nothing any more.
    let _listening = link.turn.clone().lock_owned().await;
    let given_up = tokio::time::timeout(std::time::Duration::from_millis(20), link.turn()).await;
    assert!(given_up.is_err());
    assert_eq!(*link.wanted.borrow(), 0);
}
