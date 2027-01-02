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
    hears: AtomicBool,
    /// It was upgraded: the next question about its tasks finds the answer
    /// among them.
    upgraded: AtomicBool,
    asked: AtomicUsize,
    did: String,
    /// It cannot be asked for keys.
    unreachable: AtomicBool,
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
            hears: AtomicBool::new(hears),
            upgraded: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
            did: did.into(),
            unreachable: AtomicBool::new(false),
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
        if self.unreachable.load(Ordering::SeqCst) {
            return Err("the VTA is not reachable".into());
        }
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
        self.hears.load(Ordering::SeqCst)
    }
    async fn ask_served(
        &self,
        credential: &CredentialBundle,
        _: std::time::Duration,
    ) -> Result<(), String> {
        assert_eq!(credential.did, ADMIN_DID);
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.hears
            .store(self.upgraded.load(Ordering::SeqCst), Ordering::SeqCst);
        Ok(())
    }
    async fn listen(
        &self,
        credential: &CredentialBundle,
        heard: tokio::sync::mpsc::Sender<Value>,
    ) -> Result<(), String> {
        assert_eq!(credential.did, ADMIN_DID);
        self.listens.fetch_add(1, Ordering::SeqCst);
        let mut notices = self.notices.lock().await;
        while let Some(notice) = notices.recv().await {
            heard.send(notice).await.map_err(|e| e.to_string())?;
        }
        Ok(())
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

/// The loop does it all, from the notice on, over one connection: a notice it
/// does not believe ends nothing.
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
    let mut forged = notice.clone();
    forged["payload"]["adoptBefore"] = json!(crate::server::time::rfc3339_at(c.now + 1));
    for sent in [forged.clone(), forged, notice] {
        c.vta.notify.send(sent).unwrap();
    }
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
    assert_eq!(c.vta.listens.load(Ordering::SeqCst), 1);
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

/// A VTA that does not take answers is asked once a day whether it does by now,
/// without fetching keys; one that does is not asked.
#[tokio::test]
async fn an_upgraded_vta_is_noticed_within_a_day() {
    let c = Change::of(Rotation::new().await, false).await;
    let (ctx, fetches) = (c.fx.ctx(), c.vta.fetches());
    let asked = async |after: u64| {
        c.pull.ask_served_if_due(&ctx, c.now + after).await;
        c.vta.asked.load(Ordering::SeqCst)
    };
    const DAY: u64 = 86_400;
    assert_eq!(asked(0).await, 0, "the start asked already");
    assert_eq!(asked(DAY - 1).await, 0);
    assert_eq!(asked(DAY + 7_200).await, 1);
    assert_eq!(asked(DAY + 7_215).await, 1);
    assert!(!c.pull.may_listen(&ctx, c.now).await);
    c.vta.upgraded.store(true, Ordering::SeqCst);
    assert_eq!(asked(3 * DAY).await, 2);
    assert!(c.pull.may_listen(&ctx, c.now).await);
    assert_eq!(asked(9 * DAY).await, 2);
    assert_eq!(c.vta.fetches(), fetches);
}

/// The loop asks a VTA that takes no answers to key changes whether it does by
/// now, once the question is due.
#[tokio::test]
async fn the_loop_asks_what_the_vta_serves_when_it_is_due() {
    let Change { fx, vta, pull, .. } = Change::of(Rotation::new().await, false).await;
    // A start long ago: the question has been due since.
    pull.ask_served_if_due(&fx.ctx(), 1).await;
    assert_eq!(vta.asked.load(Ordering::SeqCst), 0);
    let service = Service {
        fx: Arc::new(fx),
        ..Service::new().await
    };
    let (stop, run) = service.start();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while vta.asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the VTA is asked");
    stop.send(true).unwrap();
    run.await.unwrap();
    assert_eq!(vta.asked.load(Ordering::SeqCst), 1);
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

/// A second node on the store of [`Change`]: its own secret store, identity and
/// pull.
struct Node {
    fx: Rotation,
    pull: Arc<KeyPull>,
}

impl Node {
    async fn beside(c: &Change) -> Self {
        let pull = booting(c.vta.clone());
        pull.state().probe_pending = false;
        let secrets = c.fx.secret_store.snapshot();
        let fx = Rotation {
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
        fx.identity.attach_key_pull(pull.clone());
        fx.reload().await;
        Self { fx, pull }
    }

    async fn follow(&self, at: u64) -> Follow {
        self.pull.follow_change(&self.fx.ctx(), at).await
    }

    /// A tick at which it fetches the keys and loads them.
    async fn load(&self, at: u64) {
        self.pull.tick_at(&self.fx.ctx(), at).await;
        self.fx.reload().await;
        assert_eq!(self.follow(at).await, Follow::Done);
        assert!(self.fx.decrypts(&format!("{}#ka-3", self.fx.did)).await);
    }
}

/// [`Change`] on a store that several nodes can share.
async fn on_a_shared_store() -> Change {
    let mut fx = Rotation::new().await;
    fx.store = fx.store.shared_for_tests();
    Change::of(fx, true).await
}

/// Nodes that share a store: one listens and answers, once every node holds
/// the keys.
#[tokio::test]
async fn the_answer_waits_for_every_node_on_the_store() {
    let c = on_a_shared_store().await;
    let other = Node::beside(&c).await;
    let ctx = other.fx.ctx();
    assert!(!other.pull.may_listen(&ctx, c.now).await, "one listens");
    assert!(c.pull.may_listen(&c.fx.ctx(), c.now + 30).await, "renewed");
    assert!(!other.pull.may_listen(&ctx, c.now + 80).await);

    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    assert!(c.vta.answers().is_empty(), "a starting node has a minute");
    assert_eq!(other.follow(c.now + 61).await, Follow::Done);
    c.tick(c.now + 61).await;
    assert!(c.vta.answers().is_empty(), "the other node lacks the keys");

    let outcome = other.pull.tick_at(&ctx, c.now + 61).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    assert_eq!(other.follow(c.now + 61).await, Follow::Reload);
    c.tick(c.now + 61).await;
    assert!(
        c.vta.answers().is_empty(),
        "the other node has not loaded them"
    );
    other.fx.reload().await;
    other.follow(c.now + 61).await;
    assert!(c.vta.answers().is_empty(), "the listening node answers");
    c.tick(c.now + 75).await;
    assert_eq!(c.vta.answers().len(), 1);

    // The listening node stopped: the other takes over.
    assert!(other.pull.may_listen(&ctx, c.now + 100).await);
    assert!(!c.pull.may_listen(&c.fx.ctx(), c.now + 100).await);
}

impl Node {
    /// What the loop does on a tick at `at`.
    async fn tick(&self, at: u64) {
        let outcome = self.pull.tick_at(&self.fx.ctx(), at).await;
        if let PullOutcome::Installed { .. } = outcome {
            self.fx.reload().await;
        }
        if self.follow(at).await == Follow::Reload {
            self.fx.reload().await;
            assert_eq!(self.follow(at).await, Follow::Done);
        }
    }
}

/// A `deliver` notice the VTA sends again at `at`.
async fn repeated(c: &Change, at: u64) -> Value {
    let mut body = c.body("deliver");
    body["issuedAt"] = json!(crate::server::time::rfc3339_at(at));
    requested_by(&vta_secret(), body).await
}

/// A node that could not load the keys, its secret store failing, and has used
/// up its attempts tries again when the VTA repeats its notice, though the
/// release is the same. The same notice once more, from whoever kept it, has
/// nobody fetch again, not even after the listening node starts anew.
#[tokio::test]
async fn a_repeated_notice_has_a_node_that_failed_try_again() {
    let mut c = on_a_shared_store().await;
    let other = Node::beside(&c).await;
    let writes = &other.fx.secret_store.failing_sets;
    writes.store(usize::MAX, Ordering::SeqCst);
    let start = c.now;
    let first = repeated(&c, start).await;
    assert!(c.pull.hear(&c.fx.ctx(), first.clone(), start).await);
    for at in (start..start + 3600).step_by(15) {
        c.tick(at).await;
        other.tick(at).await;
    }
    let left = writes.swap(0, Ordering::SeqCst);
    assert_eq!(usize::MAX - left, 3, "its attempts are used up");
    let fetches = c.vta.fetches();
    c.pull = booting(c.vta.clone());
    c.pull.state().probe_pending = false;
    c.fx.identity.attach_key_pull(c.pull.clone());
    assert!(c.pull.may_listen(&c.fx.ctx(), start + 3600).await);
    for at in (start + 3600..start + 4200).step_by(15) {
        c.pull.hear(&c.fx.ctx(), first.clone(), at).await;
        c.tick(at).await;
        other.tick(at).await;
    }
    assert!(c.vta.answers().is_empty(), "the other node lacks the keys");
    assert_eq!(
        c.vta.fetches(),
        fetches + 1,
        "the new listening node's, and none for the repeats"
    );

    let again = repeated(&c, start + 4200).await;
    assert!(c.pull.hear(&c.fx.ctx(), again, start + 4200).await);
    for at in (start + 4200..start + 4260).step_by(15) {
        c.tick(at).await;
        other.tick(at).await;
    }
    assert_eq!(c.vta.answers().len(), 1);
}

/// A running node whose secret store cannot be read lacks the keys as far as
/// anybody can tell: the answer waits for it, however long.
#[tokio::test]
async fn a_node_that_cannot_read_its_keys_is_not_a_stopped_one() {
    let c = on_a_shared_store().await;
    let other = Node::beside(&c).await;
    other.follow(c.now).await;
    assert!(c.hear(&c.notice("deliver").await).await);
    other
        .fx
        .secret_store
        .unreadable
        .store(true, Ordering::SeqCst);
    for at in (c.now..c.now + 600).step_by(15) {
        c.tick(at).await;
        other.follow(at).await;
    }
    assert!(c.vta.answers().is_empty());
    other
        .fx
        .secret_store
        .unreadable
        .store(false, Ordering::SeqCst);
    other.tick(c.now + 600).await;
    other.tick(c.now + 615).await;
    c.tick(c.now + 616).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// Notices that are not the VTA's do not have the secret store read, and
/// neither does the VTA's own sent again. A credential that changed is noticed.
#[tokio::test]
async fn a_notice_that_is_not_believed_reads_no_secrets() {
    let c = Change::new().await;
    let genuine = c.notice("deliver").await;
    assert!(c.hear(&genuine).await);
    let reads = || c.fx.secret_store.gets.load(Ordering::SeqCst);
    let before = reads();
    let mut unsigned_right = genuine.clone();
    unsigned_right["id"] = json!("urn:uuid:11111111-2222-4333-8444-555555555555");
    let mut elsewhere = unsigned_right.clone();
    elsewhere["recipient"] = json!("did:example:other");
    for _ in 0..20 {
        for notice in [&genuine, &unsigned_right, &elsewhere] {
            assert!(!c.hear(notice).await);
        }
    }
    assert_eq!(reads(), before);

    let mut secrets = c.fx.secret_store.snapshot();
    let key = Secret::generate_ed25519(None, None);
    secrets.vta_credential = Some(
        crate::server::vta_setup::build_vta_credential_b64(
            "did:example:renewed",
            &key.get_private_keymultibase().unwrap(),
            &vta_did(),
            None,
        )
        .unwrap(),
    );
    c.fx.secret_store.replace(secrets);
    let followed = c.row().await;
    assert!(!c.hear(&c.notice("deliver").await).await);
    assert_eq!(c.row().await, followed);
}

/// While the listening node waits to try again, the others go on saying what
/// they hold: the answer still waits for one that lacks the keys, and goes out
/// at once when they have come in the meantime.
#[tokio::test]
async fn a_wait_does_not_forget_the_other_nodes() {
    for loads_meanwhile in [false, true] {
        let c = on_a_shared_store().await;
        let other = Node::beside(&c).await;
        assert!(c.hear(&c.notice("deliver").await).await);
        c.pull.tick_at(&c.fx.ctx(), c.now).await;
        // The listening node's reload does not take the key up, so it waits.
        let follow = async |at| c.pull.follow_change(&c.fx.ctx(), at).await;
        assert_eq!(follow(c.now + 61).await, Follow::Reload);
        assert_eq!(follow(c.now + 61).await, Follow::Done);
        for at in [61, 76] {
            assert_eq!(other.follow(c.now + at).await, Follow::Done);
        }
        if loads_meanwhile {
            other.load(c.now + 80).await;
        }
        c.fx.reload().await;
        c.tick(c.now + 92).await;
        assert_eq!(c.vta.answers().len(), usize::from(loads_meanwhile));
        if !loads_meanwhile {
            other.load(c.now + 100).await;
            c.tick(c.now + 101).await;
            assert_eq!(c.vta.answers().len(), 1);
        }
    }
}

/// A change the VTA asks about again after it was answered gives a node that is
/// just starting its minute again, and the wait before an answer is tried again
/// holds.
#[tokio::test]
async fn a_change_opened_again_starts_over() {
    let c = on_a_shared_store().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.tick(c.now + 61).await;
    assert_eq!(c.vta.answers().len(), 1);

    let again = async |at| {
        let notice = c.notice("deliver").await;
        assert!(c.pull.hear(&c.fx.ctx(), notice, at).await);
    };
    again(c.now + 600).await;
    c.tick(c.now + 659).await;
    assert_eq!(c.vta.answers().len(), 1, "it has not had its minute");
    // Asked again while it is open: the minute does not start over.
    again(c.now + 659).await;
    c.vta.replies.lock().unwrap().push_back(Err("lost".into()));
    c.tick(c.now + 660).await;
    assert_eq!(c.vta.answers().len(), 2);
    c.tick(c.now + 689).await;
    assert_eq!(c.vta.answers().len(), 2, "it waits before it tries again");
    c.tick(c.now + 690).await;
    assert_eq!(c.vta.answers().len(), 3);
}

/// A node says that it runs before there is a change, so one that is busy when
/// it comes is waited for, until it has been silent for three minutes.
#[tokio::test]
async fn a_running_node_that_says_nothing_is_waited_for() {
    let c = on_a_shared_store().await;
    let other = Node::beside(&c).await;
    other.follow(c.now).await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.tick(c.now + 180).await;
    assert!(c.vta.answers().is_empty());
    c.tick(c.now + 181).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// What a node holds is said of one release: the keys of an earlier one do not
/// count. A row that cannot be read does not hold the answer for good.
#[tokio::test]
async fn only_the_release_the_answer_names_counts() {
    let c = on_a_shared_store().await;
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    let says = async |row: Value| {
        ks.insert(b"key-pull:node:other".to_vec(), &row)
            .await
            .unwrap();
    };
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    let at = c.now + 61;
    says(json!({ "at": at, "change_id": CHANGE, "step": "loaded an earlier release" })).await;
    c.tick(at).await;
    assert!(c.vta.answers().is_empty(), "an earlier release");
    let digest = c.row().await.unwrap()["release"]["digest"].clone();
    let digest = format!("loaded {}", digest.as_str().unwrap());
    says(json!({ "at": at, "change_id": "urn:another", "step": digest })).await;
    c.tick(at).await;
    assert!(c.vta.answers().is_empty(), "another change");
    says(json!("no row")).await;
    c.tick(at).await;
    assert!(c.vta.answers().is_empty(), "a running node writes it anew");
    says(json!({ "at": at, "change_id": CHANGE, "step": digest })).await;
    c.tick(at).await;
    assert_eq!(c.vta.answers().len(), 1);

    let c = on_a_shared_store().await;
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    ks.insert(b"key-pull:node:other".to_vec(), &json!("no row"))
        .await
        .unwrap();
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now + 61).await;
    assert!(c.vta.answers().is_empty());
    c.tick(c.now + 76).await;
    assert_eq!(c.vta.answers().len(), 1);
}

/// Without a change a node renews its row once a minute, and when it starts it
/// takes away the rows of nodes that stopped. A store of one process has none.
#[tokio::test]
async fn a_node_keeps_one_row() {
    let c = on_a_shared_store().await;
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    let stopped = json!({ "at": c.now - 181 });
    let running = json!({ "at": c.now - 180 });
    for (key, row) in [("stopped", &stopped), ("running", &running)] {
        ks.insert(format!("key-pull:node:{key}").into_bytes(), row)
            .await
            .unwrap();
    }
    let ours = async || -> Vec<u64> {
        let rows = ks
            .prefix_iter_raw(b"key-pull:node:".to_vec())
            .await
            .unwrap();
        assert!(!rows.iter().any(|(k, _)| k.ends_with(b":stopped")));
        assert!(rows.iter().any(|(k, _)| k.ends_with(b":running")));
        rows.iter()
            .filter(|(k, _)| !k.ends_with(b":running"))
            .map(|(_, raw)| {
                serde_json::from_slice::<Value>(raw).unwrap()["at"]
                    .as_u64()
                    .unwrap()
            })
            .collect()
    };
    for (at, written) in [(0, 0), (59, 0), (60, 60), (75, 60)] {
        c.pull.follow_change(&c.fx.ctx(), c.now + at).await;
        assert_eq!(ours().await, [c.now + written], "{at}");
    }

    let alone = Change::new().await;
    alone.tick(alone.now).await;
    let ks = alone.fx.store.keyspace(KS_IDENTITY).unwrap();
    let rows = ks
        .prefix_iter_raw(b"key-pull:node:".to_vec())
        .await
        .unwrap();
    assert!(rows.is_empty());
}

/// A notice that comes after a newer one, late or sent again by somebody who
/// kept it, does not take its place; not after a restart either.
#[tokio::test]
async fn an_older_notice_does_not_replace_a_newer_one() {
    let mut c = Change::new().await;
    let older = |change: &str| {
        let mut body = c.body("deliver");
        body["issuedAt"] = json!(crate::server::time::rfc3339_at(c.now - 1));
        body["payload"]["changeId"] = json!(change);
        body
    };
    let olders = [
        requested_by(&vta_secret(), older("urn:another")).await,
        requested_by(&vta_secret(), older(CHANGE)).await,
    ];
    assert!(c.hear(&c.notice("deliver").await).await);
    let followed = c.row().await;
    for restarted in [false, true] {
        if restarted {
            c.pull = booting(c.vta.clone());
            c.fx.restart().await;
            c.fx.identity.attach_key_pull(c.pull.clone());
            assert!(c.pull.may_listen(&c.fx.ctx(), c.now).await);
        }
        for older in &olders {
            assert!(!c.hear(older).await, "restarted: {restarted}");
            assert_eq!(c.row().await, followed);
        }
    }
    c.tick(c.now).await;
    assert_eq!(c.vta.answers().len(), 1);
    // As old as the one followed is not older.
    let mut same = c.body("deliver");
    same["payload"]["changeId"] = json!("urn:another");
    assert!(c.hear(&requested_by(&vta_secret(), same).await).await);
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

impl Change {
    /// The VTA publishes the new keys behind the ones in use; `only` some.
    async fn publish(&self, only: &[&str]) {
        let new = [
            (
                self.kid("sig-3"),
                public_of(&self.signing),
                "authentication",
            ),
            (self.kid("ka-3"), public_of(&self.ka), "keyAgreement"),
        ];
        self.fx
            .publish(|doc, did| {
                let mut add = |list: &str, entry| doc[list].as_array_mut().unwrap().push(entry);
                for (kid, public, relationship) in new {
                    if !only.is_empty() && !only.iter().any(|k| kid.ends_with(k)) {
                        continue;
                    }
                    add(
                        "verificationMethod",
                        json!({ "id": kid, "type": "Multikey", "controller": did,
                                "publicKeyMultibase": public }),
                    );
                    add(relationship, json!(kid));
                }
            })
            .await;
    }

    /// The VTA gives the new keys for use: the old key-agreement key retires,
    /// and the old signing key is left out.
    fn switch(&self, version: u64) {
        let entries = vec![
            self.old_retiring(),
            self.fx.entry("sig-3", &self.signing, "active"),
            self.fx.entry("ka-3", &self.ka, "active"),
        ];
        self.vta.releases(version, entries);
    }

    fn old_retiring(&self) -> Value {
        let old = private_of(&self.fx.new_ka);
        let until = Some(self.now + HOLD_SECS);
        sealed_entry(&self.kid("key-2"), "x25519", &old, "retiring", until)
    }

    /// The keys the service signs with and is reached at.
    fn uses(&self) -> [String; 2] {
        assert!(self.fx.signs());
        let current = self.fx.identity.current();
        [current.signing_kid, current.ka_kid]
    }

    async fn restart(&mut self) {
        self.fx.restart().await;
        self.pull = booting(self.vta.clone());
        self.fx.identity.attach_key_pull(self.pull.clone());
        assert!(self.pull.may_listen(&self.fx.ctx(), self.now).await);
    }
}

/// How long the VTA has the old key-agreement key held.
const HOLD_SECS: u64 = 700_000;

/// The document lists the old keys first until they leave it. The service
/// takes the new ones into use when the VTA gives them for use, not when they
/// are published, and stays with them across a restart. The old key-agreement
/// key still decrypts; the old signing key is gone, and not as a revoked one.
#[tokio::test]
async fn the_new_keys_are_used_from_the_switch_on() {
    let mut c = Change::new().await;
    let old = [c.kid("key-0"), c.kid("key-2")];
    let new = [c.kid("sig-3"), c.kid("ka-3")];
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.publish(&[]).await;
    for restarted in [false, true] {
        if restarted {
            c.restart().await;
        }
        c.fx.reload().await;
        assert_eq!(c.uses(), old, "published only; restarted: {restarted}");
    }

    c.switch(3);
    assert!(c.hear(&c.notice("switch").await).await);
    c.tick(c.now).await;
    for restarted in [false, true] {
        if restarted {
            c.restart().await;
        }
        c.fx.reload().await;
        assert_eq!(c.uses(), new, "restarted: {restarted}");
        assert!(c.fx.decrypts(&old[1]).await, "restarted: {restarted}");
        assert!(c.fx.decrypts(&new[1]).await);
        assert_eq!(c.fx.identity.coverage_gaps(), Vec::<String>::new());
        assert!(!c.fx.remembered().await.contains(&public_of(&c.fx.signing)));
    }
    let held = c.fx.secret_store.snapshot();
    assert_eq!(held.signing_key, private_of(&c.signing));
    assert!(!held.operating_keys.iter().any(|k| k.kid == old[0]));
    // A service restored from a backup of this one uses the same keys.
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    let rows = state_rows(&ks).await.unwrap();
    let elsewhere = fjall_store().await;
    let there = elsewhere.keyspace(KS_IDENTITY).unwrap();
    restore_state_rows(&there, &rows).await.unwrap();
    let row = format!("key-pull:behind:{}", c.fx.did).into_bytes();
    let (here, there) = (
        ks.get::<Value>(row.clone()).await.unwrap(),
        there.get::<Value>(row).await.unwrap(),
    );
    assert!(here.is_some_and(|r| r.as_array().unwrap().len() == 2));
    assert!(there.is_some());
}

/// A release that leaves out the old key-agreement key, and does not say that
/// it retires, is incomplete: the service uses the new keys and keeps the old
/// ones, also after a restart, and does not say that it loaded the release.
#[tokio::test]
async fn a_key_agreement_key_left_out_is_kept_beside_the_new_one() {
    let mut c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.publish(&[]).await;
    c.fx.reload().await;
    let (t, said) = (c.now, c.vta.answers().len());
    let entries = vec![
        c.fx.entry("sig-3", &c.signing, "active"),
        c.fx.entry("ka-3", &c.ka, "active"),
    ];
    c.vta.releases(3, entries);
    assert!(c.hear(&c.notice("switch").await).await);
    c.tick(t).await;
    for restarted in [false, true] {
        if restarted {
            c.restart().await;
        }
        assert_eq!(c.uses(), [c.kid("sig-3"), c.kid("ka-3")]);
        assert!(c.fx.decrypts(&c.kid("key-2")).await);
        // As keys in use, not as replaced ones that a grace period ends.
        let held = c.fx.secret_store.snapshot();
        for old in ["key-0", "key-2"] {
            let old = c.kid(old);
            assert!(held.operating_keys.iter().any(|k| k.kid == old), "{old}");
        }
    }
    assert_eq!(c.vta.answers().len(), said);
    assert_eq!(lacked(&c).await, [c.kid("key-2")]);

    // Complete, it is loaded, and says so.
    c.switch(4);
    let fetches = c.vta.fetches();
    c.pull.fetch_soon();
    c.tick(t + 600).await;
    assert!(c.vta.fetches() > fetches);
    assert!(!c.fx.holds(&c.fx.signing));
    assert!(lacked(&c).await.is_empty());
}

/// A signing key left out counts as replaced only when the VTA's notice had the
/// service switch to another. Delivery alone does not say so.
#[tokio::test]
async fn a_signing_key_left_out_is_replaced_only_after_the_switch() {
    let c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.publish(&[]).await;
    c.fx.reload().await;
    c.switch(3);
    c.pull.fetch_soon();
    c.tick(c.now + 1).await;
    assert_eq!(lacked(&c).await, [c.kid("key-0")]);
    assert!(c.fx.holds(&c.fx.signing));

    assert!(c.hear(&c.notice("switch").await).await);
    let row = c.row().await.unwrap();
    // Not the new one, which is held too.
    assert_eq!(row["replaces"], json!([public_of(&c.fx.signing)]));
    c.tick(c.now + 2).await;
    assert!(lacked(&c).await.is_empty());
    assert!(!c.fx.holds(&c.fx.signing));

    // A repeated notice does not count the keys again. A retirement replaces
    // the keys it names until it is answered.
    let again = c.later("switch", &["sig-3", "ka-3"], &[], c.now + 3).await;
    c.hears(again).await;
    assert_eq!(c.row().await.unwrap()["replaces"], row["replaces"]);
    let (old, new) = (public_of(&c.fx.signing), public_of(&c.signing));
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    for (phase, settled, replaced) in [
        ("switch", true, true),
        ("retire", false, true),
        ("retire", true, false),
        ("deliver", false, false),
        ("revoke", false, false),
    ] {
        let mut row = row.clone();
        row["phase"] = json!(phase);
        row["settled"] = json!(settled);
        row["remove"] = json!([c.kid("key-0")]);
        let key = format!("key-pull:change:{}", c.fx.did).into_bytes();
        ks.insert(key, &row).await.unwrap();
        let switched = crate::server::key_change::switched(&c.fx.store, &c.fx.did).await;
        let switched = switched.unwrap();
        assert_eq!(
            switched.replaces(&c.kid("key-0"), &old),
            replaced,
            "{phase}"
        );
        assert!(!switched.replaces(&c.kid("sig-3"), &new), "{phase}");
    }
}

/// A switch replaces the signing keys held when it came, and a retirement those
/// it names. One got later, with no notice, is lacked by a release that leaves
/// it out, though the release gives the key of the last notice. So it is once
/// that change is finished.
#[tokio::test]
async fn a_finished_change_replaces_no_later_signing_key() {
    for retired in [false, true] {
        let c = Change::new().await;
        let t = c.now;
        assert!(c.hear(&c.notice("deliver").await).await);
        c.tick(t).await;
        c.publish(&[]).await;
        c.unpublish("key-2").await;
        c.fx.reload().await;
        c.switch(3);
        let new = ["sig-3", "ka-3"];
        c.hears(c.later("switch", &new, &[], t + 1).await).await;
        c.tick(t + 1).await;
        assert!(lacked(&c).await.is_empty(), "the switch replaces it");
        c.unpublish("key-0").await;
        c.fx.reload().await;
        if retired {
            let old = ["key-0", "key-2"];
            c.hears(c.later("retire", &new, &old, t + 2).await).await;
            c.tick(t + 2).await;
        }
        assert_eq!(c.row().await.unwrap()["settled"], true);

        let next = Secret::generate_ed25519(None, None);
        let swap = Swap {
            old: ("sig-3", c.signing.clone()),
            new: ("sig-4", next.clone()),
            others: vec![c.old_retiring(), c.fx.entry("ka-3", &c.ka, "active")],
        };
        swap.list(&c, &swap.new, None).await;
        c.vta.releases(4, swap.with(&c, &[&swap.old, &swap.new]));
        c.pull.fetch_soon();
        c.tick(t + 3).await;
        assert!(c.fx.holds(&next));
        assert!(lacked(&c).await.is_empty());

        c.vta.releases(5, swap.with(&c, &[&swap.old]));
        c.pull.fetch_soon();
        c.tick(t + 4).await;
        assert_eq!(lacked(&c).await, [c.kid("sig-4")], "retired: {retired}");
        assert!(c.fx.holds(&next), "retired: {retired}");
        let version = stored_bundle_version(&c.fx.store, &c.fx.did).await;
        assert_eq!(version.unwrap(), Some(4));
    }
}

/// An incomplete release changes the state of no key: one that the document
/// lists no more stays in the secret store as it was, until a complete one.
#[tokio::test]
async fn an_incomplete_release_leaves_a_key_the_document_dropped() {
    let c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    c.publish(&[]).await;
    c.unpublish("key-0").await;
    let entries = vec![
        c.fx.entry("sig-3", &c.signing, "active"),
        c.fx.entry("ka-3", &c.ka, "active"),
    ];
    c.vta.releases(3, entries);
    c.pull.fetch_soon();
    c.tick(c.now + 1).await;
    assert_eq!(lacked(&c).await, [c.kid("key-2")]);
    assert!(c.fx.holds(&c.fx.signing));

    c.switch(4);
    c.pull.fetch_soon();
    c.tick(c.now + 600).await;
    assert!(lacked(&c).await.is_empty());
    assert!(!c.fx.holds(&c.fx.signing));
}

/// The ids of the keys the last release lacked.
async fn lacked(c: &Change) -> Vec<String> {
    let keys = keys_the_release_lacks(&c.fx.store, &c.fx.did).await;
    keys.unwrap().into_iter().map(|m| m.kid).collect()
}

/// A replacement for a revoked key is installed though the release lacks
/// another key, which stays.
#[tokio::test]
async fn a_replacement_is_installed_from_an_incomplete_release() {
    let c = Change::new().await;
    let (swap, t) = (Swap::of(&c, "Ed25519").await, c.now);
    c.hears(c.later("revoke", &[], &["key-0"], t).await).await;
    assert!(!c.fx.signs());
    swap.list(&c, &swap.new, Some("key-0")).await;
    c.vta
        .releases(3, vec![c.fx.entry("sig-3", &c.signing, "active")]);
    c.tick(t + 1).await;
    assert!(swap.uses(&c.fx, "sig-3"));
    assert!(c.fx.decrypts(&c.kid("key-2")).await);
    assert!(!c.fx.holds(&c.fx.signing), "a revoked key is never kept");
    assert_eq!(lacked(&c).await, [c.kid("key-2")]);
    assert!(c.vta.answers().is_empty());

    // It asks again, without a limit, until it gets all.
    let mut at = t + 1;
    for _ in 0..5 {
        at += 100_000;
        let fetches = c.vta.fetches();
        c.tick(at).await;
        assert!(c.vta.fetches() > fetches);
        assert!(c.fx.decrypts(&c.kid("key-2")).await);
    }
    c.vta.releases(4, swap.with(&c, &[&swap.new]));
    c.tick(at + 100_000).await;
    assert!(lacked(&c).await.is_empty());
}

/// Only the operator's word withdraws a key that a release lacks and the
/// document lists. It holds for that key and until a release settles it.
#[tokio::test]
async fn the_operator_confirms_that_a_lacking_key_is_withdrawn() {
    let c = Change::new().await;
    let (t, public) = (c.now, public_of(&c.fx.new_ka));
    let confirm = async |public: &str| confirm_withdrawn(&c.fx.store, &c.fx.did, public).await;
    let sole = vec![c.fx.entry("key-0", &c.fx.signing, "active")];
    assert!(confirm(&public).await.is_err(), "no release lacks it");
    c.vta.releases(3, sole.clone());
    c.pull.fetch_soon();
    c.tick(t).await;
    assert_eq!(lacked(&c).await, [c.kid("key-2")]);
    assert!(confirm(&public_of(&c.fx.signing)).await.is_err());

    // Confirmed, and then the VTA gives it again: the word is void.
    assert_eq!(confirm(&public).await.unwrap(), c.kid("key-2"));
    c.vta.releases(4, active(&c.fx));
    c.pull.fetch_soon();
    c.tick(t + 1).await;
    c.vta.releases(5, sole);
    c.pull.fetch_soon();
    c.tick(t + 2).await;
    assert!(c.fx.decrypts(&c.kid("key-2")).await);
    assert_eq!(lacked(&c).await, [c.kid("key-2")]);

    confirm(&public).await.unwrap();
    assert!(c.fx.holds(&c.fx.new_ka), "at the next fetch");
    c.pull.fetch_soon();
    c.tick(t + 3).await;
    assert!(!c.fx.holds(&c.fx.new_ka));
    assert!(!c.fx.decrypts(&c.kid("key-2")).await);
    assert!(c.fx.remembered().await.contains(&public));
    assert!(lacked(&c).await.is_empty());
    let version = stored_bundle_version(&c.fx.store, &c.fx.did).await;
    assert_eq!(version.unwrap(), Some(5));

    // The VTA gives it again: refused until the operator takes his word back.
    let fetch = async |at| {
        c.pull.fetch_soon();
        c.pull.tick_at(&c.fx.ctx(), at).await
    };
    c.vta.releases(6, active(&c.fx));
    let outcome = fetch(t + 4).await;
    assert!(
        matches!(&outcome, PullOutcome::Refused { reason } if reason.contains("--undo")),
        "{outcome:?}"
    );
    let undo = async |key: &str| undo_confirmation(&c.fx.store, &c.fx.did, None, key).await;
    assert!(undo(&public_of(&c.fx.signing)).await.is_err());
    assert_eq!(undo(&public).await.unwrap(), c.kid("key-2"));
    assert!(undo(&public).await.is_err(), "once");
    c.tick(t + 1000).await;
    assert!(c.fx.decrypts(&c.kid("key-2")).await);
}

/// Taking back a confirmation that no fetch carried out leaves the key as it
/// is. One the VTA revokes by a notice of its own is never taken back.
#[tokio::test]
async fn a_confirmation_is_taken_back_unless_the_key_is_revoked() {
    let c = Change::new().await;
    let (t, public) = (c.now, public_of(&c.fx.new_ka));
    let sole = vec![c.fx.entry("key-0", &c.fx.signing, "active")];
    c.vta.releases(3, sole);
    for (at, undone) in [(1, true), (2, false)] {
        c.pull.fetch_soon();
        c.tick(t + at).await;
        confirm_withdrawn(&c.fx.store, &c.fx.did, &public)
            .await
            .unwrap();
        if undone {
            let kid = undo_confirmation(&c.fx.store, &c.fx.did, None, &public).await;
            assert_eq!(kid.unwrap(), c.kid("key-2"));
        }
    }
    assert!(c.fx.holds(&c.fx.new_ka));
    c.pull.fetch_soon();
    c.tick(t + 3).await;
    assert!(!c.fx.holds(&c.fx.new_ka));

    // Its id is all that is known of it by then.
    c.unpublish("key-2").await;
    c.hears(c.later("revoke", &[], &["key-2"], t + 4).await)
        .await;
    let undone = undo_confirmation(&c.fx.store, &c.fx.did, None, &public).await;
    assert!(undone.is_err());
    assert!(c.fx.remembered().await.contains(&public));
}

/// Only the operator's own word is taken back: once the key is revoked on any
/// other ground, or was before, it stays refused.
#[tokio::test]
async fn a_confirmation_is_not_taken_back_once_there_is_another_ground() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Ground {
        None,
        Before,
        Document,
        Withdrawal,
        Halt,
        Suspended,
    }
    use Ground::*;
    for ground in [None, Before, Document, Withdrawal, Halt, Suspended] {
        let c = Change::new().await;
        let (t, public, did) = (c.now, public_of(&c.fx.new_ka), c.fx.did.as_str());
        let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
        let sole = vec![c.fx.entry("key-0", &c.fx.signing, "active")];
        c.vta.releases(3, sole);
        c.pull.fetch_soon();
        c.tick(t).await;
        confirm_withdrawn(&c.fx.store, did, &public).await.unwrap();
        if ground == Before {
            let seen = RevokedSet::from_keys([&public]);
            revocation::remember(&ks, &seen).await.unwrap();
        }
        c.pull.fetch_soon();
        c.tick(t + 1).await;
        assert!(!c.fx.holds(&c.fx.new_ka), "{ground:?}");

        // The document as it is again later: it lists the key no more.
        let document = json!({ "id": did });
        let revokes = json!({ "id": did, "verificationMethod": [{
            "id": c.kid("key-2"), "type": "Multikey", "controller": did,
            "publicKeyMultibase": public, "revoked": "2026-01-01T00:00:00Z",
        }]});
        match ground {
            None | Before => {}
            Document => {
                let stated = RevokedSet::in_document(Some(did), Some(&revokes));
                assert_eq!(stated.keys(), std::slice::from_ref(&public));
                let secrets = &c.fx.secret_store;
                identity::enforce_revocations(&c.fx.identity, &c.fx.store, secrets, &stated)
                    .await
                    .unwrap();
            }
            Withdrawal | Halt => {
                let destroy = ground == Withdrawal;
                c.pull.stop(&c.fx.identity, destroy, "test".into()).await;
                c.pull.persist_withdrawal(&c.fx.ctx(), t + 2).await;
            }
            Suspended => {
                let stated = RevokedSet::in_document(Some("did:web:example.com"), Some(&revokes));
                revocation::remember(&ks, &stated).await.unwrap();
            }
        }
        let undone = undo_confirmation(&c.fx.store, did, Some(&document), &public).await;
        assert_eq!(undone.is_ok(), ground == None, "{ground:?}: {undone:?}");
        let refused = c.fx.remembered().await.contains(&public);
        assert_eq!(refused, ground != None, "{ground:?}");
    }
}

/// While the document cannot be read, a release older than the one installed
/// says nothing about the keys held.
#[tokio::test]
async fn an_older_release_records_no_missing_key_without_a_document() {
    let c = Change::new().await;
    c.vta.releases(3, active(&c.fx));
    c.pull.fetch_soon();
    c.tick(c.now).await;
    let sole = vec![c.fx.entry("key-0", &c.fx.signing, "active")];
    for (version, missing) in [(2, vec![]), (3, vec![c.kid("key-2")])] {
        let release = release(&c.fx.did, version, sole.clone()).await;
        let _ = without_document(&c.fx.ctx(), &release, "unreadable").await;
        assert_eq!(lacked(&c).await, missing, "bundleVersion {version}");
    }
    assert!(c.fx.holds(&c.fx.new_ka));
}

/// The test for an incomplete release: a key is the same by id and public key,
/// one never held is not asked for, one held only to decrypt counts when the
/// release would withdraw it, and without a document each held one counts.
#[tokio::test]
async fn which_keys_make_a_release_incomplete() {
    let c = Change::new().await;
    let did = c.fx.did.clone();
    let key = |fragment: &str, secret: &Secret, slot: bool, active: bool| HeldKey {
        key: OperatingKey {
            kid: format!("{did}#{fragment}"),
            role: OperatingKeyRole::Messaging,
            key_type: vta_sdk::keys::KeyType::X25519,
            private: private_of(secret),
        },
        public: public_of(secret),
        slot,
        active,
    };
    let method = |fragment: &str, secret: &Secret| {
        json!({ "id": format!("#{fragment}"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": public_of(secret) })
    };
    let (one, two) = (&c.fx.new_ka, &c.ka);
    let document = json!({ "id": did, "keyAgreement": [method("one", one), method("two", two)] });
    let carried = |fragment: &str, secret: &Secret| ReleasedEntry {
        key: key(fragment, secret, false, true).key,
        public: public_of(secret),
        state: ReleasedKeyState::Staged,
    };
    let none = RevokedSet::default();
    let is_one = RevokedSet::from_keys([public_of(one)]);
    let lacks = |held: HeldKey, document: Option<&Value>, entries: &[ReleasedEntry]| {
        !missing_keys(&did, &[held], document, entries, &none, &none, &none).is_empty()
    };
    let doc = Some(&document);
    // `two` is listed and not held: never asked for.
    assert!(lacks(key("one", one, false, true), doc, &[]));
    assert!(!lacks(
        key("one", one, false, true),
        doc,
        &[carried("one", one)]
    ));
    assert!(lacks(
        key("one", one, false, true),
        doc,
        &[carried("two", one)]
    ));
    assert!(lacks(
        key("one", one, false, true),
        doc,
        &[carried("one", two)]
    ));
    assert!(
        !lacks(key("two", one, false, true), doc, &[]),
        "listed as another"
    );
    assert!(
        lacks(key("old", one, true, true), doc, &[]),
        "a slot has no id"
    );
    assert!(!lacks(key("gone", &c.signing, false, true), doc, &[]));
    assert!(lacks(key("gone", &c.signing, false, true), None, &[]));
    assert!(!lacks(key("one", one, false, false), doc, &[]));
    let retiring = || [key("one", one, false, false)];
    let missing = |revoked: &RevokedSet, replaced: &RevokedSet| {
        missing_keys(&did, &retiring(), doc, &[], revoked, replaced, &is_one).len()
    };
    assert_eq!(missing(&none, &none), 1, "it would be withdrawn");
    assert_eq!(missing(&is_one, &none), 0);
    assert_eq!(missing(&none, &is_one), 0);
}

/// The later phases of a change.
impl Change {
    /// A notice of `phase`, issued at `at`, about `new` and `old`.
    async fn later(&self, phase: &str, new: &[&str], old: &[&str], at: u64) -> Value {
        let kids = |of: &[&str]| json!(of.iter().map(|k| self.kid(k)).collect::<Vec<_>>());
        let mut body = self.body(phase);
        body["issuedAt"] = json!(crate::server::time::rfc3339_at(at));
        let payload = &mut body["payload"];
        payload["add"] = kids(new);
        match phase {
            "deliver" => {
                let challenge =
                    |k: &&str| json!({ "keyId": self.kid(k), "nonce": possession::fresh_nonce() });
                payload["challenges"] = new.iter().map(challenge).collect();
            }
            "switch" => payload["switch"] = kids(new),
            "retire" => {
                payload["switch"] = kids(new);
                payload["retire"] = kids(old);
                let until = self.now + 2 * HOLD_SECS;
                payload["holdUntil"] = json!(crate::server::time::rfc3339_at(until));
            }
            "revoke" => {
                payload["changeId"] = json!("urn:revocation");
                payload["revoke"] = kids(old);
            }
            _ => unreachable!(),
        }
        requested_by(&vta_secret(), body).await
    }

    async fn hears(&self, notice: Value) {
        let at = notice["issuedAt"].as_str().unwrap();
        let at = crate::server::time::parse_epoch_secs(at).unwrap();
        assert!(self.pull.hear(&self.fx.ctx(), notice, at).await);
    }

    /// The phase of each answer, and the bundle of the last one is the one the
    /// VTA gives now.
    async fn said(&self) -> Vec<String> {
        let answers = self.vta.answers();
        let (version, entries) = self.vta.bundle.lock().unwrap().clone();
        let bundle = release(&self.fx.did, version, entries).await;
        if let Some(last) = answers.last() {
            assert_eq!(last["bundleDigest"], bundle.bundle_digest());
        }
        let phase = |a: &Value| a["phase"].as_str().unwrap().to_string();
        answers.iter().map(phase).collect()
    }

    /// The document no longer lists `fragment`.
    async fn unpublish(&self, fragment: &str) {
        let kid = self.kid(fragment);
        self.fx
            .publish(|doc, _| {
                for list in [
                    "verificationMethod",
                    "authentication",
                    "assertionMethod",
                    "keyAgreement",
                ] {
                    if let Some(list) = doc[list].as_array_mut() {
                        list.retain(|e| *e != json!(kid) && e["id"] != json!(kid));
                    }
                }
            })
            .await;
    }
}

/// A change of the signing key is answered from end to end: each step once it
/// is done, and with no administrator.
#[tokio::test]
async fn a_change_of_the_signing_key_is_answered_to_its_end() {
    let c = Change::new().await;
    let (t, ka) = (c.now, || c.fx.entry("key-2", &c.fx.new_ka, "active"));
    let staged = c.fx.entry("sig-3", &c.signing, "staged");
    let old = c.fx.entry("key-0", &c.fx.signing, "active");
    c.vta.releases(2, vec![old, ka(), staged]);
    c.hears(c.later("deliver", &["sig-3"], &[], t).await).await;
    c.tick(t).await;
    assert_eq!(c.said().await, ["loaded"]);
    c.publish(&["sig-3"]).await;
    c.fx.reload().await;

    // Before the VTA gives the key for use, the service does not use it and
    // does not say so.
    c.hears(c.later("switch", &["sig-3"], &[], t + 1).await)
        .await;
    c.tick(t + 1).await;
    assert_eq!(c.vta.answers().len(), 1);
    assert_eq!(c.uses()[0], c.kid("key-0"));

    c.vta
        .releases(3, vec![ka(), c.fx.entry("sig-3", &c.signing, "active")]);
    c.hears(c.later("switch", &["sig-3"], &[], t + 2).await)
        .await;
    // Fetched, and not taken up yet.
    c.pull.tick_at(&c.fx.ctx(), t + 2).await;
    let follow = c.pull.follow_change(&c.fx.ctx(), t + 2).await;
    assert_eq!(follow, Follow::Reload);
    assert_eq!(c.vta.answers().len(), 1);
    c.fx.reload().await;
    c.tick(t + 2).await;
    assert_eq!(c.said().await, ["loaded", "switched"]);
    assert!(c.vta.answers()[1].get("proofs").is_none());
    assert_eq!(c.uses(), [c.kid("sig-3"), c.kid("key-2")]);

    c.unpublish("key-0").await;
    c.fx.reload().await;
    c.hears(c.later("retire", &["sig-3"], &["key-0"], t + 3).await)
        .await;
    c.tick(t + 3).await;
    assert_eq!(c.said().await, ["loaded", "switched", "retired"]);
    assert!(!c.fx.holds(&c.fx.signing), "destroyed, every copy");
    c.tick(t + 4000).await;
    assert_eq!(c.vta.answers().len(), 3, "said once");
    // An earlier phase that comes again changes nothing.
    let late = c.later("switch", &["sig-3"], &[], t + 5).await;
    assert!(!c.pull.hear(&c.fx.ctx(), late, t + 5).await);
}

/// A service that was down for the switch takes up the new keys when the
/// document drops the old ones, and still holds the old signing key beside the
/// old key-agreement key. It is destroyed when the VTA retires it.
#[tokio::test]
async fn an_old_signing_key_still_held_is_destroyed_when_it_is_retired() {
    let c = Change::new().await;
    let t = c.now;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(t).await;
    c.publish(&[]).await;
    c.unpublish("key-0").await;
    c.unpublish("key-2").await;
    c.fx.reload().await;
    let (new, old) = (["sig-3", "ka-3"], ["key-0", "key-2"]);
    assert_eq!(c.uses(), new.map(|k| c.kid(k)));

    let entries = [("sig-3", &c.signing), ("ka-3", &c.ka)];
    let entries = entries.map(|(kid, key)| c.fx.entry(kid, key, "active"));
    c.vta.releases(3, entries.to_vec());
    c.hears(c.later("retire", &new, &old, t + 1).await).await;
    let before = c.fx.secret_store.snapshot();
    c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    assert!(!c.fx.holds(&c.fx.signing), "the release leaves it out");
    // Put back by another writer.
    c.fx.secret_store.set(&before).await.unwrap();
    c.pull.follow_change(&c.fx.ctx(), t + 1).await;
    assert!(!c.fx.holds(&c.fx.signing));
    assert!(c.fx.decrypts(&c.kid("key-2")).await);
    assert_eq!(c.said().await, ["loaded", "retired"]);
}

/// The messaging client sends with the first key-agreement key of the document
/// it holds. So the service says that it switched only when that is the new
/// one, though it is reached at the new one already.
#[tokio::test]
async fn a_new_key_agreement_key_counts_as_used_once_it_is_sent_with() {
    for new_first in [false, true] {
        let c = Change::new().await;
        assert!(c.hear(&c.notice("deliver").await).await);
        c.tick(c.now).await;
        c.publish(&[]).await;
        if new_first {
            c.fx.publish(|doc, _| doc["keyAgreement"].as_array_mut().unwrap().reverse())
                .await;
        }
        c.fx.reload().await;
        c.switch(3);
        let new = ["sig-3", "ka-3"];
        c.hears(c.later("switch", &new, &[], c.now).await).await;
        c.tick(c.now).await;
        c.tick(c.now + 3600).await;
        assert_eq!(c.uses(), new.map(|k| c.kid(k)));
        assert_eq!(c.vta.answers().len(), 1 + usize::from(new_first));
        assert_eq!(c.row().await.unwrap()["settled"], true);
    }
}

/// A key-agreement key the document no longer lists is held to decrypt until
/// the latest end the VTA gave, here the notice's, and the service says so. As
/// long as the document lists it, it says nothing.
#[tokio::test]
async fn a_retired_key_agreement_key_is_held_until_the_latest_end() {
    let mut c = Change::new().await;
    let t = c.now;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(t).await;
    c.publish(&[]).await;
    c.fx.reload().await;
    c.switch(3);
    let (new, old) = (["sig-3", "ka-3"], ["key-0", "key-2"]);
    c.hears(c.later("retire", &new, &old, t + 1).await).await;
    c.tick(t + 1).await;
    assert_eq!(c.vta.answers().len(), 1, "the document lists it");

    c.unpublish("key-0").await;
    c.unpublish("key-2").await;
    c.hears(c.later("retire", &new, &old, t + 2).await).await;
    c.tick(t + 2).await;
    assert_eq!(c.said().await, ["loaded", "retired"]);
    let held = c.fx.secret_store.snapshot();
    let ends = |held: &ServerSecrets| -> Vec<Option<u64>> {
        let of = |r: &&crate::server::secret_store::RetiredKeys| r.ka_kid == c.kid("key-2");
        held.retired
            .iter()
            .filter(of)
            .map(|r| r.expires_at)
            .collect()
    };
    let ends = ends(&held);
    assert!(!ends.is_empty());
    assert!(ends.iter().all(|end| *end == Some(t + 2 * HOLD_SECS)));
    assert!(!c.fx.holds(&c.fx.signing));
    c.restart().await;
    assert!(c.fx.decrypts(&c.kid("key-2")).await);
    assert_eq!(c.uses(), new.map(|k| c.kid(k)));
}

/// A verified revocation destroys the keys it names when it is heard, before
/// anything is fetched, and is answered with a bundle that has none of them.
#[tokio::test]
async fn a_revoked_key_is_destroyed_when_the_notice_is_heard() {
    let c = Change::new().await;
    let t = c.now;
    let public = public_of(&c.fx.new_ka);
    let (fetches, loaded) = (c.vta.fetches(), c.fx.decrypts(&c.kid("key-2")).await);
    assert!(loaded);
    // Somebody else's changes nothing.
    let mut forged = c.later("revoke", &["ka-3"], &["key-2"], t).await;
    forged["payload"]["revoke"] = json!([c.kid("key-0")]);
    assert!(!c.hear(&forged).await);
    assert!(c.fx.signs());

    c.hears(c.later("revoke", &["ka-3"], &["key-2"], t).await)
        .await;
    assert_eq!(c.vta.fetches(), fetches);
    assert!(!c.fx.decrypts(&c.kid("key-2")).await);
    assert!(!c.fx.holds(&c.fx.new_ka));
    assert!(c.fx.remembered().await.contains(&public));
    assert!(c.vta.answers().is_empty());

    // The VTA replaces it, in the document too.
    let (new, next) = (public_of(&c.ka), c.kid("ka-3"));
    c.fx.publish(|doc, _| {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"].as_str().is_some_and(|id| id.ends_with("#key-2")) {
                vm["id"] = json!(next);
                vm["publicKeyMultibase"] = json!(new);
            }
        }
        doc["keyAgreement"] = json!([next]);
    })
    .await;
    let signing = c.fx.entry("key-0", &c.fx.signing, "active");
    c.vta
        .releases(3, vec![signing, c.fx.entry("ka-3", &c.ka, "active")]);
    c.tick(t + 1).await;
    assert_eq!(c.said().await, ["revoked"]);
    assert_eq!(c.uses(), [c.kid("key-0"), next]);
}

/// Every node destroys a revoked key, though one of them hears the notice; one
/// that failed to tries again.
#[tokio::test]
async fn every_node_destroys_a_revoked_key() {
    let c = on_a_shared_store().await;
    let other = Node::beside(&c).await;
    assert!(other.fx.holds(&c.fx.new_ka));
    c.fx.secret_store.failing_sets.store(1, Ordering::SeqCst);
    c.hears(c.later("revoke", &[], &["key-2"], c.now).await)
        .await;
    assert!(!c.fx.decrypts(&c.kid("key-2")).await);
    assert!(c.fx.holds(&c.fx.new_ka), "the write failed");
    other.follow(c.now).await;
    c.pull.follow_change(&c.fx.ctx(), c.now).await;
    for fx in [&c.fx, &other.fx] {
        assert!(!fx.holds(&c.fx.new_ka));
        assert!(!fx.decrypts(&c.kid("key-2")).await);
    }
}

/// A revocation that comes after a newer notice still destroys its keys, and
/// the newer change goes on.
#[tokio::test]
async fn a_late_revocation_is_acted_on_beside_a_newer_change() {
    let c = Change::new().await;
    assert!(c.hear(&c.notice("deliver").await).await);
    c.tick(c.now).await;
    let followed = c.row().await;
    c.hears(c.later("revoke", &[], &["ka-3"], c.now - 60).await)
        .await;
    assert!(!c.fx.holds(&c.ka));
    assert_eq!(c.row().await, followed);
}

/// One key of the service and the key that takes its place.
struct Swap {
    old: (&'static str, Secret),
    new: (&'static str, Secret),
    /// The release as it is with the old key, without that key.
    others: Vec<Value>,
}

const KINDS: [&str; 3] = ["key agreement", "Ed25519", "ML-DSA-65"];

impl Swap {
    /// A key of `kind` that the service runs on.
    async fn of(c: &Change, kind: &str) -> Self {
        let mut others = active(&c.fx);
        let (old, new) = match kind {
            "key agreement" => (("key-2", c.fx.new_ka.clone()), ("ka-3", c.ka.clone())),
            "Ed25519" => (
                ("key-0", c.fx.signing.clone()),
                ("sig-3", c.signing.clone()),
            ),
            _ => {
                let key = || Secret::generate_ml_dsa_65(None, None);
                (("pq-1", key()), ("pq-2", key()))
            }
        };
        let kid = c.kid(old.0);
        others.retain(|e| e["keyId"] != json!(kid));
        let swap = Self { old, new, others };
        if kind == "ML-DSA-65" {
            swap.list(c, &swap.old, None).await;
            c.vta.releases(2, swap.with(c, &[&swap.old]));
            c.pull.fetch_soon();
            c.pull.tick_at(&c.fx.ctx(), c.now).await;
            c.fx.reload().await;
        } else {
            c.vta.releases(2, swap.with(c, &[&swap.old]));
        }
        assert!(swap.uses(&c.fx, swap.old.0), "{kind}");
        assert!(c.fx.holds(&swap.old.1), "{kind}");
        swap
    }

    fn with(&self, c: &Change, keys: &[&(&str, Secret)]) -> Vec<Value> {
        let mut all = self.others.clone();
        all.extend(keys.iter().map(|(kid, key)| c.fx.entry(kid, key, "active")));
        all
    }

    /// The document lists `key` first of its kind, and `gone` no more.
    async fn list(&self, c: &Change, key: &(&str, Secret), gone: Option<&str>) {
        use affinidi_tdk::secrets_resolver::secrets::KeyType;
        if let Some(gone) = gone {
            c.unpublish(gone).await;
        }
        // The Ed25519 key signs, so it is the first to authenticate with.
        let (list, at) = match key.1.get_key_type() {
            KeyType::X25519 => ("keyAgreement", 0),
            KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87 => ("authentication", 1),
            _ => ("authentication", 0),
        };
        let (kid, public) = (c.kid(key.0), public_of(&key.1));
        c.fx.publish(|doc, did| {
            let method = json!({ "id": kid, "type": "Multikey", "controller": did,
                                 "publicKeyMultibase": public });
            doc["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(method);
            doc[list].as_array_mut().unwrap().insert(at, json!(kid));
        })
        .await;
    }

    /// Whether the service at `fx` signs with the key `fragment`, or is reached
    /// at it.
    fn uses(&self, fx: &Rotation, fragment: &str) -> bool {
        let kid = format!("{}#{fragment}", fx.did);
        let current = fx.identity.current();
        fx.signs()
            && (current.ka_kid == kid
                || current.signing_kid == kid
                || matches!(
                    fx.identity.post_quantum_signing_key(),
                    identity::PostQuantumSigningKey::Held(key) if key.id == kid
                ))
    }
}

/// A revocation goes on until its answer is recorded, and meanwhile the key
/// that takes the revoked one's place arrives. That one stays, also where a node
/// has not loaded it yet: its reload failed, or another node that shares the
/// secret store fetched it. Every kind of key.
#[tokio::test]
async fn the_key_that_replaces_a_revoked_one_stays() {
    for kind in KINDS {
        tokio::join!(
            a_replacement_stays(kind, 1, false),
            a_replacement_stays(kind, 1, true),
            a_replacement_stays(kind, 2, false),
            a_replacement_stays(kind, 2, true),
        );
    }
}

/// On `nodes` nodes; `stored`: the replacement comes before the notice.
async fn a_replacement_stays(kind: &str, nodes: usize, stored: bool) {
    let c = match nodes {
        1 => Change::new().await,
        _ => on_a_shared_store().await,
    };
    let why = format!("{kind}, {nodes} node(s), stored before: {stored}");
    let (swap, t) = (Swap::of(&c, kind).await, c.now);
    let mut other = Node::beside(&c).await;
    other.fx.secret_store = c.fx.secret_store.clone();
    let other = (nodes == 2).then_some(other);

    let old_public = public_of(&swap.old.1);
    let install = async |at| {
        let outcome = c.pull.tick_at(&c.fx.ctx(), at).await;
        let installed = matches!(outcome, PullOutcome::Installed { .. });
        assert!(installed, "{why}: {outcome:?}");
    };
    // The release with the next key comes before or after the notice.
    if stored {
        swap.list(&c, &swap.new, Some(swap.old.0)).await;
        c.vta.releases(3, swap.with(&c, &[&swap.new]));
        c.pull.fetch_soon();
        install(t).await;
    }
    c.hears(c.later("revoke", &[], &[swap.old.0], t).await)
        .await;
    assert!(!c.fx.holds(&swap.old.1), "{why}");
    if !stored {
        swap.list(&c, &swap.new, Some(swap.old.0)).await;
        c.vta.releases(3, swap.with(&c, &[&swap.new]));
        install(t + 1).await;
    }

    // Nobody has loaded it yet.
    for look in 1..4 {
        if let Some(other) = &other {
            other.follow(t + look).await;
        }
        c.pull.follow_change(&c.fx.ctx(), t + look).await;
        assert!(c.fx.holds(&swap.new.1), "{why}, look {look}");
    }
    let remembered = c.fx.remembered().await;
    assert!(remembered.contains(&old_public), "{why}");
    assert!(!remembered.contains(&public_of(&swap.new.1)), "{why}");

    for at in (t + 60..t + 400).step_by(60) {
        for fx in other.iter().map(|o| &o.fx).chain([&c.fx]) {
            fx.reload().await;
        }
        if let Some(other) = &other {
            other.tick(at).await;
            assert!(swap.uses(&other.fx, swap.new.0), "{why}");
        }
        c.tick(at).await;
        assert!(swap.uses(&c.fx, swap.new.0), "{why}");
    }
    assert_eq!(c.said().await, ["revoked"], "{why}");
}

/// What a revocation destroys is settled when it is first acted on. A key
/// that later comes under the same id is another key and stays, also after a
/// restart.
#[tokio::test]
async fn a_new_key_under_a_revoked_id_stays() {
    let mut c = Change::new().await;
    let t = c.now;
    c.hears(c.later("revoke", &[], &["key-2"], t).await).await;
    c.fx.replace_key_agreement_in_place(&c.ka).await;
    let signing = c.fx.entry("key-0", &c.fx.signing, "active");
    let entries = vec![signing, c.fx.entry("key-2", &c.ka, "active")];
    c.vta.releases(3, entries);
    for restarted in [false, true] {
        if restarted {
            c.restart().await;
        }
        for at in [t + 1, t + 60] {
            c.tick(at).await;
        }
        assert!(c.fx.holds(&c.ka), "restarted: {restarted}");
        assert!(c.fx.decrypts(&c.kid("key-2")).await);
        assert!(!c.fx.holds(&c.fx.new_ka));
    }
    assert!(c.vta.answers().is_empty(), "the VTA still gives the id");
}

/// A revoked key that is only in a slot of the secret store, which says no id,
/// and that the service has not loaded, is known from the document once that
/// lists it, and destroyed. It stays known.
#[tokio::test]
async fn a_revoked_key_that_is_stored_and_not_loaded_is_destroyed() {
    for listed in [true, false] {
        let c = Change::new().await;
        let (swap, t) = (Swap::of(&c, "Ed25519").await, c.now);
        swap.list(&c, &swap.new, Some("key-0")).await;
        let mut secrets = c.fx.secret_store.snapshot();
        secrets.signing_key = private_of(&c.signing);
        c.fx.secret_store.set(&secrets).await.unwrap();
        if !listed {
            c.unpublish("sig-3").await;
        }
        c.hears(c.later("revoke", &[], &["sig-3"], t).await).await;
        assert_eq!(c.fx.holds(&c.signing), !listed);
        if !listed {
            swap.list(&c, &swap.new, None).await;
            c.pull.follow_change(&c.fx.ctx(), t).await;
        }
        let public = public_of(&c.signing);
        assert!(!c.fx.holds(&c.signing), "listed: {listed}");
        assert!(c.fx.remembered().await.contains(&public));
        let row = c.row().await;
        assert_eq!(row.unwrap()["revoked"], json!({ c.kid("sig-3"): [public] }));
    }
}

/// A revoked key that is only in a slot and that the service has not loaded: the
/// document names it in `verificationMethod` alone, and it is destroyed at the
/// notice; or the document does not name it, and `revoked` is not said while it
/// is held, also after the next install filed it as an old key.
#[tokio::test]
async fn revoked_is_not_said_while_a_key_without_a_name_is_held() {
    for listed in [true, false] {
        let c = Change::new().await;
        let (swap, t) = (Swap::of(&c, "key agreement").await, c.now);
        let stray = Secret::generate_x25519(None, None).unwrap();
        let mut secrets = c.fx.secret_store.snapshot();
        secrets.key_agreement_key = private_of(&stray);
        secrets.operating_keys = Default::default();
        secrets.retired.clear();
        c.fx.secret_store.set(&secrets).await.unwrap();
        if listed {
            let (kid, public) = (c.kid("stray"), public_of(&stray));
            c.fx.publish(|doc, did| {
                doc["verificationMethod"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                    "id": kid, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": public }));
            })
            .await;
        }
        c.hears(c.later("revoke", &[], &["stray"], t).await).await;
        assert_eq!(c.fx.holds(&stray), !listed);

        swap.list(&c, &swap.new, Some("key-2")).await;
        c.vta.releases(3, swap.with(&c, &[&swap.new]));
        c.tick(t + 1).await;
        c.fx.reload().await;
        for at in [t + 600, t + 7200] {
            c.tick(at).await;
        }
        assert!(swap.uses(&c.fx, "ka-3"), "listed: {listed}");
        if listed {
            assert_eq!(c.said().await, ["revoked"]);
            continue;
        }
        assert!(c.fx.holds(&stray));
        assert!(c.vta.answers().is_empty(), "it is still held");

        // The operator deletes it, as `identity-retire-now` does.
        let mut secrets = c.fx.secret_store.snapshot();
        secrets.retired.clear();
        c.fx.secret_store.set(&secrets).await.unwrap();
        c.tick(t + 86_000).await;
        assert!(!c.fx.holds(&stray));
        assert_eq!(c.said().await, ["revoked"]);
    }
}

/// A revoked key that comes back into the secret store, from another writer or
/// a backup, is destroyed again before `revoked` is said.
#[tokio::test]
async fn a_revoked_key_that_comes_back_is_destroyed_again() {
    let c = Change::new().await;
    let (swap, t) = (Swap::of(&c, "ML-DSA-65").await, c.now);
    let mut old = c.fx.secret_store.snapshot().operating_keys.clone();
    old.retain(|k| k.kid == c.kid("pq-1"));
    assert_eq!(old.len(), 1);
    c.hears(c.later("revoke", &[], &["pq-1"], t).await).await;
    swap.list(&c, &swap.new, Some("pq-1")).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    c.fx.reload().await;

    let mut secrets = c.fx.secret_store.snapshot();
    old.iter()
        .for_each(|k| secrets.operating_keys.push(k.clone()));
    c.fx.secret_store.set(&secrets).await.unwrap();
    c.pull.follow_change(&c.fx.ctx(), t + 1).await;
    assert!(c.vta.answers().is_empty());
    c.pull.follow_change(&c.fx.ctx(), t + 600).await;
    assert!(!c.fx.holds(&swap.old.1));
    assert_eq!(c.said().await, ["revoked"]);
}

/// `retired` is said once the old key is out of use in the running process,
/// not only out of the secret store. Every kind of key.
#[tokio::test]
async fn a_key_still_in_use_is_not_said_to_be_retired() {
    // The notice need not name the key that takes its place.
    for (kind, named) in KINDS.into_iter().flat_map(|k| [(k, true), (k, false)]) {
        let c = Change::new().await;
        let (swap, t) = (Swap::of(&c, kind).await, c.now);
        swap.list(&c, &swap.new, Some(swap.old.0)).await;
        c.vta.releases(3, swap.with(&c, &[&swap.new]));
        let new: &[&str] = if named { &[swap.new.0] } else { &[] };
        c.hears(c.later("retire", new, &[swap.old.0], t).await)
            .await;
        c.pull.tick_at(&c.fx.ctx(), t).await;
        assert_eq!(
            c.pull.follow_change(&c.fx.ctx(), t).await,
            Follow::Reload,
            "{kind}"
        );
        // The reload fails.
        c.pull.follow_change(&c.fx.ctx(), t).await;
        assert!(swap.uses(&c.fx, swap.old.0), "{kind}");
        assert!(c.vta.answers().is_empty(), "{kind}");
        c.fx.reload().await;
        c.tick(t + 600).await;
        assert_eq!(c.said().await, ["retired"], "{kind}");
        assert_eq!(c.fx.holds(&swap.old.1), kind == "key agreement", "{kind}");
    }
}

/// A second post-quantum key that is loaded beside the one in use signs too, so
/// it is not retired before it is out of memory.
#[tokio::test]
async fn a_signing_key_still_loaded_is_not_said_to_be_retired() {
    let c = Change::new().await;
    let (swap, t) = (Swap::of(&c, "ML-DSA-65").await, c.now);
    swap.list(&c, &swap.new, None).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new, &swap.old]));
    c.pull.fetch_soon();
    c.pull.tick_at(&c.fx.ctx(), t).await;
    c.fx.reload().await;
    assert!(swap.uses(&c.fx, "pq-2"));
    assert!(c.fx.identity.secret(&c.kid("pq-1")).is_some());

    // The VTA still gives it: it is kept, and nothing is said.
    c.vta.releases(4, swap.with(&c, &[&swap.new, &swap.old]));
    c.hears(c.later("retire", &["pq-2"], &["pq-1"], t).await)
        .await;
    c.pull.tick_at(&c.fx.ctx(), t).await;
    assert!(!c.row().await.unwrap()["release"].is_null());
    c.pull.follow_change(&c.fx.ctx(), t).await;
    assert!(
        c.row().await.unwrap()["release"].is_null(),
        "it does not fit"
    );
    assert!(c.fx.holds(&swap.old.1));
    assert!(c.vta.answers().is_empty());

    // It is given no more, and is still loaded.
    c.unpublish("pq-1").await;
    c.vta.releases(5, swap.with(&c, &[&swap.new]));
    let notice = c.later("retire", &["pq-2"], &["pq-1"], t + 1).await;
    c.hears(notice).await;
    c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    for _ in 0..2 {
        c.pull.follow_change(&c.fx.ctx(), t + 1).await;
        assert!(c.fx.identity.secret(&c.kid("pq-1")).is_some());
        assert!(c.vta.answers().is_empty());
    }
    c.fx.reload().await;
    c.tick(t + 600).await;
    assert!(c.fx.identity.secret(&c.kid("pq-1")).is_none());
    assert_eq!(c.said().await, ["retired"]);
}

/// A node that has yet to fetch the new keys keeps the old one in its secret
/// store, though another node has them already: it would not start without.
#[tokio::test]
async fn a_node_keeps_the_key_it_runs_on_until_it_has_the_next() {
    let c = on_a_shared_store().await;
    let (swap, t) = (Swap::of(&c, "Ed25519").await, c.now);
    let mut other = Node::beside(&c).await;
    c.publish(&["sig-3"]).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("retire", &["sig-3"], &["key-0"], t).await)
        .await;
    c.tick(t).await;
    other.follow(t).await;
    assert!(other.fx.holds(&swap.old.1));
    other.fx.restart().await;
    assert!(other.fx.signs());
}

/// A service that stops after the order of its keys is recorded and before the
/// new ones are stored starts again on the old ones, and fetches the new ones.
#[tokio::test]
async fn a_start_before_the_new_keys_are_stored_uses_the_old_ones() {
    let mut c = Change::new().await;
    let (old, t) = (c.uses(), c.now);
    c.publish(&[]).await;
    c.switch(3);
    c.fx.secret_store.failing_sets.store(1, Ordering::SeqCst);
    c.pull.fetch_soon();
    let outcome = c.pull.tick_at(&c.fx.ctx(), t).await;
    assert!(matches!(outcome, PullOutcome::Failed { .. }), "{outcome:?}");
    c.restart().await;
    assert_eq!(c.uses(), old);
    c.pull.fetch_soon();
    c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    c.fx.reload().await;
    assert_eq!(c.uses(), [c.kid("sig-3"), c.kid("ka-3")]);
}

/// A change of the post-quantum signing key is answered to its end: `switched`
/// when it is the one that signs, `retired` when the old one is out of memory.
#[tokio::test]
async fn a_change_of_the_post_quantum_key_is_answered_to_its_end() {
    let c = Change::new().await;
    let (swap, t) = (Swap::of(&c, "ML-DSA-65").await, c.now);
    let mut entries = swap.with(&c, &[&swap.old]);
    entries.push(c.fx.entry("pq-2", &swap.new.1, "staged"));
    c.vta.releases(3, entries);
    c.hears(c.later("deliver", &["pq-2"], &[], t).await).await;
    c.tick(t).await;
    assert_eq!(c.said().await, ["loaded"]);

    // Published behind the old one.
    swap.list(&c, &swap.new, None).await;
    c.fx.publish(|doc, _| doc["authentication"].as_array_mut().unwrap().swap(1, 2))
        .await;
    c.fx.reload().await;
    assert!(swap.uses(&c.fx, "pq-1"));
    c.vta.releases(4, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    for _ in 0..2 {
        c.pull.follow_change(&c.fx.ctx(), t + 1).await;
        assert!(swap.uses(&c.fx, "pq-1"));
        assert_eq!(c.vta.answers().len(), 1, "the old one still signs");
    }
    c.fx.reload().await;
    c.tick(t + 600).await;
    assert!(swap.uses(&c.fx, "pq-2"));
    assert_eq!(c.said().await, ["loaded", "switched"]);

    c.hears(c.later("retire", &["pq-2"], &["pq-1"], t + 601).await)
        .await;
    c.tick(t + 601).await;
    assert_eq!(c.said().await, ["loaded", "switched", "retired"]);
    assert!(!c.fx.holds(&swap.old.1));
}

/// A service that also holds a post-quantum signing key `#pq-1`, and the key
/// that is to take its place, `#pq-2`. The document lists both, the old one
/// first.
async fn post_quantum_swap(c: &Change, old: Secret, new: Secret) -> Swap {
    let swap = Swap {
        old: ("pq-1", old),
        new: ("pq-2", new),
        others: active(&c.fx),
    };
    swap.list(c, &swap.new, None).await;
    swap.list(c, &swap.old, None).await;
    c.vta.releases(2, swap.with(c, &[&swap.old]));
    c.pull.fetch_soon();
    c.tick(c.now).await;
    assert!(c.fx.holds(&swap.old.1));
    assert!(lacked(c).await.is_empty());
    swap
}

/// A new signing key takes the place of the old one also when its algorithm is
/// another, and the change is answered to its end.
#[tokio::test]
async fn a_signing_key_of_another_algorithm_takes_the_place_of_the_old_one() {
    let c = Change::new().await;
    let t = c.now;
    let (old, new) = (
        Secret::generate_ml_dsa_44(None, None),
        Secret::generate_ml_dsa_65(None, None),
    );
    let swap = post_quantum_swap(&c, old, new).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    c.tick(t + 1).await;
    assert!(lacked(&c).await.is_empty());
    assert!(!c.fx.holds(&swap.old.1));
    assert!(swap.uses(&c.fx, "pq-2"));
    assert_eq!(c.uses()[0], c.kid("key-0"));
    assert_eq!(c.said().await, ["switched"]);

    c.unpublish("pq-1").await;
    c.fx.reload().await;
    c.hears(c.later("retire", &["pq-2"], &["pq-1"], t + 2).await)
        .await;
    c.tick(t + 2).await;
    assert_eq!(c.said().await, ["switched", "retired"]);
}

/// The VTA makes one new key for each it replaces. A release that lacks more
/// signing keys than that is faulty, and none of them is given up.
#[tokio::test]
async fn a_release_that_lacks_more_keys_than_it_replaces_takes_none() {
    let c = Change::new().await;
    let t = c.now;
    let key = || Secret::generate_ml_dsa_65(None, None);
    let swap = post_quantum_swap(&c, key(), key()).await;
    let ka = || c.fx.entry("key-2", &c.fx.new_ka, "active");
    let new = || c.fx.entry("pq-2", &swap.new.1, "active");
    c.vta.releases(3, vec![ka(), new()]);
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    c.tick(t + 1).await;
    let mut lacks = lacked(&c).await;
    lacks.sort();
    assert_eq!(lacks, [c.kid("key-0"), c.kid("pq-1")]);
    assert!(c.fx.holds(&c.fx.signing) && c.fx.holds(&swap.old.1));
    assert!(c.vta.answers().is_empty());

    c.vta.releases(4, swap.with(&c, &[&swap.new]));
    c.pull.fetch_soon();
    c.tick(t + 600).await;
    assert!(lacked(&c).await.is_empty());
    assert!(c.fx.holds(&c.fx.signing) && !c.fx.holds(&swap.old.1));
    assert_eq!(c.said().await, ["switched"]);
}

/// A raise adds a key beside those in use. A release that leaves one of them
/// out in a raise is incomplete.
#[tokio::test]
async fn a_raise_replaces_no_signing_key() {
    let c = Change::new().await;
    let t = c.now;
    let (old, new) = (
        Secret::generate_ml_dsa_44(None, None),
        Secret::generate_ml_dsa_65(None, None),
    );
    let swap = post_quantum_swap(&c, old, new).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    // The schema this release knows has no `carried` yet, so a notice of a raise
    // would not be followed: it is put into the row.
    let mut row = c.row().await.unwrap();
    row["carried"] = json!([c.kid("key-0")]);
    let key = format!("key-pull:change:{}", c.fx.did).into_bytes();
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    ks.insert(key, &row).await.unwrap();
    c.tick(t + 1).await;
    assert_eq!(lacked(&c).await, [c.kid("pq-1")]);
    assert!(c.fx.holds(&swap.old.1));
    assert!(c.vta.answers().is_empty());

    c.vta.releases(4, swap.with(&c, &[&swap.old, &swap.new]));
    c.pull.fetch_soon();
    c.tick(t + 600).await;
    assert!(lacked(&c).await.is_empty());
    assert!(c.fx.holds(&swap.old.1) && c.fx.holds(&c.fx.signing));
    assert_eq!(c.said().await, ["switched"]);
}

/// A service signs with an Ed25519 key. When the VTA replaces its only one by a
/// key of another algorithm, it goes on with the old key and does not answer,
/// until the VTA gives it another Ed25519 key.
#[tokio::test]
async fn the_only_ed25519_key_is_kept_when_another_algorithm_replaces_it() {
    let mut c = Change::new().await;
    let t = c.now;
    let ka = || c.fx.entry("key-2", &c.fx.new_ka, "active");
    let swap = Swap {
        old: ("key-0", c.fx.signing.clone()),
        new: ("pq-2", Secret::generate_ml_dsa_65(None, None)),
        others: vec![ka()],
    };
    swap.list(&c, &swap.new, None).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    c.pull.fetch_soon();
    let outcome = c.pull.tick_at(&c.fx.ctx(), t + 1).await;
    assert!(
        matches!(outcome, PullOutcome::Installed { .. }),
        "{outcome:?}"
    );
    c.fx.reload().await;
    let version = stored_bundle_version(&c.fx.store, &c.fx.did).await;
    assert_eq!(version.unwrap(), Some(1), "not taken over");
    for restarted in [false, true] {
        if restarted {
            c.restart().await;
        }
        c.tick(t + 1).await;
        assert_eq!(c.uses()[0], c.kid("key-0"), "restarted: {restarted}");
        assert!(c.fx.holds(&c.fx.signing) && c.fx.holds(&swap.new.1));
        assert!(c.vta.answers().is_empty());
    }
    // Not one an operator can confirm as withdrawn: that would destroy it.
    assert!(lacked(&c).await.is_empty());
    let confirmed = confirm_withdrawn(&c.fx.store, &c.fx.did, &public_of(&c.fx.signing)).await;
    assert!(confirmed.is_err());
    // The next attempt changes nothing, and says why.
    let outcome = c.pull.tick_at(&c.fx.ctx(), t + 100_000).await;
    let PullOutcome::Failed { reason } = outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains(&c.kid("key-0")), "{reason}");
    assert!(reason.contains("cannot sign without"), "{reason}");
    assert!(!reason.contains("identity-confirm-withdrawn"), "{reason}");

    let next = ("sig-3", c.signing.clone());
    swap.list(&c, &next, None).await;
    c.vta.releases(4, swap.with(&c, &[&swap.new, &next]));
    c.pull.fetch_soon();
    c.tick(t + 200_000).await;
    assert_eq!(c.uses()[0], c.kid("sig-3"));
    gives_up_signing_with(&c, "key-0", &c.fx.signing);
}

/// After its replacement a signing key is among the keys in use no more. The
/// record of the identity before keeps it until the grace period ends, like
/// that of any rotation, and nothing signs with it from there.
fn gives_up_signing_with(c: &Change, fragment: &str, key: &Secret) {
    let (kid, private) = (c.kid(fragment), private_of(key));
    let held = c.fx.secret_store.snapshot();
    assert_ne!(held.signing_key, private);
    let in_use = |k: &OperatingKey| k.kid == kid || k.private == private;
    assert!(!held.operating_keys.iter().any(in_use));
    for before in &held.retired {
        assert!(!before.operating_keys.iter().any(in_use));
        assert!(before.signing_key != private || before.expires_at.is_some());
    }
}

/// A release can come before the notice that explains it. The old signing key is
/// kept until the notice says that it is replaced, also over a restart between
/// the two, and then the change goes on.
#[tokio::test]
async fn a_release_before_its_notice_is_taken_over_once_the_notice_comes() {
    for kind in ["Ed25519", "ML-DSA-65"] {
        for restarted in [false, true] {
            let why = format!("{kind}, restarted: {restarted}");
            let mut c = Change::new().await;
            let t = c.now;
            let swap = Swap::of(&c, kind).await;
            swap.list(&c, &swap.new, None).await;
            c.vta.releases(3, swap.with(&c, &[&swap.new]));
            c.pull.fetch_soon();
            c.tick(t + 1).await;
            assert!(c.fx.holds(&swap.old.1) && c.fx.holds(&swap.new.1), "{why}");
            assert_eq!(lacked(&c).await, [c.kid(swap.old.0)], "{why}");
            assert!(c.vta.answers().is_empty(), "{why}");
            if restarted {
                c.restart().await;
                assert!(c.fx.holds(&swap.old.1), "{why}");
            }

            c.hears(c.later("switch", &[swap.new.0], &[], t + 600).await)
                .await;
            c.tick(t + 600).await;
            assert!(lacked(&c).await.is_empty(), "{why}");
            assert!(swap.uses(&c.fx, swap.new.0), "{why}");
            gives_up_signing_with(&c, swap.old.0, &swap.old.1);
            assert_eq!(c.said().await, ["switched"], "{why}");
        }
    }
}

/// The same for a key replaced by one of its own algorithm.
#[tokio::test]
async fn a_signing_key_replaced_by_one_of_its_algorithm_is_given_up() {
    let c = Change::new().await;
    let t = c.now;
    let swap = Swap::of(&c, "Ed25519").await;
    swap.list(&c, &swap.new, None).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["sig-3"], &[], t + 1).await)
        .await;
    c.tick(t + 1).await;
    assert_eq!(c.uses()[0], c.kid("sig-3"));
    gives_up_signing_with(&c, "key-0", &c.fx.signing);
}

/// While the document lists an ML-DSA-65 key, its readers expect a signature by
/// one. The service keeps the one it has when a key of another algorithm
/// replaces it, and gives it up once the document drops it.
#[tokio::test]
async fn the_only_ml_dsa_65_key_is_kept_while_the_document_lists_it() {
    let c = Change::new().await;
    let t = c.now;
    let (old, new) = (
        Secret::generate_ml_dsa_65(None, None),
        Secret::generate_ml_dsa_87(None, None),
    );
    let swap = post_quantum_swap(&c, old, new).await;
    c.vta.releases(3, swap.with(&c, &[&swap.new]));
    c.hears(c.later("switch", &["pq-2"], &[], t + 1).await)
        .await;
    c.tick(t + 1).await;
    assert!(swap.uses(&c.fx, "pq-1"));
    assert!(c.fx.holds(&swap.new.1));
    assert!(lacked(&c).await.is_empty());
    assert!(c.vta.answers().is_empty());

    c.unpublish("pq-1").await;
    c.hears(c.later("retire", &["pq-2"], &["pq-1"], t + 2).await)
        .await;
    c.tick(t + 600).await;
    assert!(!c.fx.holds(&swap.old.1));
    assert!(c.fx.signs());
}

/// Every new signing key that the notice names has to be there, for use and in
/// the document, before one replaces an old one.
#[tokio::test]
async fn every_new_signing_key_must_have_come() {
    let c = Change::new().await;
    let did = c.fx.did.clone();
    let (one, two) = (c.signing.clone(), Secret::generate_ml_dsa_65(None, None));
    let old = c.fx.signing.clone();
    let spare = Secret::generate_ml_dsa_44(None, None);
    let held: Vec<HeldKey> = [("key-0", &old), ("pq-1", &spare)]
        .into_iter()
        .map(|(fragment, secret)| HeldKey {
            key: OperatingKey {
                kid: c.kid(fragment),
                role: OperatingKeyRole::Operational,
                key_type: vta_sdk::keys::KeyType::from_public_multibase(&public_of(secret))
                    .unwrap(),
                private: private_of(secret),
            },
            public: public_of(secret),
            slot: fragment == "key-0",
            active: true,
        })
        .collect();
    let given = |fragment: &str, secret: &Secret, state: ReleasedKeyState| ReleasedEntry {
        key: OperatingKey {
            kid: c.kid(fragment),
            role: OperatingKeyRole::Operational,
            key_type: vta_sdk::keys::KeyType::from_public_multibase(&public_of(secret)).unwrap(),
            private: private_of(secret),
        },
        public: public_of(secret),
        state,
    };
    let document = |listed: &[(&str, &Secret)]| {
        let methods: Vec<Value> = listed
            .iter()
            .map(|(fragment, secret)| {
                json!({ "id": c.kid(fragment), "type": "Multikey", "controller": did,
                        "publicKeyMultibase": public_of(secret) })
            })
            .collect();
        json!({ "id": did, "authentication": methods })
    };
    c.hears(c.later("switch", &["one", "two"], &[], c.now + 1).await)
        .await;
    let mut row = c.row().await.unwrap();
    row["replaces"] = json!([public_of(&old), public_of(&spare)]);
    let key = format!("key-pull:change:{did}").into_bytes();
    let ks = c.fx.store.keyspace(KS_IDENTITY).unwrap();
    ks.insert(key, &row).await.unwrap();
    let switched = crate::server::key_change::switched(&c.fx.store, &did)
        .await
        .unwrap();
    let replaced = |listed: &[(&str, &Secret)], entries: &[ReleasedEntry]| {
        let none = RevokedSet::default();
        let found = replaced_keys(&did, &held, &document(listed), entries, &none, &switched);
        assert!(found.needed.is_empty());
        found.keys.keys().len()
    };
    let all = [
        ("key-0", &old),
        ("pq-1", &spare),
        ("one", &one),
        ("two", &two),
    ];
    let active = || ReleasedKeyState::Active;
    let both = [given("one", &one, active()), given("two", &two, active())];
    assert_eq!(replaced(&all, &both), 2);
    assert_eq!(replaced(&all, &both[..1]), 0, "one is not given");
    let staged = [
        given("one", &one, active()),
        given("two", &two, ReleasedKeyState::Staged),
    ];
    assert_eq!(replaced(&all, &staged), 0, "one is not for use yet");
    assert_eq!(replaced(&all[..3], &both), 0, "one is not listed");
}

/// A change of signing keys delivered to a service whose DID document lists
/// `#key-0` (Ed25519) and `#old-0`, `#old-1` and so on.
struct Delivered {
    c: Change,
    /// The release as it is without the change.
    before: Vec<Value>,
    new: Vec<&'static str>,
}

const OLD: [&str; 2] = ["old-0", "old-1"];
const NEW: [&str; 2] = ["new-0", "new-1"];

impl Delivered {
    async fn of(listed: Vec<Secret>, new: Vec<Secret>) -> Self {
        let c = Change::new().await;
        let mut before = active(&c.fx);
        for (fragment, key) in OLD.into_iter().zip(listed) {
            c.list(fragment, &key).await;
            before.push(c.fx.entry(fragment, &key, "active"));
        }
        c.vta.releases(2, before.clone());
        c.pull.fetch_soon();
        c.tick(c.now).await;
        assert!(lacked(&c).await.is_empty() && c.fx.signs());

        let mut entries = before.clone();
        let staged = NEW.iter().zip(&new);
        entries.extend(staged.map(|(fragment, key)| c.fx.entry(fragment, key, "staged")));
        c.vta.releases(3, entries);
        let new = NEW[..new.len()].to_vec();
        let this = Self { c, before, new };
        this.notice(0).await;
        this.c.tick(this.c.now).await;
        this
    }

    async fn notice(&self, after: u64) {
        let at = self.c.now + after;
        self.c
            .hears(self.c.later("deliver", &self.new, &[], at).await)
            .await;
    }

    /// Two looks at it, `after` so many seconds: one may have the keys fetched
    /// that the next one reads.
    async fn look(&self, after: u64) {
        self.c.tick(self.c.now + after).await;
        self.c.tick(self.c.now + after + 1).await;
    }

    async fn objects(&self) -> bool {
        let row = self.c.row().await.unwrap();
        assert_eq!(row["settled"], !self.c.vta.answers().is_empty());
        row["objected_at"].is_u64()
    }
}

impl Change {
    /// The document lists `key` behind those it has, to sign with.
    async fn list(&self, fragment: &str, key: &Secret) {
        let (kid, public) = (self.kid(fragment), public_of(key));
        self.fx
            .publish(|doc, did| {
                let method = json!({ "id": kid, "type": "Multikey", "controller": did,
                                     "publicKeyMultibase": public });
                let mut add = |list: &str, entry| doc[list].as_array_mut().unwrap().push(entry);
                add("verificationMethod", method);
                add("authentication", json!(kid));
            })
            .await;
    }
}

fn ed25519() -> Secret {
    Secret::generate_ed25519(None, None)
}

fn ml_dsa_65() -> Secret {
    Secret::generate_ml_dsa_65(None, None)
}

fn ml_dsa_87() -> Secret {
    Secret::generate_ml_dsa_87(None, None)
}

/// Ed25519 listed, ML-DSA-87 new.
#[tokio::test]
async fn the_loss_of_the_only_ed25519_key_is_objected_to() {
    let d = Delivered::of(vec![], vec![ml_dsa_87()]).await;
    assert!(d.objects().await);
    assert!(d.c.vta.answers().is_empty());
    assert_eq!(d.c.uses()[0], d.c.kid("key-0"));
}

/// Ed25519 and ML-DSA-65 listed, one ML-DSA-87 new: whichever goes is needed.
#[tokio::test]
async fn a_change_that_takes_either_needed_key_is_objected_to() {
    let d = Delivered::of(vec![ml_dsa_65()], vec![ml_dsa_87()]).await;
    assert!(d.objects().await);
    assert!(d.c.vta.answers().is_empty());
}

/// Ed25519 and ML-DSA-65 listed, two Ed25519 new: ML-DSA-65 goes.
#[tokio::test]
async fn the_loss_of_the_only_ml_dsa_65_key_is_objected_to() {
    let d = Delivered::of(vec![ml_dsa_65()], vec![ed25519(), ed25519()]).await;
    assert!(d.objects().await);
    assert!(d.c.vta.answers().is_empty());
}

/// Two Ed25519 listed, one ML-DSA-87 new: one is left.
#[tokio::test]
async fn a_change_that_leaves_an_ed25519_key_is_answered() {
    let d = Delivered::of(vec![ed25519()], vec![ml_dsa_87()]).await;
    assert!(!d.objects().await);
    assert_eq!(d.c.said().await, ["loaded"]);
}

/// Ed25519 and ML-DSA-65 listed, one Ed25519 new: most likely it replaces the
/// Ed25519 key.
#[tokio::test]
async fn a_change_that_may_leave_enough_is_answered() {
    let d = Delivered::of(vec![ml_dsa_65()], vec![ed25519()]).await;
    assert!(!d.objects().await);
    assert_eq!(d.c.said().await, ["loaded"]);
}

/// The keys are fetched again once an hour. When an administrator has ended the
/// change, the VTA no longer gives them, and the service is quiet from then on.
#[tokio::test]
async fn an_objection_ends_with_the_change() {
    let d = Delivered::of(vec![], vec![ml_dsa_87()]).await;
    let fetched = d.c.vta.fetches();
    d.look(1800).await;
    assert_eq!(d.c.vta.fetches(), fetched, "not yet");
    d.look(3600).await;
    assert_eq!(d.c.vta.fetches(), fetched + 1);
    assert!(d.objects().await, "it still stands");

    d.c.vta.releases(4, d.before.clone());
    d.look(7300).await;
    assert_eq!(d.c.vta.fetches(), fetched + 2);
    assert!(!d.objects().await);
    for hours in [3, 4, 30] {
        d.look(hours * 3600 + 200).await;
    }
    assert_eq!(d.c.vta.fetches(), fetched + 2);
    assert!(d.c.vta.answers().is_empty());
    assert_eq!(d.c.uses()[0], d.c.kid("key-0"));
}

/// A VTA that is not reachable for a while does not end the looks: the service
/// stops trying after a few attempts and begins again an hour later.
#[tokio::test]
async fn an_objection_outlasts_fetches_that_fail() {
    let d = Delivered::of(vec![], vec![ml_dsa_87()]).await;
    d.c.vta.unreachable.store(true, Ordering::SeqCst);
    for minutes in (60..115).step_by(5) {
        d.look(minutes * 60).await;
    }
    let tried = d.c.vta.fetches();
    d.look(118 * 60).await;
    assert_eq!(d.c.vta.fetches(), tried, "given up for now");

    d.c.vta.unreachable.store(false, Ordering::SeqCst);
    d.c.vta.releases(4, d.before.clone());
    d.look(121 * 60).await;
    assert_eq!(d.c.vta.fetches(), tried + 1);
    assert!(!d.objects().await);
}

/// The service looks at the change anew each time, also after a restart, and
/// answers by itself once it could go on. A notice repeated by the VTA is no
/// reason to tell the operator again within the hour.
#[tokio::test]
async fn an_objection_that_no_longer_holds_is_dropped() {
    let mut d = Delivered::of(vec![], vec![ml_dsa_87()]).await;
    let told = d.c.row().await.unwrap()["objected_at"].clone();
    assert!(told.is_u64());
    d.notice(600).await;
    d.look(600).await;
    assert!(d.c.vta.answers().is_empty());
    assert_eq!(d.c.row().await.unwrap()["objected_at"], told);

    d.c.restart().await;
    d.look(900).await;
    assert!(d.c.vta.answers().is_empty());

    let spare = ed25519();
    d.c.list("old-0", &spare).await;
    let (version, mut entries) = d.c.vta.bundle.lock().unwrap().clone();
    entries.push(d.c.fx.entry("old-0", &spare, "active"));
    d.c.vta.releases(version + 1, entries);
    d.look(3600).await;
    d.look(3700).await;
    assert_eq!(d.c.said().await, ["loaded"]);
}
