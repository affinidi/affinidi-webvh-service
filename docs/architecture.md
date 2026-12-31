# Architecture and trust model

> **Status:** current — the binding rules for contributors are in [CLAUDE.md](../CLAUDE.md); this page explains them for operators and reviewers.

## The pieces

```
           publishes signed did.jsonl                 resolves DIDs (HTTPS GET)
  VTA / owner ─────────────────────────┐        ┌──────────────── anyone
                                       ▼        ▼
                            ┌──────────────────┐   outbox: signed sync,     ┌───────────────────┐
  operator's browser ──────►│  control plane   │── domain and purge ops ──► │ edge (hosting     │
  (console, passkeys,       │ did-hosting-     │   (TSP · DIDComm · HTTPS)  │ server), 1..n     │
   wallet sign-in)          │ control          │◄── register, acks, stats ──│ did-hosting-server│
                            │ authoritative    │                            └───────────────────┘
                            │ store            │── signed webvh/sync/* ───► webvh-watcher (mirror)
                            └──────────────────┘
                                     │ witness requests
                                     ▼
                              webvh-witness (signs witness proofs)
```

- **Control plane** (`did-hosting-control`): the one source of record. It
  stores each DID's record and signed log, the agent-name registry, owner and
  domain assignments, the ACL, and the console. Every write lands here
  first.
- **Edges** (`did-hosting-server`): serve public resolution. Each derives
  what it serves from the logs the control plane sends it, verifies every
  one, and can be wiped and rebuilt from the control plane at any time.
- **Witness** (`webvh-witness`): signs `did:webvh` witness proofs, refusing
  to witness two histories of one DID.
- **Watcher** (`webvh-watcher`): a read-only mirror. Control planes push it
  logs through the same outbox as edges, over whichever transport the
  watcher's DID advertises (TSP, DIDComm or HTTPS).
- **Daemon** (`did-hosting-daemon`): all of the above in one process, on one
  store, coordinating in-process instead of over the network. Recommended
  for a single host.

## Source of record: the control plane is authoritative, edges are caches

The control plane owns all authoritative state. Everything else is
downstream of it:

- **The owner** (normally a VTA) holds a DID's update key and produces its
  signed logs, but it publishes them *into* the control plane, which decides
  what is stored and served. The owner is a source of documents, not of
  record.
- **Edges are lossy.** An edge keeps nothing that a control-plane sync
  cannot rebuild, and its view is never treated as authoritative. When an
  edge misses a change (it was down, an outbox entry was dropped), its
  periodic **reconcile** against the control plane repairs it; past
  `[replication] staleness_bound_secs` without a clean reconcile, its
  health probe fails so a load balancer drains it.

Because nothing can lean on an edge to hold or repair state, every
control-plane write keeps the authoritative state correct by itself. For
example, publishing a DID **reconciles** the agent-name registry against the
signed document: a name the document claims (in `alsoKnownAs`) is
registered, a name it drops is released, and a *parked* name is kept. But
reconciling is not trusting: a name the document claims is still refused if
it is reserved or held by another DID. **A name only ever changes owner
through an explicit `remove` by its current holder**, or the deletion of the
DID that holds it.

## Three roles

| Role | Who | What it does |
| --- | --- | --- |
| **Owner** | A VTA or another external system, never the hosting platform | Holds the DID's keys; authenticates to the control plane and publishes signed logs. The record stores `owner` = the DID that registered it. |
| **Control plane** | `did-hosting-control` (or the daemon) | The registry and the publishing endpoint. Custodian of the DID, not its owner. |
| **Edges** | `did-hosting-server`s | Caches the control plane publishes into. |

### The control plane is never advertised

A hosted DID's document does not name its control plane, and nothing else
makes the control plane discoverable from the DID. Publishing that link in
every managed document would give anyone an enumerable map of the most
sensitive endpoint in the system, for no real benefit: an owner knows its
control plane because it registered with it, and recovering that knowledge
after a loss is operator state (backups, runbooks), not identity data. The
unauthenticated `server/info` task is served by the control plane, not by
edges, so the topology does not leak through an edge either. Keep the
control plane on a hostname of its own and restrict who can reach it where
you can (see [deployment.md](deployment.md#what-to-expose-per-binary)).

## Every privileged message is authorised on its proof

Every message that changes state or discloses more than public data —
control plane to edge and back, DID management, ACL, sign-in — is a
**Trust Task**: a JSON document carrying its own Data Integrity proof. A
service accepts it only when:

- its `issuer` is stated in the document and is exactly the expected peer,
  and the proof's `verificationMethod` belongs to that issuer;
- its `recipient` is this service;
- it is fresh (`issuedAt`) and not a replay of an `(issuer, id)` already
  seen;
- the proof purpose is `authentication`, by a key under the issuer's
  `authentication` relationship. `assertionMethod` is reserved for a human
  approver's decision (consent, step-up), and is checked as such.

The transport is never the authority. A DIDComm `from`, a TSP sender, an
HTTPS bearer session are routing hints that must *agree* with the proof;
nothing is authorised, ACL-checked or replay-keyed on them. So the same
document is accepted identically over TSP, DIDComm and
`POST /api/trust-tasks`, and every successful reply is itself signed by the
service. An edge never answers a document from anyone but its configured
`control_did` — not even with a refusal.

Each control-plane task has a **proof rule** in one table (`control_tasks!`):
most are `Authentication`; a few public reads and sign-in steps are
`Optional`; an approver's decision is `AssertionMethod`; a passkey login is
signed by its session key; wallet sign-in (`auth/oob/*`) uses keys the
exchange itself binds. The generated catalogue is
[trust-tasks.md](trust-tasks.md).

Wallet sign-in is served by `vti-oob-server`, the implementation of the
exchange the VTI services share; the control plane supplies the ACL as the
eligibility rule, its identity as the step signer, and the console session
`redeem` issues. It serves the operational exchange (`claim/0.4`,
`prove/0.6`, `respond/0.4` or `respond/0.5`, every step signed for
`authentication`) and, while
the service's own DID is at key assurance level 1, the attested one
(`claim/0.2`, `prove/0.3`, `respond/0.3`). Once the service's DID separates
its keys by role (level 2 or 3) it signs with its `operational` key and
answers the attested versions `unsupportedVersion` (VTI-KEY-081, -087).

The member's `grant` is verified as its version requires: `grant/0.3` and
`0.4` under the member's `assertionMethod`, `grant/0.5` — what a member's VTA
at key assurance level 2 sends — under its `authentication` (VTI-KEY-089).
From a member that separates its keys by role, any version is accepted only
under its `operational` key (VTI-KEY-234), and never from a DID whose log is
deactivated, read afresh at that point. A grant signed by the session key of
one of the approver's own console sessions is refused in every version
(VTI-KEY-235).

At level 2 or 3 the service's signing key is the key its DID document names
as `operational`, and the secret store must hold exactly that key: a VTA
bundle is imported by role and `key_id`, and boot and every identity reload
refuse a signing key that is not the private half of the document's
operational key. A retired generation keeps only its key-agreement key, to
decrypt; it never signs. The service also never signs its own DID log at
level 2 or 3 — that log is signed by the update key the VTA holds, so
`identity-rotate-keys` and the self-managed sign-in-service publish refuse,
naming the VTA as the way to change the document.

Its sign-in records are bounded: documents are accepted for five minutes
(an `expiresAt` can shorten that, never lengthen it), an `id` is recorded only
for a `request` or a document about one that exists, and the accepted-id
record, open requests and open `redeem` polls each have a global ceiling that
refuses rather than grows. A wallet session lasts at most eight hours.

**Console sessions in cookies.** A sign-in or renewal
(`auth/oob/redeem`, `auth/passkey/login/finish`, `auth/authenticate`,
`auth/refresh`) sent with `X-Console-Session: issue` gets its tokens as
`Secure; HttpOnly; SameSite=Lax` cookies, and an answer that holds none: its
`ext["com.affinidi.did-hosting"].session` says who signed in and until when.
A request with `X-Console-Session: current` acts in the cookie's session, and
`POST /api/auth/sign-out` ends it and clears the cookies. The console signs in
only this way: its page never holds a token, and stores only who is signed in
and until when, with the key it signs with. Every other client
sends no such header, gets its tokens in the answer and presents one in
`Authorization`; its cookies are never read. `auth/oob/redeem` alone never
answers with tokens, as its specification requires: without the header it is
read as `issue`. A client that needs tokens uses `auth/authenticate/0.3`.

- A request with the header needs exactly one `Origin`, equal to the origin of
  `public_url`, and `Sec-Fetch-Site: same-origin` when the browser sends one;
  anything else is `403`, before a cookie is read. So another site can neither
  act in a session nor sign a browser in.
- The header beside `Authorization`, or with another value, is `400`. A cookie
  sent twice is `401`.
- The cookies replace the token, never the proof: each action, and each
  renewal, is still signed by the key the session is bound to. A session with
  no such key cannot be a console's.
- `auth/refresh/0.2` requires a token in its request and its answer. The console
  sends `cookie:did-hosting-refresh` there, which means the cookie, and is
  answered with the same kind of reference.

Signers outside the ACL (anyone can mint a `did:key`) are kept away from
what ACL members depend on: they never fill the shared replay cache, and
their proofs are checked under strict resolution and rate bounds.

## Key types: what is hosted, what signs

- **Hosted documents may publish ML-DSA.** A `did:webvh` document may list
  ML-DSA-44, -65 and -87 verification methods (`Multikey`, multicodec
  `0x1210` / `0x1211` / `0x1212`) beside its other keys; the service stores
  and serves them as written. An ML-DSA-87 key is about 3.5 KB as a
  Multikey, and every version's document is in the log, so a long-lived DID
  with several such keys grows quickly: `did/register` accepts a document of
  up to 1 MiB, every other task 64 KiB.
- **A log's own keys are Ed25519.** did:webvh 1.0 signs log entries and
  witness proofs with `eddsa-jcs-2022` only. A log entry proof in any other
  suite is refused, and so is a log that names a non-Ed25519 update key or
  witness, at the version that names it, because nothing could ever sign
  with it. (`didwebvh-rs` is built without `experimental-pqc`.)
- **Signing in with ML-DSA.** A SIOPv2 `id_token` (the `siopIdToken`
  delegation evidence) may be an ML-DSA-44/65/87 JWS (RFC 9964) by an
  ML-DSA key its issuer lists under `authentication`, published as a
  `Multikey` or as an AKP `publicKeyJwk` (RFC 9964), or by an ML-DSA
  `did:key`, whose key is read from the identifier. The key fixes the
  algorithm: the header's `alg` must name exactly the key's algorithm and
  parameter set, and an unknown one is refused. Session keys and the
  wallet sign-in (`auth/oob`) bound key stay Ed25519.
- **Trust Task proofs may be ML-DSA, and may be a set.** A `proof` that is an
  array (Trust Tasks SPEC §4.7.4) is accepted when every member verifies and
  all are by the document's issuer, for one purpose, none chained to another;
  at most four. A session key signs alone. Someone who handles a document on
  the way could remove the ML-DSA member of a set, so what a node requires
  follows the `cryptoPosture` of its **own** DID document, read again at every
  reload: at `hybrid`, an issuer that lists a post-quantum key for the purpose
  must include a proof by it; at `pq`, every issuer must. A `classical` node
  verifies what it is given.
- **When a node signs with a set.** A `pq` node always does. A node
  whose document lists an ML-DSA-65 key signs every reply it signs with a set,
  whoever asked (`vta/dids/_shared/0.7` §21.5 item 7). A request goes as a set
  to a `pq` peer always, and to a `hybrid` peer only once that peer has sent a
  verified set of its own, since a posture does not say that its software reads
  one; until then, and to any `classical` peer, it carries one Ed25519 proof. What was learned is kept per
  DID log (its SCID) in the `identity` keyspace, until the peer's posture drops
  to `classical` or an operator removes it (`identity-proof-sets --forget`). A
  hybrid peer that refuses one proof says so in a refusal signed with a set,
  which teaches the sender: the outbox entry it refused is sent again as a set,
  never settled by it. A node whose document lists an ML-DSA key it does not
  hold signs nothing that needs a set, and so refuses a task before it runs
  rather than leave it unanswered. A node that holds an ML-DSA-65 key and
  has not read its own document yet signs nothing that would go with one proof.
  The console checks every member of a set as it checks one proof: it has no
  resolver, so neither is a signature check.
- **Which errors the control plane signs.** A `trust-task-error` is signed as
  any reply is when the request's proof verified and its signer is in the ACL
  (or is a configured watcher). Every other error is unsigned: `vta/dids`
  §21.5 item 7 asks for a signature on all of them, but an error repeats the
  request's `id` and parts of its text, so signing one for anybody would put
  this service's signature on words a stranger chose, and answer a small
  request with a proof set of about 5 KB. The exception is the refusal for want
  of a post-quantum proof, whose text is fixed: it teaches a sender whose
  Ed25519 proof verified to use a set. The replies a wallet sign-in exchange
  makes keep the form its own specification gives them.
- **Clients.** `WebVHClient`, `WitnessClient` and `send-trust-task` follow the
  rule for requests when they hold both keys of their DID, except that they
  keep no record: a client learns from a service's signed refusal, sends the
  request once more with both, and remembers it as long as it runs.

## How nodes reach each other: the DID document is authoritative

Every node (control plane, edge, witness, watcher, daemon) has its own
`did:webvh` and advertises in it how to reach it:

- A node with a mediator advertises its **messaging** transports —
  `TSPTransport` and/or `DIDCommMessaging` — and not an HTTP hosting
  endpoint. Its resolution URL follows from the DID itself.
- A node with no mediator (HTTP-only) advertises a `WebVHHosting` entry
  instead, having no messaging transport to advertise.
- A node may also advertise a `TrustTaskHTTPS` endpoint, the base its Trust
  Tasks can be `POST`ed to (a control plane or daemon does, so wallets can
  reach its sign-in tasks over HTTPS).

To send a Trust Task to a peer, a node reads the peer's DID document and
picks, in order: **TSP**, then **DIDComm**, then **`TrustTaskHTTPS`** (the
same Trust Task `POST`ed to the peer's `{endpoint}/trust-tasks`, with the
reply verified on the spot). If the document advertises none, the node's own
configured mediator is used for TSP/DIDComm (a bridge for DIDs minted before
transports were published) — never a guessed HTTPS endpoint. If nothing
yields a route, the send fails. A peer-advertised HTTPS endpoint must be
`https` to a public host; private and loopback addresses are treated as
not advertised.

Nothing depends on a `WebVHHosting` entry being present: it is informational.

## How a change flows

1. An owner signs `did/register` (or a later publish) and sends it to the
   control plane over any transport.
2. The control plane verifies the proof and the ACL, verifies the log
   (chain, witness proofs, the slot and domain it names), stores it, and
   reconciles agent names — all under a per-DID lock.
3. In the same transaction it queues an outbox entry for each edge assigned
   that domain and each watcher the log names.
4. The outbox delivers each entry as a signed `webvh/sync/*` Trust Task and
   retries, with backoff, until the target acknowledges it.
5. The edge verifies the document came from its `control_did`, checks that
   the log strictly extends what it holds (its high-water mark), stores it,
   and serves it.

## Identity rotation

Each node can rotate its own keys. A rotation creates a new **generation**;
the old one stays usable for `[identity] rotation_grace_period` so peers
with cached documents still reach it, then it is retired. In the daemon, the
control plane owns rotation for the whole process. See
[identity-rotation-design.md](identity-rotation-design.md) and
[identity-rotation-runbook.md](identity-rotation-runbook.md).

## Further reading

- [glossary.md](glossary.md) — terms.
- [configuration.md](configuration.md), [deployment.md](deployment.md).
- [tsp-transport.md](tsp-transport.md) — the TSP binding.
- [did-webs-hosting.md](did-webs-hosting.md) — how `did:webs` differs.
