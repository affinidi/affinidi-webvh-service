# Service identity rotation — test runbook

> **Status:** current

How to exercise runtime DID rotation against a live deployment, and what
"working" looks like at each step.

Design: [identity-rotation-design.md](identity-rotation-design.md).

**Reading the live generations.** A running control plane or daemon serves the
`identity/list/0.1` and `identity/retire/0.1` Trust Tasks to an `admin`. Send
them from the console (**Settings → Key Generations**) or with `send-trust-task`
(see [sending Trust Tasks](sending-trust-tasks.md)), signed by a `did:key` that
is an admin in the ACL:

```bash
# $BIN is did-hosting-daemon or did-hosting-control.
$BIN --config config.toml send-trust-task --key admin-key.json --type identity/list/0.1
```

The reply lists `generations` (current first: `generationId`, `current`,
`signingKeyId`, `keyAgreementKeyId`, `mediatorDid`, `transports`, `createdAt`,
and for a retired one `retiredAt` / `expiresAt`) and `rotationGraceSeconds`.

An edge, witness or watcher has no live identity task. Use
`identity-list` against a stopped edge (or control plane, or daemon), and the
logs below for the witness and watcher. All of them fetch their keys from the
VTA themselves ([§7](#7-fetching-the-keys-from-the-vta-at-runtime)).

---

## 0. Preflight — do this first, it can save you the whole session

### 0a. Does your service's own DID resolve?

```bash
grep server_did config.toml
```

A **root DID must be pathless** — `did:webvh:<scid>:did.example.com`. That is the
correct and canonical shape; its document is *stored and served* at
`/.well-known/did.jsonl`, but `.well-known` is not part of the identifier.

If your `server_did` **ends in `:.well-known`**, it was minted by an old
build and **cannot resolve at all** — a conforming resolver strips
the suffix on the round-trip and then rejects the document because the `id`
inside no longer matches:

```
DID being resolved (did:webvh:Qm…:did.example.com)
does not match the top-level 'id' in any DIDDoc version
```

Current builds mint pathless DIDs, but **an existing DID
cannot be corrected in place** — the SCID is derived from the document, so
changing the `id` means a new DID. Affected deployments must recreate theirs. On
boot the service logs an explicit warning saying exactly that, instead of a
resolution error that looks like a network problem.

Confirm the identifier the document actually carries matches the DID you
configured:

```bash
curl -s https://<host>/.well-known/did.jsonl | tail -1 | jq -r '.state.id'
# must equal server_did, and must NOT end in :.well-known
```

### 0b. Which secret backend?

```bash
grep -A3 '\[secrets\]' config.toml
```

`keyring` / `aws` / `gcp` / `azure` / `vault` / `k8s` → fine, `import-secrets`
writes to the live backend and the running service reads it back.

`plaintext` (tests only) → also fine, but the rotation writes the new keys in
the clear to the `<config>.secrets.plaintext` file beside `config.toml`.

### 0c. Baseline

```bash
# Service running.
$BIN --config config.toml send-trust-task --key admin-key.json --type identity/list/0.1 | jq
```

Expect exactly one generation, `"current": true`, no `expiresAt`, and
`keyAgreementKeyId` matching what your DID document actually advertises:

```bash
curl -s https://<host>/<path>/did.jsonl | tail -1 | jq -r '.state.keyAgreement[0]'
```

**Those two must be identical.** If the listing shows `#key-1` but the document shows
something else, the identity never established — go back to 0a.

Also confirm in the logs, at boot:

```
INFO service identity established from the DID document  generation=0 ka_kid=…
```

(On a *restart* of an already-established service you get `service identity
loaded … live_generations=1` and **no** "falling back to #key-0/#key-1" warning.
Seeing that warning on a restart means generation 0 never persisted.)

---

## 1. Key rotation, same mediator — the common case

This is the one that must be seamless, and there is now a single command for it.

```bash
# Service STOPPED (the store is exclusively locked).
did-hosting-daemon --config config.toml identity-rotate-keys
```

It generates a new X25519 key-agreement key, publishes a signed v2 webvh log
entry installing it **on a fresh verification-method fragment**, carries the
outgoing key into the retired set, and records both generations. Then start the
service — it comes back holding *both* keys.

Pass `--ka-key <multibase>` to install a specific key instead of generating one,
and `--grace 0` to retire the old key immediately (a compromise; peers holding a
stale document cannot reach you until their cache expires).

**Not at key assurance level 2 or 3.** A DID whose document separates its keys
by role (`keyRoles`, or `keyAssurance.level` 2 or 3) has its log signed by an
update key its VTA holds, and its keys rotated by role through that VTA. This
command refuses such a DID ("the VTA holds" its update key) rather than
rewriting `authentication[0]` / `keyAgreement[0]` itself; rotate through the
VTA (`pnm did-mgmt dids edit`) and the running service picks the change up on
its next identity reload.

### Why the fresh fragment matters — read this before hand-rolling anything

The new key is published at `#<its own multibase>`, **not** at `#key-1` again.
That is not cosmetic. The secrets resolver is a map keyed by kid, and inbound
JWEs name their recipient by kid — so two keys cannot both answer to `#key-1`.

**A rotation that reuses the fragment has no expressible grace period at all.**
Whichever key you hold, half your peers fail. If you hand-build a v2 entry that
reuses `#key-1`, it will appear to work and will silently cost you the entire
overlap — which is the one thing you are trying to test. The service now detects
this and logs `RotatedWithoutOverlap` at **error** rather than pretending
everything is fine, but the overlap is gone either way.

### Expected output

```
  Rotated the key-agreement key for did:webvh:Qm…:did.example.com
    new key    : did:webvh:Qm…#z6LSd5hAwQ8c…  (generation 1)
    retiring   : did:webvh:Qm…#key-1          (generation 0, honoured for 60m)
    did.jsonl  : now 2 entries
```

Then, on start:

```
INFO service identity loaded  generation=1  live_generations=2
```

**`live_generations=2` is the whole point.** Confirm:

```bash
did-hosting-daemon --config config.toml identity-list      # stopped
# or, live:
did-hosting-daemon --config config.toml send-trust-task --key admin-key.json \
  --type identity/list/0.1 | jq
```

- Generation 1: `current`, new fragment.
- Generation 0: `retiredAt` set, `expiresAt ≈ retiredAt + 8 days` (or the `--grace` given).

**The behaviour that matters:** a peer whose cached DID document still names the
*old* key can still reach you. Verify by sending from a peer that has not
re-resolved — it should be delivered and acted on, not dropped. The answer is
sealed from the *new* key: a peer whose messaging library does not fetch the
document again when it meets an unknown sender key cannot read it until its
copy expires.

### Failure signatures

| Log | Means |
|---|---|
| `REFUSED to rotate the service identity: … advertises key-agreement key … but the secret store holds a different private key` | The document and the secret store disagree. `identity-rotate-keys` writes both together, so you only see this if a document was published by other means. **The service is still running fine on the old identity** — this is the guard working. |
| `identity rotated WITHOUT a grace period` | The rotation reused the verification-method fragment. See above — the overlap is gone. |
| `service identity unchanged` | The document's kids/mediator/protocols did not actually change. |
| `the DID document lists … as this service's signing key, but the secret store holds a different private key` | At level 2 or 3 the signing key must be the document's `operational` key. Import the VTA bundle again (`import-secrets` picks the key by role and `key_id`) and restart. At boot this stops the service; on a reload the service keeps its current identity. |
| `SIGNING SUSPENDED: the current DID document no longer lists this service's signing key` | A reload found the document naming a signing key (or a key under the kid) the service does not hold — typically a raise to level 2 before the operational key was imported. The service signs nothing and refuses every Trust Task `unavailable`. Import the key the document lists (`import-secrets`) and restart, or publish a document listing the held key; the next reload of a document at least as new resumes signing (a document resolved over the network, with no local log, never resumes: restart). |
| `the DID document read is version N, older than version M already seen; ignored` (reload), or `… is version N, older than version M this service has already seen: it is not used` (start, security alert) | A lagging edge or cache served an older version of the service's own DID, or the log on its web host was replaced by an older copy. Nothing changes on it. If the host catches up, there is nothing to do. If the older document is the intended one, publish it again as a version past M (append entries to its log): on a service whose DID is hosted elsewhere nothing resets the version seen, and `identity-accept-older-log` does not apply. |
| `the history of this service's DID could not be read (…): it keeps the keys and the mediator it has` | The DID's log could not be read or does not verify. What a resolver answers without it could be an older document, so nothing is taken from it: the service goes on, or starts, as last recorded, and reads again every five minutes. Check that the web host serves the DID's whole log. |
| `the version of the DID document read cannot be recorded (…)` (security alert) | The store took no write. The reload is otherwise in effect. Fix the store: a restart before the next good reload would not refuse an older document put back. |
| `the local DID log is at version N, older than version M this service has already seen` (boot refused, security alert) | The service's own hosted log is older than a version it has served — restored from an older backup, a replaced data directory, or tampering. It may list a signing key since retired, so the service will not start on it. Prefer restoring the newer log (or publishing a new version). If the older log is intended, stop the service, run `identity-accept-older-log` (logged as a security alert; it resets the recorded version to the log's), make sure the key it lists is not one you retired, and start the service. |
| `this service hosts its own DID log but cannot read it` / `…but it does not validate…` (boot refused, security alert) | The local copy of the service's own DID log is present but unreadable, corrupt, or names no key this service may sign with. The service will not fall back to a network copy. Restore the log from a backup (then see the row above if it is older), or fix the store. |
| `the identity store's generations cannot be read (…); refusing to start rather than overwrite them` (security alert) | A generation record in the identity keyspace cannot be decoded, the current-generation pointer names no record, or the store could not be read. The service will not start on a partial reading, and writes nothing over the records (they hold the version mark); `identity-rotate-keys` refuses the same way (`the identity generations cannot be read`) before writing anything. Restore the data directory from a backup, or fix or remove the named record by hand (removing it loses its version mark: see the note below). |
| `an operator accepted an older local DID log (identity-accept-older-log)` (security alert, once) | The first boot after `identity-accept-older-log` reports it. The acceptance stays recorded on the identity generation (when, and the versions from and to). If no operator ran it, treat the store as tampered with. |

**Upgrading:** generations recorded before the version mark existed carry none, so the first boot after upgrading cannot tell whether the local DID log is older than one served before. The mark is recorded from that boot on.
| `the DID document gives no readable Ed25519 key for …` | The signing verification method has neither `publicKeyMultibase` nor an Ed25519 OKP `publicKeyJwk`, so the key cannot be checked and is not used. |
| `no identity generation recorded — start the service once…` | The service has never resolved its own DID. Start it once, then rotate. |

### When a running node picks up a rotation published elsewhere

`identity-rotate-keys` runs against a stopped service, which then boots on the new
generation. When a node's DID is instead updated while it runs (a VTA publishing a
new log entry), each node notices on its own trigger — no restart needed:

| Node | Picks the rotation up |
|---|---|
| control plane / daemon | at once, when the new version is registered (`did/register`) |
| server (edge) | at once, when the control plane's sync of its DID arrives |
| witness | within 5 minutes — the identity sweep's reload |
| watcher | within 5 minutes — the identity sweep's reload |

Every node also re-resolves its own DID every 5 minutes as a backstop, so none
of them needs a restart after its DID rotates — the watcher included (before
0.12 it loaded its identity once and needed one). Look for
`service identity rotated — rebuilding listener` (or the witness's and
watcher's equivalents). The rebuilt listener carries the same transports the
node booted with, including TSP and its TSP relationships.

## 2. Restart mid-window — the durability requirement

**This is the requirement the whole design exists for.** Do it while generation 0
is still inside its grace period (`expires_at` in the future).

```bash
# Restart the service.
```

Expect at boot:

```
INFO service identity loaded  generation=1  live_generations=2
```

`live_generations=2` is the whole point: the retired generation's key material
came back from the secret store, so a peer with a stale document can *still*
reach you after a restart. Confirm:

```bash
$BIN --config config.toml send-trust-task --key admin-key.json \
  --type identity/list/0.1 | jq '.generations | length'   # 2
```

If you see `live_generations=1` and only one generation, the retired key material
did not survive — that is a bug, and worth capturing the secret store's contents
(redacted) before doing anything else.

---

## 3. Mediator change — the move and the drain

The one case key overlap cannot cover: peers with a stale document keep
delivering to the **old** mediator. The service moves by itself, with no
restart, when its DID document lists another mediator, and stays connected to
the old one for eight days: a day for cached copies of the document, and seven
for messages the old mediator still holds.

**With `mediator_did` not set** (the document decides): register the DID with
the new mediator, then publish a DID document whose `TSPTransport` and
`DIDCommMessaging` services name it. The next reload (at once on the service
that publishes its own document, within five minutes on the others) moves.
Only a document whose version is proven moves a service, and never one older
than the newest it has seen: a `did:webvh` or a `did:webs` proves it by its log.
A `did:web` cannot, so a service with one stays where it is, health shows
`mediatorNotProven`, and `mediator_did` has to be set. The same warning on a
`did:webvh` or a `did:webs` means that its log has never been read yet.

**With `mediator_did` set**, the config wins: the service stays on the pinned
mediator, logs an error, and `GET /api/health` shows
`"warnings": ["mediatorPinned"]`. Setup used to write the setting, so nodes set
up before that have it. Remove the line and restart once to follow the document
from then on; or change it and restart, and the old mediator is drained all the
same. The `health` command names the mediator chosen, and whether the config or
the document chose it. The one a running service uses is in the console under
**Settings**, and in the log line `messaging service started`.

Expect:

```
INFO moving to another mediator from=did:web:old… to=did:web:new…
INFO DIDComm listener rebuilt on the new identity
INFO connecting to the old mediator to drain messages from peers with a stale DID document
     mediator=did:web:old… until=…
```

The service first opens a trial session at the new mediator. If that does not
connect within 30 seconds nothing changes: it stays on the old mediator, health
shows `mediatorUnreachable`, and it goes on trying. That holds at start-up too:
a service whose document changed while it was down starts on the mediator it
used last. `mediatorDown` in health is another matter: the mediator in use has
not been connected for a minute. `didDocumentUnread` beside it says that the
service cannot read its own DID document, or the history that proves it current:
a mediator that is served an older document refuses the login, so look at the
host of the DID first. A document that lists different mediators for TSP and
DIDComm shows `mediatorsDiffer`; TSP's is used.

**A first start trusts the resolver.** A service that has recorded no version of
its DID document has nothing to compare one with. When the history cannot be read
then, the service takes the document the resolver answers with, which may be an
older one: its keys and its mediator. Make sure the DID's log is reachable at the
first start, or set `mediator_did`.

**Verify the thing that actually matters:** have a peer that still holds the old
document send you a message *after* the move. It lands at the old mediator, and
the drain should pick it up **and reply**. A reply proves the drain is a real
listener and not a one-way sink.

When the time is up:

```
INFO old-mediator drain stopped mediator=did:web:old… over=true
```

A restart before then connects to the old mediator again. Retiring an old key
generation early (§4) does not end the drain: it decrypts with the keys still
live, and a withdrawal of the service's keys does end it.

### Prerequisite the drain cannot fix

Your DID must **still be registered** with the old mediator. If it has been
deregistered, the old mediator refuses the connection and those queued messages
are unrecoverable:

```
WARN could not connect to the old mediator to drain it: … If the DID has been
     deregistered from that mediator, they cannot be recovered.
```

At most four old mediators are drained at once. A fifth move within the eight
days gives up the one that would end first, with an error in the log.

So: **do not deregister from the old mediator until its drain has stopped.**

---

## 4. The kill switch

### Live (the one that matters for a compromise)

UI → **Settings → Key Generations → Retire now** (the console asks for a
stepped-up session first), or, from a shell on a control plane or daemon:

```bash
$BIN --config config.toml send-trust-task --key admin-key.json \
  --type identity/retire/0.1 --payload '{"generationId": 0}'
# → {"generationId": 0, "droppedAt": "…"}
```

A document signed by the admin's own key and sent without a browser session is
authorised by its proof alone; the console's step-up applies only to bearer
sessions.

This runs **in-process**: the key is gone from the running secrets resolver,
which the listener reads its keys from, before the reply is written. The
listener keeps its connection. Verify it actually stopped
being honoured — a peer still encrypting to the old key should now fail, and:

```bash
$BIN --config config.toml send-trust-task --key admin-key.json \
  --type identity/list/0.1 | jq '.generations | length'   # 1
```

Retiring the **current** generation is refused
(`did-management/identity/retire:current`: it is the key the service is
actively using), and so is a generation it does not honour
(`did-management/identity/retire:notFound`).

An edge, witness or watcher has no live kill switch: stop it and use the
offline command below (the witness and watcher have none, so for them publish a
new DID version and let the generation expire, with `rotation_grace_period =
"0"` for an immediate cut-over).

### Offline (stopped service)

```bash
did-hosting-daemon --config config.toml identity-list
did-hosting-daemon --config config.toml identity-retire-now --generation 0
```

The store is exclusively locked, so this needs the service **stopped**. A running
service that shares the store also reconciles within one sweep (60s) and drops the
key.

---

## 5. Expiry

Leave generation 0 alone for `rotation_grace_period` (eight days when not set; set
`[identity] rotation_grace_period = "3m"` to test quickly).

Within 60s of expiry:

```
INFO identity generation expired — its key material is no longer honoured  id=0
```

`identity/list/0.1` drops to one generation. A peer still encrypting to the old
key now fails — as intended.

---

## 6. Raising the service's DID to level 2

Key assurance level 2 separates the service's keys by role
(VTI-KEY-070 onward). The VTA keeps the `attestation` and `update` keys. The
service holds its `operational` keys (Ed25519 and, at a hybrid posture, ML-DSA)
and its `messaging` keys (X25519 and, at a hybrid posture, ML-KEM-1024). From
then on the service never signs its own DID log. The VTA signs each new
version, and the service publishes it.

The order matters: **store the keys first, then the log.** The service picks
each key by the kid its DID document names. If a document names an
operational key the secret store does not hold, the service suspends signing
as soon as it reads that document. `identity-import-log` refuses such a
document.

```bash
# 1. Raise the DID at the VTA. --previous-keys keep leaves the level-1 keys
#    resolvable to the VTA. The service publishes the new log itself
#    (selfPublish), in step 3.
pnm did-mgmt dids upgrade --did <server_did> --previous-keys keep \
  --acknowledge-holder-break [--layout …]
#    pnm does not print the log. Fetch it (every entry, from the first). If the
#    log names witnesses, also save its witness proofs as did-witness.json.
pnm did-mgmt dids get-log <server_did> --out did.jsonl

# Service STOPPED from here. A local store is exclusively locked while the
# service runs; a remote one (Redis, DynamoDB, Firestore, Cosmos DB) is not,
# so stop every process using it first.

# 2. Store every key of the raised identity. Either sealed (preferred). On
#    this host, make the request; pnm keeps its seed in
#    ~/.config/pnm/bootstrap-secrets/<bundle id>.v2.key and prints the bundle id:
pnm bootstrap request --out bootstrap-request.json
#    where the VTA's administrator works (the digest is printed on stderr):
pnm keys bundle <context> --recipient bootstrap-request.json > bundle.armor
#    and on this host again. Delete the seed once the import has succeeded.
$BIN --config config.toml import-sealed --bundle bundle.armor \
  --expect-digest <digest> --force \
  --seed ~/.config/pnm/bootstrap-secrets/<bundle id>.v2.key
#    or as a base64url secrets bundle (the vta/contexts/secrets task):
$BIN --config config.toml import-secrets --vta-bundle <bundle> --force

# 3. Publish the raised document.
$BIN --config config.toml identity-import-log --did-log did.jsonl \
  [--did-witness did-witness.json]

# 4. Start the service.
```

**Do not raise a DID the VTA publishes at this service this way** (one given to
`pnm did-mgmt dids register`, see [Going hybrid while the service
runs](#going-hybrid-while-the-service-runs)). The VTA then publishes the raised
document to the running service before the service holds its new keys, and the
service stops signing. Raise it before you register it.

**Keep the seal post-quantum.** `pnm bootstrap request` asks for a hybrid seal
(X-Wing: X25519 with ML-KEM-768) by default. `--classical` asks for X25519
alone. Whoever keeps a copy of such a bundle can open it once X25519 is broken,
and has every private key in it, ML-DSA and ML-KEM ones too: their
post-quantum strength is then only that of the seal. So use `--classical` only
for a tool that cannot open the default. The name pnm gives the seed file
(`.v2.key`) records the seal asked for, and `import-sealed` then takes no other;
under another name it takes a classical bundle with a warning. So keep the name.

Both forms of step 2 list every key they store, by role, type and kid.

- **Whose keys.** A bundle for another DID than `server_did` is refused.
  Pass `--new-identity` only when the service is taking that identity (set
  `server_did` to it first).
- **The JWT key and the VTA credential.** When the bundle is the held
  identity's, both are kept. `--rotate-jwt-key` replaces the JWT key (which
  signs every console session out), and `--jwt-key` sets it. A bundle the
  service cannot tie to the held keys gets a fresh JWT key and no credential.
- **Which keys.** Only operational and messaging keys are stored. The whole
  bundle is refused (VTI-VTA-033) if it carries a key the document binds to
  `attestation` or `update`, a key the hosted log commits to in
  `nextKeyHashes`, or a key the hosted log lists in `updateKeys`. At level 1
  the document's own signing key is the update key, which is the one
  exception. At level 2 the hosted log must be readable (service stopped,
  on the node that hosts the DID), or nothing is stored. A bundle staged
  ahead of its document is checked again in step 3, against the roles of
  the new log.
- **Replaced key-agreement keys are retired.** They are kept in the retired
  set until the rotation grace period passes. Until then they decrypt, as
  decrypt-only keys loaded beside the current generation. Then they stop
  decrypting, and the next import or rotation prunes them. Replaced signing
  keys are not kept, because retired keys only decrypt. A key the bundle
  gives under a retired key-agreement kid with other material is refused,
  because a kid names one key.
- **Taking a new identity.** `--new-identity`, or a bare `--signing-key` and
  `--ka-key` pair, carries the retired key-agreement keys over, so messages in
  flight to the previous DID still decrypt until each key's grace period ends.
  The previous identity's *current* key-agreement key is not carried over: it
  stops decrypting at once. To give it an overlap, rotate it first.
- **Re-key under new kids.** A key re-issued under the kid of the key it
  replaces cannot be kept beside it, so the old key stops decrypting at
  once. Ask the VTA for keys under new fragments.
- **Unreadable secrets.** If the held secrets cannot be read, the import is
  refused. `--force` only overwrites secrets it can read.
  `--discard-unreadable` replaces unreadable ones, and keeps nothing they
  held.

A post-quantum key is sealed only to a post-quantum (v2) request. The local
document is still the level-1 one at this point, so the bundle need not hold
the keys that document lists. In that case the import keeps the held pair
and stores the bundle's keys next to it:

```
  The bundle does not hold the keys <did>'s current DID document lists (…).
  Keeping the current keys, and storing the bundle's beside them: publish the document that names them with `identity-import-log`.
    Operational Ed25519  <did>#…
    Operational MlDsa65  <did>#…
    Messaging X25519  <did>#…
    Messaging MlKem1024  <did>#…
```

Step 3 checks these things:

- the file is a valid log for `server_did`, witnessed if it names witnesses,
  and its last entry does not deactivate the DID;
- it extends the log this store holds, with every earlier entry identical;
- it is newer than any version this service has seen;
- on a server or daemon, it extends every history this store has served for
  the DID (its high-water marks);
- the secret store holds the keys the new document names: the operational
  Ed25519 key, the key-agreement key (whose public key the document must
  give), and every key listed under `keyRoles.messaging`, ML-KEM included;
- no key the secret store holds is one the new log makes an `attestation` or
  `update` key (VTI-KEY-114). This covers operating keys, the legacy signing
  and key-agreement keys, and retired keys.

Only then does it write the log, the slot's record and, on a server or
daemon, the high-water mark, in one write, where `bootstrap-did` put the
first version. Witness proofs of the old log are removed when the new log
has none. A later sync or backup restore carrying the older log is then
refused, as any rollback is.

Who serves the new version:

- **Control plane or daemon.** The import records that the version is still
  to be sent. At the next start the control plane queues it to every
  registered server and watcher, in the same write that clears the record. A
  start that fails before that write queues it next time.
- **Standalone server.** It serves its own DID itself. If a control plane
  also hosts the DID, import the log there too. Otherwise the control plane
  holds the older version, and this server now refuses it.

```
  Imported the DID log for <did>.
    version        : 2 (was 1)
    signs with     : <did>#<ed25519 operational key>
    decrypts with  : <did>#<x25519 messaging key>
    key assurance  : level 2 or 3 (keys separated by role)

  Start the service: it reads the new document at boot.
  At that start it queues the new version to every registered server and
  watcher, which serve it once their sync is applied.
```

**Verify:**

- `identity/list/0.1` reports the operational Ed25519 kid as `signingKeyId`
  and the messaging X25519 kid as `keyAgreementKeyId`.
- No `SIGNING SUSPENDED` line appears in the log.
- Wallet sign-in completes through the operational exchange (`claim/0.4`,
  `prove/0.6`, `respond/0.4`).
- A wallet that still asks for the attested versions (`claim/0.2`, `prove/0.3`)
  is answered `unsupportedVersion`. That is expected at level 2, not a failure.

When the document lists both an ML-DSA-65 and an Ed25519 operational key, the
service signs Trust Tasks with both (a proof set) in every reply, a sign-in
step included, whoever asked. A request carries both always at `pq`, always to a
`pq` peer, and to a `hybrid` one once that peer has sent a set itself; any other
request carries one Ed25519 proof. If the service does not hold the ML-DSA-65
key its document lists, it does not sign what needs a set, and so refuses tasks
until it does (`this service holds no ML-DSA-65 key its DID document lists`):
import the key.
At `hybrid` it also requires the post-quantum proof of a peer that publishes the
key for one; at `pq` it requires one of everybody, so a `did:key` can no
longer use `send-trust-task` or `fetch-metrics`
([a DID that can](sending-trust-tasks.md#a-did-with-a-post-quantum-key)).
So raise the posture last: first every hosting node, then the
VTAs, wallets and other callers, runs a release that sends and accepts proof
sets. A client that cannot read one loses this service's answers the moment its
document lists the ML-DSA key. A caller that lists an ML-DSA key and
still sends one Ed25519 proof is refused with `proofInvalid`; `dids posture
classical` undoes it without a restart. If a peer goes back to a release that
cannot read a set, stop this service and run `identity-proof-sets --forget
<its DID>`. The VTAs and the browser plugin at `VTI-Fig` do not read proof sets:
do not raise a service they use.

It loads every messaging key for decryption: X25519, ML-KEM-1024 (DIDComm
`env=pq-hybrid`) and `MLKEM768-X25519` (X-Wing, TSP). The ML-DSA-65
operational key the document lists under `authentication` (and
`keyRoles.operational`) is loaded too, so TSP signs hybrid; it is withheld
with the signing key whenever signing is suspended.

**Post-quantum messaging.** Before `dids posture hybrid`, check that the
service holds every key the document will advertise. At boot and at every
reload the service compares what it holds with what its document
advertises:

- a `DIDCommMessaging` service accepting `didcomm/v2;env=pq-hybrid` needs the
  secret of every ML-KEM-1024 `keyAgreement` key;
- a `TSPTransport` service needs the secret of the key its `encryptionKey`
  names, or of the first `MLKEM768-X25519` `keyAgreement` key;
- every ML-DSA operational key needs its secret.

A key it does not hold degrades health (`/health` or `/api/health` answers `503
degraded`, `/readyz` says `degraded`, and `identity/list/0.1` names it under
`ext."vnd.affinidi.webvh".outOfOrder`) and
logs, with `security_alert = true`:

```
the DID document advertises keys this service does not hold: … Store them: run,
with the service stopped, `import-secrets --vta-bundle <bundle> --force` with the
VTA's bundle for this DID, then publish the document (`identity-import-log`) or
restart.
```

A revoked method is never required. Health comes back at the next reload
that finds the key held.

**Rotating only the post-quantum keys.** When the VTA re-keys the ML-KEM-1024
or `MLKEM768-X25519` key (or the ML-DSA operational key) and the X25519 and
Ed25519 keys stay, the service does not rotate a generation. It reports
`KeySetChanged`, reloads the new keys from the secret store into the
resolver the listener shares, and keeps the websocket. A key-agreement key
the document no longer lists, and the store no longer holds, is held over to
decrypt only for `[identity] rotation_grace_period`, unless it is revoked. Run
step 2 (store the new keys) before step 3 (publish the document), as for any
rotation. The log line:

```
the DID document's key-agreement or post-quantum signing keys changed; reloaded in place
(no rotation, no listener rebuild) generation=… held_over=…
```

**TSP decryption with held keys.** TSP receive tries every X25519 and
`MLKEM768-X25519` key the document lists. A held key the document does not
list (held over after a re-key, staged ahead of its document, a retired
generation's) is named to the messaging SDK
(`profile_set_tsp_decryption_kids`), so a peer that sealed to it while its
cached document still listed it is still read. The list is computed from the
live set only, so a revoked key is never named, and it is set again after
every reload, sweep, early retirement and revocation purge.

**Every new connection has the list before its first TSP frame.** Each
listener (the main one and every drain) runs an on-connect hook
(affinidi-messaging-didcomm-service 0.48.1): on every new listener ATM — the
first connect, every restart, every rebuild — the hook registers the
connection and names the list after the websocket opens and before the
listener unpacks or acknowledges any TSP frame. TSP frames that arrive
meanwhile wait at the mediator. So no TSP frame sealed to a held key is lost
to a connection that has not named it yet. A websocket reconnect inside the
SDK keeps the same ATM and the list set on it. If the hook cannot register
the connection, the connect attempt fails and the listener retries: it never
receives without the list. A rotation on the same mediator and transports
does not rebuild the listener (the new keys reach it through the shared
resolver).

**A short overlap for the old messaging key.** `identity-import-log` runs
against a stopped service, and boot adopts the new document in place. The
level-1 X25519 key that step 2 replaced is kept in the retired set until
`[identity] rotation_grace_period` after step 2 ran. Until then the service
loads it as a decrypt-only key, so peers whose cached document still names it
can reach the service. It never signs and is in no DID document. After that
time the identity sweep stops it decrypting. The sweep never writes the secret
store, so the stored entry is pruned by the next import or rotation; it is not
loaded meanwhile. A peer that has not re-resolved by then (at most the DID
cache TTL) cannot reach the service until it does. Run steps 2 to 4 within the
grace period, or raise it for the raise.

**No overlap for a revoked key.** A key the DID log marks `revoked`, in any
entry, is refused at every use, decryption included, and never given a grace
period. One module (`did_hosting_common::server::revocation`) owns this, and
every path that uses a held key goes through it:

- **Where a key lives.** The key is deleted from every place the secret store
  holds one: the current signing and key-agreement keys, the retired set, the
  held-over keys, and the extra keys (`operating_keys`: an extra
  key-agreement key, the X25519 key held before a raise, an ML-KEM key). The
  generation record of a revoked key-agreement key is deleted too. This
  happens at start, on every reload whatever its outcome (a document that
  cannot be read or is not followed included), and on every import or
  rotation. A stored key that cannot be decoded is deleted when the public
  key stored beside it is revoked; one that names no public key is kept,
  never loaded, and logged as unverifiable.
- **The current key.** A revoked current signing or key-agreement key is
  deleted, never kept. The service suspends signing at once: every Trust
  Task is refused `unavailable` (by an edge with a bare `503`; an edge or a
  watcher still applies a sync of its own DID), `/api/health` (`/health` on
  the daemon) reports `degraded`, and a `security_alert` names the fix. No later document
  alone resumes signing. It resumes without a restart only when a reload moves
  on to the keys that replace the revoked one and every key the document
  advertises is held, as when a runtime key pull brings them; a suspension for
  any other reason stays. Otherwise fix it by importing a new identity: get a bundle from the
  VTA for keys the DID log lists, run `import-secrets --vta-bundle <bundle>
  --force` with the service stopped, then start it. Until then, after a
  restart the identity does not load: the control plane refuses to start
  (it cannot run unsigned), and the server, witness, watcher and daemon start
  without an identity, log why, and report `degraded` on their health
  endpoint: a service with `server_did` set and no identity loaded is never
  `ok`. The `health` CLI reports the deleted key as absent. Every CLI door
  refuses the key as well: `identity-rotate-keys`, `identity-scid-alias`,
  `export-sealed`, `bootstrap-did`.
- **No key-agreement key.** An identity that loads with no secret for its
  current key-agreement key (deleted as revoked, never imported, or a
  document that gave no key to match it) stays up but degraded until a
  runtime key pull brings the key or a restart onto a store that holds it: health reports `degraded`, a
  `security_alert` names the fix, and no DIDComm or TSP message addressed to
  the service can be decrypted, so none is answered.
- **Exports.** `export-sealed` leaves out a revoked extra key, and refuses
  when the signing or key-agreement key is revoked, or deleted. The sealing
  step itself refuses a revoked key, whatever its caller checked.
- **A document that cannot be read.** The CLI doors (`import-secrets`,
  `import-sealed`, `export-sealed`, `bootstrap-did`, `recreate-did`, on
  every service that has them) read the identity's
  current DID document from the log this store hosts. A log is the
  identity's only when the DID it names is the identity's, SCID and host
  included: two root DIDs on different hosts share `.well-known`, and one's
  log is never read as the other's. For a DID whose log it does not host,
  they resolve it, and refuse when it does not resolve
  within ten seconds: a revocation published since the service last read
  its log would otherwise pass. `--offline` accepts the revocations the
  service remembers alone, with a warning. An import is checked against the
  DID log of the identity it imports (a first import, before `server_did`
  is set, included), and against the configured `server_did`'s too when it
  names another DID. Minting the service's own DID afresh at its own path on
  its own host (a first `bootstrap-did`) needs no `--offline`, and says so:
  there is no published log left to read. `recreate-did` first remembers
  every revocation the log it replaces states, and refuses if that log does
  not validate; then it checks the keys it would mint over against that log
  and the remembered set, and a revoked key refuses with nothing removed.
- **What the service remembers.** The service remembers every revocation it
  sees in its identity store, one row per key (`identity:revoked:<key>`). The
  key stays refused after a later entry drops the revoked method, and on a
  service that does not host its own log. Rows are only ever added: a backup
  carries them, and a restore, even of an older backup, adds its rows and
  deletes none.
- **Fail closed.** If the remembered set cannot be read, the identity does
  not load at start, and `import-secrets`, `import-sealed`, `export-sealed`,
  `identity-rotate-keys` and `bootstrap-did` refuse. The same holds for a
  hosted log that is present but does not validate: what it revokes is
  unknown, never "nothing". A reload that cannot read either still drops
  from memory every key the document revokes first, then fails. While the
  hosted log does not validate, deleting revoked keys from the secret store
  waits (they stay out of memory), and `identity-import-log` refuses to
  extend it. Restore the log from a backup (§1, failure signatures: `…but it
  does not validate…`), then run `identity-import-log` with the VTA's
  current `did.jsonl` if it is newer; the next reload or start deletes the
  revoked keys.
- **One writer at a time.** The CLI commands that write keys
  (`import-secrets`, `import-sealed`, `identity-import-log`,
  `identity-rotate-keys`, `identity-scid-alias`) must not run while the
  service runs against the same store and secret store. A local fjall store
  enforces this with its lock; a shared remote store (Redis, DynamoDB,
  Firestore, Cosmos DB) and a remote secret store do not. There, stop every
  instance first: a CLI write racing the service's revocation purge can
  write back a key the purge just deleted, until the next reload deletes it
  again.
- **What counts as proof.** A key is deleted only when the DID's own history,
  validated by this service, revokes it (did:webvh and its did:scid form, the
  did:webs event log), or on its owner's authenticated instruction (the VTA's
  signed withdrawal, an operator's command). Anything else suspends the key
  instead: see [below](#a-suspended-key). Documents are always read from this
  service's store or resolved and verified in its own process; no setting makes
  it take them from a remote resolver.
- **How a revoked key is recognised.** By its key material, whichever form the
  document gives it in: `publicKeyMultibase`, `publicKeyJwk` (the form of
  every did:webs key), `publicKeyBase58` or `publicKeyHex`, for every key type
  the service holds, the post-quantum ones included.
- **A revoked key that cannot be read.** A method marked `revoked` whose public
  key is missing, malformed or in another form revokes a key, but which one is
  unknown. What follows depends on the document: see
  [below](#an-unreadable-revocation).

#### An unreadable revocation

**In a validated history** (did:webvh, did:scid, did:webs) the service uses only
the keys the latest entry clears: those it publishes, in a readable form, on a
method that is not `revoked`. It loads, signs with and exports only these.

- Any other held key is **suspended**, not deleted: a `KEY SUSPENDED` alert names
  it, and it is remembered (`identity:uncleared:<key>`, carried by a backup). A
  replaced key-agreement key is one of them, so a rotation gets no grace period
  while the history has such a method.
- A `security_alert` (`UNREADABLE REVOCATION`) names the method and the way
  back. It is raised once per start, and again only if the methods change.
- Only key material counts. A published method with the same id as the
  unreadable one neither revokes a key nor clears one.
- A key revoked in a readable form stays revoked, though a later entry
  publishes it again.
- If the held signing key is not cleared, the identity does not load at start
  (a running service stops signing), and the log says how to recover.

To recover, append an entry to the DID log. No new DID is needed, and the
unreadable method can stay in the older entries:

```sh
# 1. Have the DID's VTA write an entry that publishes the held keys on methods
#    that are not revoked, with publicKeyMultibase. Or, for new keys: store them
#    first (import-secrets / import-sealed). They are stored suspended, and the
#    import says so.
# 2. A service that hosts its own log, STOPPED:
$BIN --config config.toml identity-import-log --did-log did.jsonl
# 3. Start the service. The keys the entry publishes are used again.
```

`identity-import-log` works while every held key is suspended: it signs nothing
and judges the held keys by the new log. A running service picks such an entry
up at its next reload when it hosts the log; one that resolves its DID over the
network needs a restart to sign again.

**In an unverified document** (did:web), anyone serving it could write such a
method, so it stops nothing: a `security_alert` (`UNREADABLE REVOCATION`) names
it, and the keys that could be read are suspended.

#### A suspended key

A did:web document has no history and no signature: whoever serves it can mark
this service's own keys `revoked`. The service does not delete a key on such a
report. It **suspends** it:

- Every path that refuses a revoked key refuses a suspended one, from the
  moment the document is read: signing, decryption, import, export, minting.
  A suspended current key also suspends signing, with health `degraded`, as
  for a revoked one.
- The key stays in the secret store. A suspended retired or held-over key
  still leaves it when its grace period ends, as any retired key does, or when
  you retire it.
- A `security_alert` (`KEY SUSPENDED`) names the key. It is remembered in the
  identity store apart from the revoked keys (`identity:suspended:<key>`), so a
  restart keeps it suspended, though the document may no longer say so. A
  backup carries it, and a restore adds the backup's suspensions and lifts
  none: restoring a backup taken before you lifted one suspends that key again.
- If the key is later revoked by a validated history, it is deleted, and can
  no longer be lifted.
- A suspension that cannot be read refuses to start, like an unreadable
  revoked set.

Nothing lifts such a suspension but an operator, on the service's own host:

```sh
# 1. Find out who changed the document. If the report is true, do not lift:
#    import a new key set (import-secrets / import-sealed), publish it, start.
# 2. If it is false, correct the served document first.
# 3. Service STOPPED:
$BIN --config config.toml identity-lift-suspension                  # list
$BIN --config config.toml identity-lift-suspension --key <multikey> # lift one
# 4. Start the service.
```

The command exists on every service (control plane, server, daemon, witness,
watcher). It refuses while the current document still marks the key revoked, or
cannot be read (`--offline` accepts that, and the service suspends the key
again if the document still revokes it), and for a key revoked on verified
evidence or refused by a halt (§7).

Keys a release before this one remembered as revoked stay revoked, those a
did:web document reported included: which evidence it had was not recorded.
Such a key was already deleted; import a new key set. An older release does
not know suspensions: do not downgrade while a key is suspended.

Serve a did:web identity only from a host you control, or use did:webvh.

### Failure signatures

| Output | Means |
|---|---|
| `KEY SUSPENDED: a DID document this service cannot verify …`, or `the <key> is suspended: …` | An unverified (did:web) document marks the key revoked. It is refused and kept: see [A suspended key](#a-suspended-key). |
| `UNREADABLE REVOCATION: a DID document this service cannot verify …` | An unverified (did:web) document marks a method revoked whose public key cannot be read. No key is refused for it and nothing stops. Check who changed the served document, and correct it; if one of this service's keys is meant, import a new key set. |
| `UNREADABLE REVOCATION: the DID's own history marks …`, or `… refusing to start. To recover, append an entry …` | The validated history revokes a key that cannot be read. Only keys the latest entry publishes are used; the others are suspended, and kept. Append an entry that publishes them: see [An unreadable revocation](#an-unreadable-revocation). |
| `a suspended key's row names no key …` | The identity store is damaged, so which key is suspended is unknown, and nothing loads. Restore the store from a backup. |
| `the secret store does not hold <kid>, which the new DID document names as this service's signing (operational) key … Run, with the service stopped: $BIN import-secrets --vta-bundle <bundle> --force` | Step 2 was skipped, or the bundle came from another context or identity. Run step 2 (either form), then step 3 again. Nothing was written. |
| `… names as this service's key-agreement (messaging) key …` or `… as this service's messaging key …` | As above, for a messaging key (the ML-KEM one included). If the reason is `the document gives no public key for it`, the document cannot be checked. Ask the VTA for a document that publishes it. |
| `the secret store holds <kid>, which the new DID log makes an attestation key` (or `an update key`) | The secret store holds a key that must stay at the VTA (VTI-KEY-114). Re-import only the operational and messaging keys (step 2 with a bundle of those), then run step 3 again. Nothing was written. |
| `the DID log deactivates <did>` | The file deactivates the DID. A deactivated DID is not imported as the service's identity. |
| `this store has served a history of the DID that the log does not extend …` (server or daemon) | The store has served a later or different history of the DID than this file extends. Do not force it. Find out which log is authentic. |
| `the DID log is at version N, not newer than version M this service already holds or has seen` | This version is already imported, or the file is an older copy. Nothing to do, or get the newer log from the VTA. |
| `did.jsonl is not an extension of the hosted log (… or the shared history differs); refusing a rollback or fork` | The file's earlier entries differ from the log this store holds. Either the VTA signed from another copy of the log, or the file is not this service's history. Do not force it. Find out which log is authentic. |
| `the DID log is for <did>, not this service's DID <server_did>` | The file is another DID's log. Check `server_did` in `config.toml` and the `--did` you raised. |
| `this store holds no DID log for <did>` | This store does not host the service's own log (or its record), so there is nothing to extend. Run the command on the node that hosts it (control plane or daemon). |
| `the DID log does not verify: …` | The file is truncated or altered, or a witness proof is missing or wrong. Get the log again, with its `did-witness.json` if it names witnesses. |
| `the secrets bundle carries <kid>, which the DID document binds to a role whose keys never leave the VTA` or `… which <did>'s DID log authorises as an update key` | The bundle holds an `attestation` or `update` key. Those keys must stay at the VTA (VTI-VTA-033). Nothing was stored. Ask the VTA for a bundle of the service's own context. |
| `… DID document separates keys by role, but its hosted DID log cannot be read (…)` | At level 2 the bundle is checked against the hosted log's update keys, and the log could not be read. Stop the service (its store is locked while it runs) and run the import on the node that hosts the DID. Nothing was stored. |
| `the held secrets cannot be read: … run again with --discard-unreadable` | The secret store holds secrets this build cannot read. Fix the backend if you can. Pass `--discard-unreadable` only if they are lost for good. |
| `the bundle is for <did>, and this service's DID (server_did) is …` | The bundle is another identity's. If the service is taking that identity, set `server_did` to it and pass `--new-identity`. |
| `refusing to seal post-quantum keys under X25519 alone` (`export-sealed`) | After the raise, the service holds post-quantum keys. Ask the receiver for a post-quantum (v2) bootstrap request. |

---

### Going hybrid while the service runs

A service at level 2 that fetches its keys from the VTA
([§7](#7-fetching-the-keys-from-the-vta-at-runtime)) can take post-quantum keys
without a stop. The VTA publishes the new document to the service itself, and
the service then fetches the keys the document lists:

```bash
# 1. Let the VTA publish this DID at this service: register the service as a
#    hosting server under its own DID, then hand its DID over to it.
pnm did-mgmt servers add --id <name> --did <server_did>
pnm did-mgmt dids register --did <server_did> --server <name> --force
# 2. Change the posture. The DID stays usable for classical peers.
pnm did-mgmt dids posture hybrid --did <server_did> --acknowledge-holder-break
```

Look for `coverage restored` in the log. Between the new document and the fetched
keys (about 20 seconds) the service may miss messages and `/health` is degraded;
peers send again. The service's Trust Task proofs stay Ed25519.

From then on the VTA publishes every change to this DID, and you no longer import
`did.jsonl` by hand.

---

## 7. Fetching the keys from the VTA at runtime

A control plane, daemon, server, witness or watcher provisioned online holds a VTA credential
(`ServerSecrets.vta_credential`: the context-scoped admin its setup minted).
When a reload finds keys its DID document lists and it does not hold — a
rotation it refused for want of the new key, a coverage gap, a signing key the
document lists and the secret store lacks — it asks its VTA for them with
`vta/contexts/secrets` instead of waiting for an `import-secrets`. The
fetch runs on its own tick (`identity-key-pull` on the control plane; the
key pull task on a server, witness or watcher), never inside the reload, on the transport the
VTA's DID document advertises (TSP, then DIDComm, then REST).

**Which version.** On the same session, the service first reads the VTA's
signed discovery answer, then asks:

- **`vta/contexts/secrets/2.0` whenever the VTA serves it.** The keys arrive
  sealed (sealed transfer v3, ML-KEM-1024) to a fresh key the request names,
  so a hybrid key set (ML-DSA-65, ML-KEM-1024, X-Wing) is pulled at runtime.
- **`vta/contexts/secrets/1.0` only when the DID document lists classical keys
  alone** (Ed25519, X25519, P-256) and the VTA serves no 2.0. 1.0 carries keys
  in the clear inside the authenticated channel, so a hybrid document is never
  asked over it: against a VTA without 2.0 the service asks nothing, and the
  key set comes offline (`import-sealed`, §6). Look for `the VTA serves no
  vta/contexts/secrets/2.0` in the log.
- **Never 1.0 again for a context once asked with 2.0**, whatever the answer,
  or if none came. This is recorded in the store before the request is sent,
  and carried by a backup.
- A VTA serving neither version is not asked; the attempt counts as refused.

```toml
[vta]
context_id = "my-service"        # the context whose DID is this service's

[identity.key_pull]
enabled = true                   # default; nothing happens without a credential
interval_secs = 0                # default: fetch only when keys are missing
timeout_secs = 30                # one fetch, connection included
max_attempts = 6                 # per set of missing keys; see "cannot be read" below
backoff_secs = 30                # doubled after each failure…
backoff_max_secs = 3600          # …up to this
```

**One context per service.** `context_id` must name the context whose DID is this
service's. A context has one DID, the first one minted in it. Two services in one
context would both ask for the keys of that DID, and a VTA that withdraws it would
stop both. Online setup asks the VTA and writes `context_id` only when the DID is
the one it just minted; otherwise it says what to do. A service set up by an
earlier version has no `context_id`, and logs `the runtime key pull is off` at
start. To turn the pull on, compare `pnm contexts get <id>` with `server_did`, set
`context_id`, and restart. A service set up offline has no VTA credential and
fetches nothing; bring its keys with `import-sealed`. A self-managed
daemon needs no `context_id`.

A 1.0 reply is believed only if its proof verifies and is the VTA's own, it is
addressed to the credential's DID, it was issued within 5 minutes of now, and
its payload matches the pinned `vta/contexts/secrets/1.0` response schema. A
2.0 reply is bound to its request, verified (with an ML-DSA proof when the
VTA's DID lists an ML-DSA authentication key) and opened by `vta-sdk` before
the service reads it. What the service does with the answer:

| Answer | What the service does |
|---|---|
| A bundle of classical keys (Ed25519, X25519, P-256) | Installs it through the same path as `import-secrets --vta-bundle` (checked against the current document and the hosted log, revoked keys refused, the document no older than the version the service follows), then reloads. Look for `keys fetched from the VTA and installed`, then `service identity rotated`. It also remembers that this context holds the service's DID. |
| A bundle with nothing the service lacks | Counted as an attempt and backed off like a failure: a VTA that will not release a key is asked at most `max_attempts` times. |
| A 1.0 bundle with **any** post-quantum key | Installs nothing, and logs a security alert. 1.0 carries keys in the clear, so post-quantum keys come offline: `import-sealed` (§6), or upgrade the VTA to serve `vta/contexts/secrets/2.0`. Health stays degraded while the document advertises keys the service does not hold. |
| A 2.0 release | Installed whole or not at all, under the rotation lock. It must match the DID document, read fresh (every `active` key listed in it, every key it lists with its public key), and its `bundleVersion` must be no lower than the highest installed (`a lower bundleVersion`: refused with a security alert). Any key in it that the service has revoked, or refused when it halted, or that is suspended until an operator decides (`identity-lift-suspension`), refuses the whole release. A `staged` or `retiring` key that is only [not cleared](#an-unreadable-revocation) is stored, suspended until an entry publishes it. `active` keys are installed through the same path as an import; `staged` keys the document does not list yet are installed to decrypt only (they never sign); `retiring` key-agreement keys are kept to decrypt only until their `holdUntil` (a later one extends it), and a retiring signing key is not kept. Where the release gives another signing key as `active` than the one the document lists first, the service signs with that one, and a signing key it leaves out leaves the secret store without counting as revoked. A release that carries, in no state, a key the service holds as active and its document still lists is **incomplete**, an empty one above all: nothing is withdrawn, every held key stays, the `bundleVersion` is not recorded, and the VTA is asked again at the backoff with no limit on the attempts (look for `sealed release is incomplete`). The `active` keys it brings are installed beside the held ones. See [A release that lacks a key](#a-release-that-lacks-a-key). A key the DID log revokes is refused and destroyed all the same. Otherwise, on a **higher** `bundleVersion`, held keys the release omits are withdrawn: remembered revoked and destroyed at once (look for `no longer carries`). Which ones depends on the release itself: one that carries any `staged` or `retiring` key was made to the holder of record and withdraws every held key it omits; any other (all `active`, or empty) withdraws only the held active keys it omits, and never a staged key, a key still held to decrypt before its `holdUntil`, or, for a DID whose history can be verified, a key the document has moved on from (a did:web document cannot be verified, so there an omitted signing or key-agreement key is withdrawn whatever the document says). A release that cannot be installed withdraws nothing. When a withdrawn key is the current key-agreement or signing key, signing stops until the reload has moved on to the keys that replace it, all held; no restart is needed. If the secret store cannot be written, the withdrawn keys leave memory at once and the next attempt deletes them. For a did:web DID, an omitted operating key that only the document shows to be active is suspended, not destroyed. A higher `bundleVersion` with the same keys is normal. The first 2.0 release after a 1.0 pull or an offline import has no version to compare with, and destroys nothing. Then the service reloads: post-quantum keys reach the messaging profile and the TSP decryption keys as at boot, and `/health` clears its coverage gap. To withdraw all of a DID's keys the VTA answers `failedPrecondition` (below), never an empty release. |
| 2.0 `unavailable` | Nothing changes. The VTA has not finished a change of the DID, and releases the keys when it has. Asked again at the backoff, with no limit on the attempts. |
| 2.0 `notReleasable`, `notFound`, `permissionDenied` | Nothing changes. Retried after the backoff, at most `max_attempts` times. |
| 2.0 answer with key material outside the seal (`KeysExposed`) | Installs nothing, and logs a security alert: treat the keys as exposed and **rotate the DID's keys through the VTA**. |
| 2.0 answer signed only classically by a VTA whose DID lists an ML-DSA key, unsigned, or not bound to the request | Installs nothing, changes nothing, logs a security alert; counts as a failed attempt. |
| A reply that does not match the schema (an unknown `keyType`, an extra member) | Installs nothing, logs a security alert, and counts as an attempt. |
| A refusal `vta/contexts/secrets:failedPrecondition` (1.0 or 2.0), believed, from a context the service has seen hold its DID | The keys are withdrawn. At once, the service suspends signing for good and stops its messaging listener. Then, in this order and within `timeout_secs`, it remembers every key it holds as revoked, records that it is withdrawn, and purges the keys from the secret store. Then, whether or not those writes succeeded, it drops every key from memory. A write that failed or stalled is retried every tick. A restart stays withdrawn: the messaging service does not start. For the way back, see below. |
| The same refusal from a context never seen to hold the service's DID, and the VTA says the context has no DID or another one (`vta/contexts/get`) | Nothing changes. A failed attempt, with the reason in the log, retried after the backoff, at most `max_attempts` times; then not until a restart, a reload that finds keys missing, or `interval_secs`. No DID or another one says nothing of this DID's keys: correct `[vta] context_id`, or record the DID on the context, and restart the service. |
| The same refusal from a context never seen to hold the service's DID, and which DID the context has cannot be read, or the VTA says it is this one and does not answer when asked for the keys again | **The keys may be withdrawn, and the service goes on using them.** It keeps asking at the backoff, at least every `backoff_max_secs`, with no limit on the attempts, until the VTA settles it. An attempt that cannot read the context's DID logs a security alert. Check with `pnm contexts get <id>`, and stop the service if the keys are withdrawn. |
| The same refusal from a context never seen to hold the service's DID, the VTA says that this is the context's DID, and the VTA refuses the keys once more when asked again | The DID is deactivated, or its keys were withdrawn before the service first fetched them. The service stops as for a withdrawal: it drops every key from memory, suspends signing and stops its listener, with a security alert. The refusal is still believed, so it refuses the keys it held for good: every key-loading and import path refuses them, as it does revoked keys. It records the halt, so a restart stays stopped, and a backup carries the halt and its refused keys, so a restored service stays stopped too. A backup is trusted operator input, and a restore only ever adds to these records: even a stale or crafted backup can stop a service or mark keys refused, never restart one. One case is not carried whole: if the store being restored into already records another DID as stopped, a backup's record for the halted DID is dropped (the store's stays), with a security alert and a count in the restore summary. That DID's halted keys are still restored as refused, but the record that it stopped is not: check the DID the service operates as before starting it. Nothing is destroyed at the halt, because the keys may have been imported offline: the halt keeps them, quarantined, until you recover. The one exception is ordinary expiry: a retired entry holding a halted key is still removed at the end of its grace period, and refused until then. Recovery is one act, and it destroys them. Import a fresh key set the DID's document lists, stop the service, then run `identity-clear-withdrawal`. It applies the same checks as below and refuses a halted key as the new current set; then it destroys every halted key the secret store still holds, retired ones included (purged and zeroized, logged with the keys and the reason "halt cleared by operator"), and only then clears the record. If the destruction fails, nothing is cleared and the service stays halted. The import of the fresh set is itself an operator act and destroys the halted keys it replaces: it drops them instead of keeping them in the retired set. The halted keys stay refused for good. There is no way back onto the same keys, even after a false alarm: recover through a fresh key set. |
| A refusal or response that is not believed (unsigned, signed by another key, addressed elsewhere, stale) | Logged as a security alert and ignored. |
| No answer, or any other refusal | Retried after the backoff, at most `max_attempts` times for the same missing keys. |

**When the VTA changes the keys itself.** A VTA that supports held key changes
mints the new keys, tells the service that holds the DID's keys
(`vta/contexts/secrets/changed/0.2`), and publishes them once the service has
proved that it holds them. The service follows such a change by itself:

1. It listens to the VTA as its credential, over TSP or DIDComm. It starts to
   once a key fetch has shown that the VTA takes the answer
   (`vta/contexts/secrets/adopted/0.2`). Until then it asks the VTA once a day
   which tasks it serves. After upgrading the VTA, restart the service to have
   it listen at once. A VTA reached over REST only, or one
   without this task, is never listened to.
2. On a notice (`the VTA changes the keys`) it fetches and installs them, as
   above. A notice that is not signed by the VTA of the credential, or is about
   another DID or context, is ignored with a security alert, at most one a
   minute. So is one older than the notice being followed, without an alert.
3. It proves each new key and answers (`the VTA recorded this service's
   answer`). An answer that doesn't arrive is tried again with a growing
   wait, for up to 7 days after the time the VTA gave, and across restarts.
4. The VTA publishes the new keys behind the old ones, and gives them for use
   later. From then on the service signs with the new key and is reached at it,
   whatever comes first in the document. It answers `switched` once that is so.
   An old key-agreement key is kept to decrypt.
5. When the document no longer lists the old keys, the service destroys an old
   signing key, holds an old key-agreement key until the latest `holdUntil` the
   VTA gave, and answers `retired`.

**A revocation** (`the VTA revokes keys of this service's DID`) destroys the
keys it names at once, before anything is fetched. When a signing key is among
them, signing stops until the keys that replace it are loaded.

The service looks for the public key behind each id in what it has loaded and
stored, then in its DID document. If it finds none and holds a key without a
known id, it does not answer: the log says `it is not known which key` and names
the keys in question. This is rare: such a key was stored and never used. Compare
them with the revoked key at the VTA. To delete a revoked one, let the service
load the keys that replace it, stop it, and run `identity-list` and
`identity-retire-now --generation <id>` for the generation before the current
one. If no generation has it, import the new key set again once
`rotation_grace_period` has passed: an import leaves out old keys whose time is
over. Start the service again, and it answers.

**With a did:web DID** the service never takes the key from the document, since
whoever serves that could have any key destroyed. There the steps above are the
way for a key the service does not know by its id. A revoked key that it knows is
destroyed as with any other DID.

**An administrator still confirms** what the service can't answer:
`pnm did-mgmt key-changes list`, then `advance`. The log says why:

- `cannot confirm this step`: above all the switch to a new X25519 key. The
  service is reached at the new key, but goes on sending DIDComm and TSP messages
  with the old one for as long as the document lists that first. Confirm the
  step once the log shows `service identity rotated`.
- `cannot prove it`, or `a notice of a key change that this release cannot
  follow`.

Nodes that share one store (Redis, DynamoDB, Cosmos DB, Firestore) share this
work: one listens and answers, and only once every running node holds the keys.
Each node says in the store every minute that it runs. One that falls silent,
stopped or stuck, is waited for up to 3 minutes, and then fetches the keys when
it runs again. One that runs and cannot load the keys is waited for as long as
that lasts. After 5 minutes the listening node warns, and again every half hour
(`still waits for another node`), with the row of the node it waits for. The
cause is in that node's log, often a secret store it cannot read or write. It
tries again each time the VTA repeats its notice. Two things to see to:

- Upgrade every node before the VTA changes keys. A node on a release without
  this says nothing in the store, so nobody waits for it.
- Keep the nodes' clocks synchronised. A node more than 3 minutes behind is taken
  for a stopped one, and one a minute ahead starts to listen beside another.

A notice that comes while a node is fetching or stopped can be missed. The VTA
repeats it.

**At boot**, a service with the pull configured asks once whatever is
wanted, in the background and under the same backoff and bound. A withdrawal
the VTA still asserts is learnt again after a restart, even one the service
had acted on in memory and not yet written down when it stopped.

**The way back for the same DID.** A withdrawal is never cleared at runtime.
Once the VTA has rotated the DID to a fresh key set:

```sh
# Service STOPPED.
# 1. Store the new key set (sealed, or as a secrets bundle).
$BIN --config config.toml import-sealed ...      # or import-secrets --vta-bundle ...
# 2. Publish the rotated document, if this node publishes it (§6).
# 3. Clear the withdrawal.
$BIN --config config.toml identity-clear-withdrawal
# 4. Start the service.
```

`identity-clear-withdrawal` refuses unless the secret store holds no revoked
key, every key it holds (operating keys and retired generations included) is
one the DID's current document lists, and its signing and key-agreement keys
are the ones that document gives, with a `publicKeyMultibase` on the signing
key to check against. A refusal names the keys at fault. The withdrawn keys stay remembered as revoked for good, so
importing them again is refused; only a fresh key set brings the service
back. An offline import into a withdrawn store prints this hint.

**A service halted by a wrong context.** An earlier version could halt when
`[vta] context_id` named a context with no DID or with another service's. There
is no way back onto the same keys here either. Correct `context_id` first (compare
`pnm contexts get <id>` with `server_did`), or remove it to stay on imports by
hand; otherwise the service asks the wrong context again. Then bring a fresh key
set as above: have the VTA rotate the DID, import the new set, publish the
rotated document, and run `identity-clear-withdrawal`, which destroys the halted
keys.

The credential is a context-scoped admin with `key-export` over its own context
(what online setup mints). A VTA that refuses with `permissionDenied` names the
`pnm acl` command that grants it.

To rotate the DID's keys without a break, the VTA must hand the new keys over
before it publishes them. It does so only to a credential that holds
`context-secrets-release` **and not** `key-export`: a credential with
`key-export` is answered under that right, and gets no waiting keys.

This is only for a service that reaches its VTA over TSP or DIDComm. **Do not run
it for one that reaches its VTA over REST only**: such a service fetches its keys
by `key-export`, and could not fetch them any more. An unrestricted administrator
of the VTA runs it:

```bash
pnm acl update <credential did> \
  --contexts <context id> \
  --capabilities memory-read,context-secrets-release
```

`--capabilities` replaces the credential's rights. A service uses one of them,
`context-secrets-release`, to fetch its keys; reading its context and answering
the VTA need none. `memory-read` is in the list because the VTA leaves an
administrator every right, `key-export` included, when the list names no ordinary
one. It is the least of them: it only reads what is stored in the service's own
context. If you use the credential for other work too, such as creating keys or
signing, give that work a credential of its own. The credential stays an
administrator of its context. An online setup prints this command, filled in. It cannot ask for the
right itself: the VTA does not hand it on from the setup key. Then restart the
service. From its next fetch on it follows the VTA's key changes by itself (see
"When the VTA changes the keys itself" above).

**Do not use that credential in another program or for another service at the same
time**, such as a `pnm` run with it: the mediator allows one connection per DID, so
the two sessions would end each other.

Nodes that share one store are one service and use **one** credential, the same on
every node. To the VTA they are one holder, and one of them listens for all. When
several fetch their keys at once, they can end each other's connection to the
mediator for a short time; each tries again by itself. Do not give such nodes a
credential each.

### A release that lacks a key

The log says `sealed release is incomplete or cannot be taken over` and names
each key that the VTA's release lacks and the DID document still lists. The service keeps and uses these
keys, and asks the VTA again until a release carries them. Usually the VTA is
part-way through changing the DID's keys: finish that change there.

If the log says instead that the service cannot sign without a key that the VTA
replaces, see "A key replaced by another algorithm" below.

If the release is right as it is, because such a key was given to another
service or removed, either revoke the key in the DID document, or confirm it on
the service's own host. **Ask the VTA's administrator first**: the service then
destroys the key for good, and cannot read what was encrypted to it. If it is
the only signing or key-agreement key, the service stops signing or receiving
until the VTA gives another.

```sh
# Service STOPPED:
$BIN --config config.toml identity-confirm-withdrawn                  # list
$BIN --config config.toml identity-confirm-withdrawn --key <multikey> # confirm one
# Start the service: it destroys the key at its next fetch.
```

If the VTA gives the key again at that fetch, the service keeps it, and the
confirmation no longer counts. If the service cannot read its DID document, it
cannot tell whether a key is still in use: it then keeps every key and installs
nothing.

The service also refuses a confirmed key from then on. If the VTA releases it
again later, for example because a role came back to this service, the service
installs nothing from that release, and the log names the key. To have the
service use it again, take the confirmation back:

```sh
# Service STOPPED:
$BIN --config config.toml identity-confirm-withdrawn --undo <multikey>
# Start the service: it takes the key from the VTA's release.
```

`--undo` takes back only what an operator confirmed. It is refused if this
service has seen the key revoked by the DID's document or history, or by the VTA,
if the service was halted or withdrawn since, and while the DID document cannot
be read. Such a key does not come back: rotate the DID's keys through the VTA,
and the service gets a new one. Only for a key that is suspended, run
`identity-lift-suspension` first, then `--undo`.

After restoring an older backup, or if the service was stopped for a time, ask
the VTA's administrator before `--undo`: a revocation from that time may be
unknown here.

A signing key that the VTA has told the service to replace is not counted as
missing, though the document lists it until the change ends: the VTA does not
release such a key any more. These are the keys that a `retire` notice names,
or the signing keys that the service held when a `switch` notice came. A signing
key that the service got later counts as missing.

---

### A key replaced by another algorithm

A rotation at the VTA can name another algorithm for the new key. The service
follows that if it can sign with what it then has. It needs:

- an Ed25519 key, always;
- an ML-DSA-65 key, as long as its DID document lists one. It does not sign with
  ML-DSA-44 or ML-DSA-87.

**Before anything is published**, when the VTA delivers the new keys, the service
looks at what it would have afterwards. The notice does not say which keys go, so
it goes through every choice:

- **It could not go on, whichever keys go.** It does not tell the VTA that it has
  loaded the new keys, so the VTA publishes nothing. The log says "this service
  could not go on after the VTA's key change" and names the algorithm. At the VTA,
  the change waits for the service, without a reason. Have an administrator end it
  with `pnm did-mgmt key-changes abort`; the service then goes on with the keys it
  has. Do not use `key-changes advance`: it publishes the new keys all the same.
  The service fetches its keys again once an hour. It is quiet once the VTA no
  longer gives the new ones, and answers by itself if it could go on by then.
- **It could not go on for some choices only.** It answers, and the log says which
  key it cannot do without. That is a warning where a new key is of an algorithm
  that no key in use has, and otherwise a line at level `info`, because most such
  changes replace each key by one of its own algorithm. If the key named in a
  warning is the one to be replaced, end the change at once, before the VTA
  publishes the new keys.

The rest of this section is about a change that was published nevertheless, for
example because an administrator confirmed it. If it replaces the last such key by
one of another algorithm, for example ML-DSA-65 by ML-DSA-87, the log says that
the service cannot sign without the old key. The service goes on with that key
and does not answer the change, so the VTA does not go on either.

**Leaving the change open causes no outage.** The service works with the old key
and repeats the message in its log. But the old key stays in use, which matters
if that key was the reason for the change, and no other planned change of that
role's keys can start. Ending the change costs an outage, so plan a time for it.

The new key is published by then, so the change can no longer be ended with
`pnm did-mgmt key-changes abort`, and the VTA refuses every other change of the
role's keys until this one is finished. To get back to an algorithm the service can use:

1. Have an administrator confirm each step of the change at the VTA with
   `pnm did-mgmt key-changes advance`. The VTA then takes the old key out of the
   DID document.
2. At once, add a key of the old algorithm to the role with
   `pnm did-mgmt role-keys add`. Retire the key that the service cannot use when
   the service has the added one. Do not use `key-changes rotate --key-type` for
   this where the role has keys of several algorithms: it turns all of them into
   the one it names.

**This costs an outage.** From the moment the document drops the old key until
the service has the next one, it refuses requests, because it cannot sign its
replies.

Only where the DID is to have no ML-DSA key at all any more, the second step is
not needed: the service then signs with its Ed25519 key alone. Parties that
require a post-quantum signature refuse it from then on.

## Rollback

Nothing here changes the DID document or the wire protocol; it changes which keys
a process *honours*. To back out, deploy the previous build. `KS_IDENTITY` and
`ServerSecrets.retired` are additive and ignored by older code — the old build
reads `signing_key` / `key_agreement_key` exactly as before. `ServerSecrets.operating_keys`
is additive too. But after a raise to level 2 (§6), an older build would sign
with the level-1 keys against a level-2 document: stay on the new build.

The one thing that does not roll back: if you have already rotated your DID
document to new keys, the old build will use the guessed `#key-0`/`#key-1` kids
against it, which is the bug the generation model fixed. Roll the *document* back
too, or stay on the new build.

---

## Not covered by CI

CI has no real mediator, so these are covered by unit tests and construction
only — they are the highest-value things to watch in a live test:

- the listener rebuild against a real mediator (§1);
- post-quantum messaging against a real mediator: a DIDComm `env=pq-hybrid`
  message and a TSP X-Wing frame decrypted, before and after a
  post-quantum-only rotation (§6), with the websocket kept;
- two-mediator coexistence and the drain (§3).
