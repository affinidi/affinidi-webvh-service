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
logs below for the witness and watcher.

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
did-hosting-daemon --config config.toml identity-rotate-keys --grace 1h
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
- Generation 0: `retiredAt` set, `expiresAt ≈ retiredAt + 1h`.

**The behaviour that matters:** a peer whose cached DID document still names the
*old* key can still reach you. Verify by sending from a peer that has not
re-resolved — it should be delivered *and answered*, not dropped.

### Failure signatures

| Log | Means |
|---|---|
| `REFUSED to rotate the service identity: … advertises key-agreement key … but the secret store holds a different private key` | The document and the secret store disagree. `identity-rotate-keys` writes both together, so you only see this if a document was published by other means. **The service is still running fine on the old identity** — this is the guard working. |
| `identity rotated WITHOUT a grace period` | The rotation reused the verification-method fragment. See above — the overlap is gone. |
| `service identity unchanged` | The document's kids/mediator/protocols did not actually change. |
| `the DID document lists … as this service's signing key, but the secret store holds a different private key` | At level 2 or 3 the signing key must be the document's `operational` key. Import the VTA bundle again (`import-secrets` picks the key by role and `key_id`) and restart. At boot this stops the service; on a reload the service keeps its current identity. |
| `SIGNING SUSPENDED: the current DID document no longer lists this service's signing key` | A reload found the document naming a signing key (or a key under the kid) the service does not hold — typically a raise to level 2 before the operational key was imported. The service signs nothing and refuses every Trust Task `unavailable`. Import the key the document lists (`import-secrets`) and restart, or publish a document listing the held key; the next reload of a document at least as new resumes signing (a document resolved over the network, with no local log, never resumes: restart). |
| `the DID document read is version N, older than version M already seen; ignored` | A lagging edge or cache served an older version of the service's own DID. Nothing changes on it. |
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

## 3. Mediator change — the drain

The one case key overlap cannot cover: peers with a stale document keep
delivering to the **old** mediator.

1. Point `mediator_did` at the new mediator in `config.toml`.
2. Publish a DID document whose `DIDCommMessaging` service endpoint names the new
   mediator.
3. Restart (config is read at boot).

Expect:

```
INFO service identity rotated — rebuilding listener
INFO DIDComm listener rebuilt on the new identity
INFO connecting to the old mediator to drain messages from peers with a stale DID document
     generation=0 mediator=did:web:old-mediator…
```

**Verify the thing that actually matters:** have a peer that still holds the old
document send you a message *after* the cutover. It lands at the old mediator, and
the drain should pick it up **and reply**. A reply proves the drain is a real
listener and not a one-way sink.

At expiry (or on kill switch):

```
INFO retired generation is no longer live — stopping its mediator drain
INFO old-mediator drain stopped
```

### Prerequisite the drain cannot fix

Your DID must **still be registered** with the old mediator. If it has been
deregistered, the old mediator refuses the connection and those queued messages
are unrecoverable:

```
WARN could not connect to the old mediator to drain it: … Messages queued there
     by peers holding a stale DID document will not be delivered.
```

So: **do not deregister from the old mediator until the grace period has
elapsed.**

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

This runs **in-process**: the key is gone from the running secrets resolver and
the listener profile before the reply is written. Verify it actually stopped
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

Leave generation 0 alone for `rotation_grace_period` (default `1h`; set
`[identity] rotation_grace_period = "3m"` to test quickly).

Within 60s of expiry:

```
INFO identity generation expired — its key material is no longer honoured  id=0
```

`identity/list/0.1` drops to one generation. A peer still encrypting to the old
key now fails — as intended.

---

## Rollback

Nothing here changes the DID document or the wire protocol; it changes which keys
a process *honours*. To back out, deploy the previous build. `KS_IDENTITY` and
`ServerSecrets.retired` are additive and ignored by older code — the old build
reads `signing_key` / `key_agreement_key` exactly as before.

The one thing that does not roll back: if you have already rotated your DID
document to new keys, the old build will use the guessed `#key-0`/`#key-1` kids
against it, which is the bug the generation model fixed. Roll the *document* back
too, or stay on the new build.

---

## Not covered by CI

CI has no real mediator, so these are covered by unit tests and construction
only — they are the highest-value things to watch in a live test:

- the listener rebuild against a real mediator (§1);
- two-mediator coexistence and the drain (§3).
