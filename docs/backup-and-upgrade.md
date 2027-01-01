# Backup, restore and upgrade

> **Status:** current

What to back up for each binary, how to restore it, and how to move between
releases. For stepping *back* to an earlier release, see the
[rollback playbook](rollback.md).

## What state each node holds

| Node | Store | Secrets backend | Can it be rebuilt without a backup? |
|---|---|---|---|
| `did-hosting-control` | **Authoritative**: DID records and logs, the agent-name registry, domains and assignments, the ACL, login and step-up passkeys, identity generations, did:scid floors, the registry, the outbound queue, statistics | Its own keys (current and retired generations), VTA credential | **No.** This is the source of record. |
| `did-hosting-daemon` | All of the above in `[store]`, plus the witness's ACL and witness identities in `[witness_store]` | As above | **No.** |
| `did-hosting-server` (edge) | A cache of what its control plane sent it, plus its own DID's slot | Its own keys | **Yes**, the cache is: a fresh edge with the same identity registers and is resynced. Its keys are not. |
| `webvh-witness` | Its ACL and the witness identities it signs with | Its own keys, and the key-encryption key those identities are sealed to | No — the witness identities' keys are its state. |
| `webvh-watcher` | Mirrored DIDs | Its own keys | Mostly: it is re-fed by its sources. |

Three things are never in a store backup:

- **Service keys.** Every node's signing and key-agreement keys (and the keys of
  retired identity generations still inside their grace period) live in the
  configured secrets backend, not the store. Back them up with that backend's
  own mechanism (version history in AWS / GCP / Azure / Vault, a backed-up
  Kubernetes Secret). The OS keyring is not a backup target; a node whose keys
  live only in a host keyring is lost with the host. To move a node's identity
  to another host, use `export-sealed` on the old host and `import-sealed` on
  the new one (every service), or `import-secrets` from a VTA bundle.
- **The witness's key-encryption key.** The witness identities' signing keys are
  sealed in the store to a key that the secrets backend holds in an entry of its
  own: the configured secret name or Vault path with `-witness-kek` added, the
  keyring account `witness_key_encryption_key`, or, on the plaintext backend, the
  file with `witness-kek` in its name beside the config. `export-sealed` does not
  carry it. Without it a restored store cannot sign: back it up, and copy it when
  you move a witness, or a daemon with an embedded one, to another host or
  backend.
- **Live sign-in sessions and refresh tokens.** Users sign in again after a
  restore. (Passkey credentials *are* kept.)

## Backup

### Daemon

```bash
did-hosting-daemon --config config.toml backup --output daemon-backup.json
```

A daemon backup carries both stores (every keyspace except the TSP relationship
state, which the next handshake re-establishes) and the configuration file
byte for byte. The tool prints what it left out and why. Since 0.12 this is a
`did-hosting-daemon` document of its own; a daemon backup written by an earlier
release is in the edge's format and is refused by `did-hosting-daemon restore`,
so take a fresh backup after upgrading.

### Edge

```bash
did-hosting-server --config config.toml backup --output edge-backup.json
```

An edge backup (format v5) carries:

- its config, and the `dids`, `stats`, `domains`, `assignments`,
  `pending_purges`, `registry`, `timeseries`, `meta` and `witnesses` keyspaces;
- which keys of its own identity it refuses: revoked, suspended, or refused when
  the service stopped;
- the record that it stopped because its VTA withdrew its keys, and what it
  knows about the keys fetched from there. Not the keys themselves.

`restore` reads every older format, and refuses a newer one: 0.12 writes v3 and
cannot restore a backup from 0.13. The last two items are only ever added to
what the store holds, so a service that stopped stays stopped after a restore.

A backup is rarely needed: the control plane can resync an edge from scratch.

Both commands write the file with mode `0600`. It still holds DID logs, the
configuration and (for the daemon) the ACL and passkey credentials unencrypted:
keep it as you keep the service's secrets. `--output -` writes to stdout.

### Control plane, witness, watcher

These binaries have no `backup` command; back up their store directly:

| Backend | Consistent backup |
|---|---|
| fjall (default) | Stop the service (the store is exclusively locked, and a copy of a live directory is not consistent), copy `store.data_dir`, start it again. |
| Redis | RDB snapshot or AOF of the database. |
| DynamoDB | Point-in-time recovery or on-demand backups of every `<table_prefix>_*` table. |
| Firestore | A managed export of the database. |
| Cosmos DB | Continuous or periodic backup of the account; every keyspace is in one container (`store.cosmosdb_container`). |

The control plane is the one store you cannot do without: back it up on a
schedule and before every upgrade.

## Restore

```bash
did-hosting-daemon --config config.toml restore --input daemon-backup.json
did-hosting-server --config config.toml restore --input edge-backup.json
```

- Stop the service first.
- The backup is checked before anything is written, `config.toml` included.
  Each `did:webvh` (or `did:webs`) log must verify, match its record, and extend
  both the backup's own high-water mark and whatever the target store already
  holds for that DID. If any DID fails, nothing is restored.
- So a restore **never rolls a DID's history back** in a store that has moved
  on. To return to the backup's state, restore into an **empty** store.
- The data goes into the store the backup's config names, after the usual
  environment overrides (`DAEMON_STORE_DATA_DIR`, `DID_HOSTING_STORE_DATA_DIR`,
  …). Check it is the store you mean.
- An interrupted restore is safe to run again.
- For an edge, a resync from the control plane is usually better than a
  restore: start it with an empty store and its existing keys, and its first
  registration pulls every DID it should serve.

For the control plane, witness and watcher, restore the store with the backend's
own tool (for fjall, put the copied directory back with the service stopped).

## Upgrade

Releases are `major.minor` ([RELEASES.md](../RELEASES.md)); a patch never
changes the store format, a minor release may. Before a minor upgrade:

1. **Read the release's changelog** for `Breaking` entries.
2. **Back up** every authoritative store (control plane or daemon, witness) and
   keep the previous binaries.
3. **Check every config against the new binary**:
   `<new-binary> --config config.toml health`. Configs are parsed strictly — an
   unknown key stops the service — and `health` names the offending key; it
   exits non-zero on a failed check (`--strict` also fails on warnings).
   While the service is stopped, a DID that it serves itself can't be resolved:
   `health` then checks the stored one and names the rest as not checked. Run it
   again in step 5.
   A setting that an edge, control plane or daemon has retired does not stop it:
   a harmless one is commented out of the file at startup (`<new-binary> --config
   config.toml config-migrate --dry-run` shows which), and one that cannot be
   dropped safely is refused with the fix ([retired
   settings](configuration.md#retired-settings)). Keep your own copy of the file:
   the service keeps none when a line it removes held a secret.
4. **Upgrade.** For a distributed deployment upgrade the control plane and its
   edges in one window. Store migrations run automatically at startup (M-01,
   M-02, M-03, the statistics-tier fold, the outbox re-key, and the per-backend steps
   below); a migration that has to defer records stays pending and retries on
   the next start rather than being marked done.
5. **Verify**: `/api/health` on each node, resolve a known DID, and check the
   console's **Servers** page (or `registry/list/0.2`) shows every edge.

### Upgrading to 0.12

| Change | What to do |
|---|---|
| Strict config parsing; strict boolean env vars | Run `health` with the new binary against each config first. One config file shared by two binaries no longer loads. |
| `features.rest_api` renamed `features.http_listener` | Optional: the old name still works. |
| Default backup file and VTA context renamed (`did-hosting-backup.json`, `did-hosting`) | Pass `--output` / `--context` to keep the old names. |
| Cosmos DB: one container for every keyspace | On first start each old per-keyspace container is copied once into `store.cosmosdb_container` (default `kv`, partition key `/pk`). **Start one upgraded replica alone** so the copy finishes before others write. The old containers are left for you to delete once you no longer need to roll back. The shared logical partition is capped by Cosmos DB at 20 GB. |
| Redis: per-keyspace index | Built once when the store opens. **Upgrade every replica sharing the database together**; an old replica writes rows the index does not list. |
| DynamoDB: new tables are on-demand | Set `store.dynamodb_billing_mode = "provisioned:<r>:<w>"` for provisioned tables, or `store.dynamodb_auto_create = false` if tables are pre-provisioned and the service has no `dynamodb:CreateTable`. |
| Tiered statistics | Automatic: legacy `ts:` rows are folded into the new rows a flush at a time, and deleted after 30 days (`stats-purge-legacy` deletes them at once). |
| Daemon backup format | Take a fresh `did-hosting-daemon backup` after upgrading. |
| Refresh tokens stored hashed | Existing sessions keep working. |
| **Breaking:** stats sync and health pings follow their pinned specs (#469) | **Upgrade the control plane before its edges.** A 0.12 control plane still reads a 0.11 edge's sync and pong (as 0.13 does); a 0.11 control plane refuses a 0.12 edge's, so its stats go uncounted and it ages to `Unreachable`. |
| DID record indexes (`m03_index_did_records`) | Automatic: the control plane and daemon build the per-domain index and per-owner `usage:` rows at first boot; a control plane that cannot run the migration does not start. **Upgrade control-plane replicas that share a store together**: an old replica writes records without updating these rows. |

### Upgrading to 0.13

Install `0.13.1` or later. There is no store migration from 0.12. What changes
is how a service gets its own keys and its mediator, and some defaults.

**Check before the upgrade:**

| Change | What to do |
|---|---|
| **The service fetches its own keys from its VTA** while it runs, if it holds a VTA credential and `[vta] context_id` is set (`[identity.key_pull]`, on by default). | Compare the DID that `pnm contexts get <id>` shows with the service's `server_did`. If they match, set `context_id`; without it the service warns once at start and fetches nothing. Never set the context of another service. To go on importing keys by hand, set `[identity.key_pull] enabled = false`. |
| **A witness or watcher whose config already has `[vta] context_id`** did not use it before, and does now. | Check that the context's DID is the service's own, is active, and that its keys are not withdrawn. Otherwise the service can stop and refuse its current keys for good. To put this off, set `[identity.key_pull] enabled = false` before you upgrade. |
| **Breaking:** `features.didcomm` and `features.tsp`, when left out, follow the service's DID document. | A service that left both out starts messaging if its document lists a transport. Set `false` to keep one off. A service with `tsp = false` whose document lists TSP used to take it anyway and now refuses it: remove the line to go on. |
| **Breaking:** `[identity] rotation_grace_period` may be 90 days at most. | Lower a longer one, or the service does not start. |
| **Wallet sign-in keeps its open requests** in `<store.data_dir>/oob-sign-in` (control plane and daemon). | Give each replica a data directory of its own, on local storage. Replicas that share one no longer start. |
| **Breaking:** an offline setup records which kind of sealed bundle it asked for. | Finish an offline setup with the binary that began it. 0.12 cannot use a request that 0.13 made. |

**Check after the upgrade:**

| Change | What to do |
|---|---|
| **The mediator can come from the DID document.** A `mediator_did` in the config still wins. | Optional, not for a `did:web`: check with `health` that the document lists the mediator in use, delete the line (and `<PREFIX>_MEDIATOR_DID`), restart once. From then on the service moves with its document, without a restart. |
| **A replaced key-agreement key is kept about eight days** when `rotation_grace_period` is left out, not one hour. | Nothing. A value in the config still applies. |
| **Breaking:** `/readyz` says `ready`, `notReady` or `degraded`, and no longer which check failed. A service that hosts DIDs answers `200` with `degraded` when its own identity is out of order; a standalone control plane or witness that cannot sign answers `503`. | Have probes use the status code. The reason is in the log. |
| **Breaking:** `did-management/server/info` is served at 0.2 only. | Update clients that ask for 0.1. |
| **A self-managed daemon adds missing sign-in services to its own DID document**, as a new log entry. | Set `[identity] auto_publish_sign_in_services = false` before the upgrade if you do not want that. |
| **Self-registration** is new, and closed. | Nothing. `[[hosting.guest_register]]` opens it. |
| **Public resolution without a limit** is named in a warning at start. | Set `[server.resolve_rate_limit]`, or ignore it if a proxy limits requests. |
| **`remove-acl` keeps the last admin.** | Scripts that remove it need `--force`. |
| **Breaking:** edge backup format v5. | Take a fresh backup. |

Before you go back to 0.12, read [the rollback
playbook](rollback.md): 0.12 refuses the new settings, and does not know
suspended or post-quantum keys.

### What is different on 0.14

0.14 is in development on `main`. So far it changes neither the store format nor
the settings. These changes need a look:

| Change | What to do |
|---|---|
| **Breaking:** the console works only at the address in `public_url`, because its session is now in cookies. At any other address nobody can sign in. | Before the upgrade, check that the control plane's (or daemon's) `public_url` is exactly what operators type into the browser: scheme, host and port. It must be `https`, or `http` on the same machine (such as `http://localhost`). A proxy must pass `Origin`, `Cookie` and `Set-Cookie` through unchanged. After the upgrade, the log names the console's address at start, or says why nobody can sign in. More in [deployment](deployment.md#the-consoles-address). |
| Everybody signs in to the console once more. | Nothing. The console deletes the tokens it had stored in the browser. |
| **Breaking:** a wallet sign-in (`auth/oob/redeem`) no longer returns tokens in its answer, only as cookies, and is accepted only from the address in `public_url`. | The console needs nothing. Look for programs of your own that took their tokens from that answer, and change them as below. |
| **Breaking:** a DID can no longer be rolled back. The console's **Roll Back Last Entry** button and the task `did-management/did/rollback` are gone. | Change programs that send the task: they are refused with `unsupportedType`. To undo a change, [publish the earlier document as a new version](sending-trust-tasks.md#going-back-to-earlier-contents-of-a-did). The upgrade does not repair a DID that was rolled back and published again before it: separate hosting servers and witnesses go on refusing its new versions. |
| The console's build-time setting `EXPO_PUBLIC_API_BASE` is gone. | If you build the console yourself and serve it from another origin than its API, serve it from the control plane instead. |

**A program that took its tokens from a wallet sign-in** signs in with a DID of
its own instead. 0.13 already accepts this, so change the program before the
upgrade:

1. Give the program its own key and DID, and [an ACL
   entry](sending-trust-tasks.md#1-a-key-and-its-place-in-the-acl) with the
   lowest role that is enough.
2. If it only sends Trust Tasks, it needs no session: signing each one with that
   key [is enough](sending-trust-tasks.md).
3. If it needs a session, have it ask for a challenge (`auth/challenge/0.1`) and
   answer it with `auth/authenticate/0.3`, both signed with that key. The answer
   holds the tokens. It sends the access token in `Authorization: Bearer …`, and
   renews with `auth/refresh/0.2`. It must not send `X-Console-Session`, which is
   for browsers.

Programs that already work in one of these ways need no change.

Two things need an order:

- **Trust Tasks signed with two keys.** Nothing changes while no node's DID
  document lists an ML-DSA key. Before one does, upgrade every node, the control
  plane first, and the VTAs, wallets and other clients of that node: from then on
  it signs its replies with both keys, and 0.13 refuses those. The VTAs and the
  browser plugin at `VTI-Fig` cannot read them either. Set the document to
  `cryptoPosture: hybrid` last.
- **Key changes by the VTA.** The service follows them by itself, over TSP or
  DIDComm. Upgrade all nodes that share one store before the VTA changes keys.
  After upgrading the VTA, restart the service: otherwise it can take a day to
  notice that the VTA supports this. To let the service take new keys before they
  are in use, its credential needs a right that the VTA's administrator grants
  ([the runbook](identity-rotation-runbook.md#7-fetching-the-keys-from-the-vta-at-runtime)).

### Older upgrades

Upgrading from v0.6 to v0.7 is covered by the
[archived migration guide](archive/migrations/v0.6.0-to-v0.7.0.md). 0.11 and
earlier are end of life ([RELEASES.md](../RELEASES.md#schedule)): upgrade to a
supported release first.

## Which store backends are production-ready

| Backend | Tested in CI | Notes |
|---|---|---|
| fjall | Full unit suite and the store conformance suite, every PR | Default. Single process per data directory; size memory with `[fjall]` ([bootstrap guide](bootstrap_startup.md#fjall-memory-settings-store-fjall-only)). |
| Redis | Conformance suite against a real Redis, every PR | Upgrade all replicas sharing a database together. |
| DynamoDB | Conformance suite against DynamoDB Local, every PR | A batch over DynamoDB's transaction bound is refused, not split. |
| Cosmos DB | Conformance suite against the SDK's in-memory emulator, every PR | One logical partition (20 GB cap). |
| Firestore | Conformance suite against the Firestore emulator, nightly (`store-emulators.yml`) | Built, not tested, on PRs. |

The conformance suite (`server::store::conformance`) covers round trips,
byte-exact prefix scans, paging, atomic batches across keyspaces, `take`,
`incr` and compare-and-swap under contention, and the per-item limit. Only fjall
runs the rest of the test suite, so the cloud backends are exercised by
conformance and by the code paths that share it, not by end-to-end tests.
