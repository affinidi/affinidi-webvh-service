# Rollback playbook

> **Status:** current — covers the supported releases (N = 0.13, N-1 = 0.12) and `main` (0.14)

How to step a deployment back to an earlier release, and how to undo an
assignment or purge without changing binaries at all. Read
[backup and upgrade](backup-and-upgrade.md) first: every rollback below that
crosses a minor release starts from a backup taken **before** the upgrade.

This page is about the software. To undo a change to one DID, [publish its
earlier document as a new version](sending-trust-tasks.md#going-back-to-earlier-contents-of-a-did).

Releases are `major.minor`, each on its own `release/<major.minor>` branch
([RELEASES.md](../RELEASES.md)). The newest two GA releases are supported;
patches (`0.13.1`, …) only ever happen on the release branch and never change
the store format.

> Do every step in a maintenance window. Stop every process that reads or
> writes the target store before doing anything destructive — with fjall the
> store is exclusively locked anyway, and a restore into a store another
> process is writing is not supported.

## Which kind of rollback is this?

| From → to | What to do |
|---|---|
| A patch to an earlier patch of the same release (`0.12.2` → `0.12.1`) | [In-place binary swap](#patch-rollback-same-release). |
| N → N-1 (`0.13.x` → `0.12.x`) | [Minor rollback](#minor-rollback-013--012): the 0.12 config files and a binary swap. **Not** when one of the cases listed there applies. |
| `main` / 0.14 → 0.13 | [Rolling back from 0.14](#rolling-back-from-014): a binary swap, but not during a key change. |
| 0.12 → 0.11 | 0.11 is end of life. The steps are in this file on the `release/0.12` branch. |
| Any release to v0.6 | Restore from a v0.6 backup — see the [archived v0.6 → v0.7 guide](archive/migrations/v0.6.0-to-v0.7.0.md). |
| A bad assignment, unassignment or purge | [No binary rollback](#recovering-an-assignment-or-purge). |

## Patch rollback (same release)

Patches do not change the schema, so a binary swap is safe:

1. Stop the service (`systemctl stop did-hosting-daemon`, or your unit).
2. Replace the binary.
3. `did-hosting-daemon --config config.toml health` — it exits non-zero on a
   failed check.
4. Start the service and resolve a known DID:
   `curl -sS https://<host>/<path>/did.jsonl | head -1`.

## Minor rollback (0.13 → 0.12)

0.13 has no store migration, and 0.12 reads its stores. What 0.12 does not know
is part of what 0.13 keeps about **the service's own keys**, and some settings.

### Do not roll back when

A restored store does not help in these cases: the DID document and the keys at
the VTA have moved on.

| Case | Why |
|---|---|
| The service's DID was raised to key assurance level 2, or its document lists post-quantum keys. | 0.12 uses one signing key and one key-agreement key. It cannot read messages encrypted to an ML-KEM or X-Wing key, and may sign with a key the document no longer lists. When it writes the secret store (a key rotation, or a retired key that expires), it drops every other key 0.13 stored there. |
| A key of the service is **suspended** (`identity-lift-suspension` lists them). | A suspended key is still in the secret store, and 0.12 knows no suspensions: it uses the key again. Settle the suspension first. |
| The service **stopped because its keys were refused or withdrawn** (see [the runbook](identity-rotation-runbook.md#7-fetching-the-keys-from-the-vta-at-runtime)). | 0.12 does not read that record and starts with whatever keys are left. Bring a new key set first. |

A key that 0.13 deleted because it was revoked stays deleted. Do not put back an
older copy of the secret store: it may hold that key, and 0.12 keeps no list of
revoked keys to refuse it by.

### What changes with 0.12

| Change in 0.13 | Effect on a rollback |
|---|---|
| **New settings:** `[identity.key_pull]`, `[identity] auto_publish_sign_in_services`, `[[hosting.guest_register]]`. | 0.12 refuses unknown settings and does not start. Use the 0.12 config file. |
| **Messaging follows the DID document.** With `features.didcomm`, `features.tsp` and `mediator_did` left out, 0.13 takes them from the service's DID document. | 0.12 reads them from the config only, and has no messaging without them. Use the 0.12 config file. For a service set up on 0.13, set `mediator_did` and `true` for each transport. |
| **Retired settings** are commented out of the config at start (edge, control plane, daemon). | Use the copy you made before the upgrade. The original is beside the config as `<file>.bak-<date>`, but no copy is kept when a removed line held a secret. |
| **Keys fetched from the VTA** while the service runs. | 0.12 never fetches keys. After a key change at the VTA, bring them with `import-secrets`. |
| **Self-registered accounts** (`did-management/account/*`). | Each has an ordinary owner entry in the ACL. 0.12 does not know its terms: no path rules and no quotas of the domain, no expiry. Remove the entries you do not want to keep under those conditions. The terms apply again after an upgrade. |
| **Wallet sign-in** serves newer versions (`auth/oob/claim/0.4`, `prove/0.6`, `respond/0.4` and `0.5`). | 0.12 serves the older ones only. A member whose VTA is at key assurance level 2 cannot sign in with the wallet. |
| **`did-management/server/info`** is served at 0.2 only. | 0.12 serves 0.1 only. Clients that ask for 0.2 get `unsupportedType`. |
| **Edge backup format v5.** | `did-hosting-server restore` of 0.12 refuses it (it reads up to v3). Resync the edge from its control plane, or use a backup taken on 0.12. |
| **Daemon backup.** The format is the same. | 0.12 refuses it when the config in it has a setting that 0.12 does not know. |

### Steps

1. Take a backup on 0.13 anyway, and keep the 0.13 store directory aside. Do
   not delete the newer entries in the secret store.
2. Stop every node. For a distributed deployment, go back in one window.
3. Install the 0.12 binaries and the 0.12 config files.
4. `health` each config, then start the services and resolve a known DID.
5. Send the service a message, or check the console's **Servers** page: that
   shows that messaging works with the older settings.

If 0.12 refuses to start or misbehaves against the 0.13 store, restore the
backup you took on 0.12 before upgrading, into an empty store. DIDs changed
since then are missing or at their older version.

## Rolling back from 0.14

0.14 (in development on `main`) changes neither the store format nor the
settings. 0.13 ignores what 0.14 adds to the identity store, and a backup of
either release can be restored by the other. Everybody signs in to the console
again after the rollback, because 0.13 does not read the session cookies of
0.14. Two things need care.

### A key change by the VTA

With 0.14 a service follows a key change of its VTA by itself: it answers each
step, and uses the new keys as soon as the VTA says so (see [the
runbook](identity-rotation-runbook.md#7-fetching-the-keys-from-the-vta-at-runtime)).
0.13 does neither. It always uses the first key of a kind that its DID document
lists.

| Where the key change is | Rolling back to 0.13 |
|---|---|
| None is open. | Safe. 0.13 finds each key by its id. |
| The new keys are delivered, and the VTA has not said to switch. | Possible. 0.13 goes on with the old keys and never answers the VTA. An administrator must confirm each step from then on (`pnm did-mgmt key-changes list`, then `advance`). |
| The VTA has said to switch, and the document still lists the old keys. | **Do not roll back.** The service has already destroyed the old signing key, and 0.13 would look for exactly that one: it cannot sign until the document drops the old key. Finish the change first. |
| The change is finished: the document lists only the new keys. | Safe. |

A key that was destroyed because it was revoked or retired does not come back
with a rollback, and must not.

**The right `context-secrets-release`** can stay. A 0.13 service fetches its keys
with it too, over TSP or DIDComm. If the credential must have `key-export` again,
an administrator grants it at the VTA.

### Trust Tasks signed with two keys

A 0.14 node whose DID document lists an ML-DSA key signs its replies with that
key and its Ed25519 key together. 0.13 refuses such a reply.

- **No node lists an ML-DSA key:** nothing to do. The order does not matter.
- **A node lists one:** roll back all nodes of the deployment together. Where a
  0.14 service stays in use, stop it and forget each rolled-back DID, so that it
  sends that one a single signature again:

  ```bash
  did-hosting-control --config config.toml identity-proof-sets --forget <did>
  ```

  0.13 does not read the `cryptoPosture` in a document. A node that required
  post-quantum proofs no longer does so after the rollback.

### Steps

1. Check that no key change is open: `pnm did-mgmt key-changes list` at the VTA.
2. Take a backup, and stop every node. Nodes that share one store go back
   together.
3. Install the 0.13 binaries. The config files can stay.
4. `health` each config, start the services, and resolve a known DID.

Restore with the backup tool of the release you are going back to, into an
empty store; see [backup and upgrade](backup-and-upgrade.md#restore).

## Recovering an assignment or purge

None of these need a binary rollback. Each is a Trust Task; send it from the
console (**Servers** and **Domains** pages) or with
`send-trust-task` (see [sending Trust Tasks](sending-trust-tasks.md); the
payloads are in the [catalogue](trust-tasks.md)). The signing key must be an
`admin` in the control plane's ACL.

### A domain was unassigned by mistake

An unassignment schedules a purge on the edge after
`hosting.unassigned_purge_grace` (default 2 h). Within the grace window,
assign it again — the edge cancels the pending purge:

```bash
did-hosting-control send-trust-task --key admin-key.json \
  --type domain/assign/0.1 \
  --payload '{"instanceId":"<instance-id>","domain":"<domain>"}'
```

Find the instance id with `registry/list/0.2`. A standalone edge runs the purge
sweep itself (every minute), as the daemon does, so once the grace has passed
the DIDs are gone from that edge. They are still on the control plane, which
holds the record: re-assign the domain and the edge is resynced. Only the
control plane's own copy needs a backup to recover.

### "Purge now" hit the wrong domain

`domain/purge/0.1` deletes every DID on the named domain from the control
plane immediately, with no grace (and from the edges, with `purgeServers`).
There is no in-place recovery: restore the control plane's store (or the
daemon's) from backup. Edges are then resynced from it.

`registry/purge-domain/0.1` (`{"instanceId", "domain"}`) purges one domain from
one edge only. The control plane still holds the DIDs: assign the domain to the
edge again to restore them.

### A deleted domain left DIDs behind

Run the purge once more:

```bash
did-hosting-control send-trust-task --key admin-key.json \
  --type registry/purge-domain/0.1 \
  --payload '{"instanceId":"<instance-id>","domain":"<domain>"}'
```

### A restore refuses a DID

A restore never rolls a DID's history back: each restored `did:webvh` (or
`did:webs`) log must verify, match its record, and extend both the backup's
own high-water mark and whatever the target store already holds for that DID.
If a DID changed after the backup was taken, the restore is refused and nothing
is written, not even `config.toml`. Restore into an empty store to start from
the backup's state; on an edge, prefer a resync from the control plane, which
sends each DID's current log. An interrupted restore is safe to run again.

## Audit trail

After any non-trivial rollback or recovery, record:

- the backup file used and the release that wrote it;
- times of stop, restore and start;
- the DIDs and their domains afterwards — the console's DID list, or
  `did/list/0.2`:

  ```bash
  did-hosting-control send-trust-task --key admin-key.json --type did/list/0.2 \
    | jq '.records[] | {mnemonic, domain}'
  ```

- the instances and their served domains (`registry/list/0.2`).

Attach these to the incident record.
