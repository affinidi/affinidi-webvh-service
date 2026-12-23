### Changed — wallet sign-in runs on `vti-oob-server`, and serves the operational exchange

Wallet sign-in (`auth/oob/*`) is now served by `vti-oob-server`, the
implementation of the exchange the VTI services share, in place of this
service's own copy of the state machine. The control plane supplies only what
is its own: the ACL as the rule for who may sign in, its identity as the step
signer, the verifier for the member's `identify` and `grant`, and the console
session `redeem` issues (bearer tokens under `ext`, bound to the browser's
starter key, as before).

Besides the attested exchange (`claim/0.2`, `prove/0.3`, `respond/0.3`, whose
steps are signed for `assertionMethod`), the operational exchange is served:
`claim/0.4`, `prove/0.6` (`identify/0.2`) and `respond/0.4` (`grant/0.4`),
every step signed for `authentication`. The browser wallet plugin uses it, and
falls back to it from `claim/0.2`.

Sign-in records now live in a small local store under the data directory
(`<data_dir>/oob-sign-in`), opened and emptied at startup under a lock file
(`<data_dir>/oob-sign-in.lock`): replicas sharing a data directory now fail
to start (the second cannot take the lock), and a store that cannot be
opened stops startup. The lock is advisory and not reliable on NFS or other
network filesystems; keep the data directory on local storage. As before,
no sign-in in progress survives a restart, and wallet sign-in needs a single
control-plane replica. Ended requests and expired ids are swept by a new
`auth-oob-sweep` periodic task. `request` and `redeem` replies are signed for
`authentication`, as every other reply.

### Changed — a service at key assurance level 2 keeps signing members in

When the service's own DID separates its keys by role (key assurance level 2
or 3: `keyRoles`, or `keyAssurance.level` above 1), the service signs its Trust
Tasks with its `operational` key (VTI-KEY-081), picked by role rather than as
the first `authentication` entry, and receives on its `messaging` key. Key
roles that name no operational key are refused rather than the attestation key
being used. At level 2 or 3 the attested sign-in exchange is not served: its
versions are answered `unsupportedVersion` (VTI-KEY-087), and a wallet falls
back to the operational exchange. The level is read from the service's own DID
document and read again after its identity changes.

Not yet served: `respond/0.5` (`grant/0.5`), the exchange a wallet uses to sign
in an identity that is itself at key assurance level 2. It needs a
`vti-oob-server` release after 0.36.

### Security — wallet sign-in's records and sessions are bounded

`auth/oob/*` documents are accepted for at most five minutes after their
`issuedAt`; a stated `expiresAt` can shorten that, never lengthen it, so no
document makes the service remember its `id` for longer. An `id` is recorded
only for a `request` or for a document about a request that exists, the
record holds at most 250,000 ids and refuses as `unavailable` past that (as
does a sign-in record that cannot be read), and non-`request` documents, open
requests (10,000) and open `redeem` polls (1,000) each have a global ceiling;
documents about a live request have their own budget (12,000 a minute),
apart from the 6,000 a minute for the rest, so junk cannot crowd out a real
sign-in. Every global budget is charged before the document's proof is
checked, so no proof check escapes a ceiling. One request has at most 24 ids
recorded (its steps and polls; a poll refused for want of a slot spends none);
past that its documents are refused unrecorded, so no request — anyone can
open one — fills the record, and the budgets over the longest retention stay
under half the cap. Per-address caps count an IPv6 client's
network, as every other per-address limit. An unusable document `id` is
`malformedRequest`. A wallet session lasts at most eight hours whatever the
grant's `sessionEndsAt`, and a `redeem` whose reply cannot be signed ends the
session it created.

### Security — at key assurance level 2 only the operational key signs

`import-secrets` and the sealed VTA bundle import pick the signing and
key-agreement keys by role and `key_id` — the document's `operational` and
`messaging` keys — rather than the bundle's first Ed25519 and X25519 entries.
Boot and every identity reload refuse a stored signing key that is not the
private half of the key the DID document lists for signing — read as
`publicKeyMultibase` or an Ed25519 `publicKeyJwk`, any other form refusing —
and when the document cannot be read at boot, a generation that separates its
keys by role is held to the key recorded with it, or refused. Every reload
re-checks, `Unchanged` ones included: once the document no longer lists the
key the service signs with (a raise to level 2 whose operational key is not
in the secret store), or names no key the service may sign with, signing is
suspended: every Trust Task is refused `unavailable`, the key leaves the
secrets resolver and the messaging profile so no TSP or DIDComm envelope is
signed with it, and a security alert is logged. A reload reads the service's
own hosted log first, ignores a document older than the newest version seen
(recorded with the identity generation), and resumes signing only on a
document at least as new as the one that suspended it — never on one
resolved over the network, whose log cannot be seen; a restart re-checks.
Where the service hosts its own log, a network-resolved document neither
suspends nor resumes. The newest version seen is kept per DID (a DID change
starts again). The service refuses to start on its own hosted log when the
log cannot be read or does not validate (a network copy is never used in its
place), or when it is older than the newest version recorded (a restore from
an older backup), since it may list a key since retired; the new offline
`identity-accept-older-log` command accepts such a log deliberately, logged
as a security alert and recorded on the identity generation, which the next
boot reports once as a security alert. Identity generations that cannot be
read now refuse startup rather than being skipped and overwritten, and
refuse `identity-rotate-keys` before it writes anything (no orphaned secret);
a rotation also refuses a local log older than the version recorded, and
records the version it appends. Generations
recorded before this release carry no version mark, so the first boot after
upgrading cannot detect an older log; the mark is recorded from then on. Each suspend and resume rebuilds the messaging
listener, so TSP and DIDComm stop signing with a suspended key and sign
again once it resumes; a rebuild that fails is retried on the next reload.
`import-secrets` reads the service's own hosted log before resolving over the
network, and `identity-rotate-keys` and `identity-scid-alias` hold the signing
key to the document as boot does. A retired
identity generation keeps only its key-agreement key: its signing key never
signs again. A wallet sign-in believes the service's key assurance level only
for the signing key it was read for, so the attested exchange is never signed
with a new operational key. `identity-rotate-keys` and the self-managed
publish of the sign-in services refuse a DID at level 2 or 3: its log is
signed by an update key the VTA holds.
