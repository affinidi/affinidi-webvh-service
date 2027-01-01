# DID Hosting Service — Project Instructions

## did-hosting-daemon: the unified binary

`did-hosting-daemon` is a self-contained, single-binary deployment that embeds
**all the main features** of `did-hosting-server`, `webvh-witness`,
`webvh-watcher`, and `did-hosting-control` in one process. It is the
recommended deployment for single-host operators; it is not a strict
superset of the standalone services.

The daemon shares the same on-disk store, the same DID-management
surface, the same DIDComm protocol, and the same UI as a standalone
control + server pair. Where standalone deployments coordinate over the
network (HTTP stats sync, server-push, registry health checks against
remote instances), the daemon coordinates in-process — same outcomes,
fewer wires.

### What the daemon mirrors from the standalone services

When you add capability to `did-hosting-server` or `did-hosting-control`, mirror it
in the daemon if it falls into any of these buckets:

Parity is kept by construction, not by copying, and tests fail when it
breaks:

- **CLI commands.** Shared subcommands are `#[derive(Subcommand)]` groups
  defined once — `did_hosting_common::server::cli` (identity, TSP, keys,
  VTA), `did_hosting_server::cli::DidCommand`,
  `did_hosting_control::cli::{AdminCommand, StatsCommand}` — that each
  binary `#[command(flatten)]`s into its `Command`. Add a subcommand to a
  group, not to one binary. Each standalone `Cli` lives in its crate's
  library so `parity_tests` in the daemon can check that the daemon's
  subcommands cover both (minus an explicit, normally empty, allowlist).
- **Startup initialisation.** Shared boot steps are functions both
  sides call: `did_hosting_server::server::run_first_boot_init` (lenient
  on an edge, strict in the daemon), `check_store_integrity`,
  `auto_bootstrap_dids`; `did_hosting_control::server::AppState::build`
  (the one recipe for a control plane's state — `run`, the daemon's
  `build_control` and the tests use it) and `startup` (challenges, badge
  backfill, DID index, registry seed, sign-in readiness). A new boot step
  goes in one of these, not in `run()` or `run_daemon()` alone.
- **Background tasks.** Periodic work is data: each service builds its
  ticks as `PeriodicTask`s (`did_hosting_common::server::supervise`) —
  `did_hosting_server::server::storage_tasks`,
  `did_hosting_control::server::{storage_tasks, background_tasks}` —
  named by constants in each crate's `server::tasks`. The standalone
  binaries run them with `run_periodic`; the daemon merges the storage
  lists into `run_daemon_storage_task` (one task, first name wins) and
  starts the control plane's workers with the same `spawn_workers` the
  standalone control plane uses, both minus `DAEMON_SKIPPED_TASKS` — the
  omissions below, by name. `parity_tests` fails if a standalone task is
  neither run by the daemon nor skipped. Add new periodic work to a
  service's task list and its name to `tasks`; never to `run()` alone.
- **Supervision.** Long-running work runs under a `Supervisor`: a
  restartable task (`Policy::Restart` — the outbox, the sweeps, the
  edge's registration and reconcile loops, stats sync) restarts with
  backoff; a critical one (`Policy::Critical` — the HTTP listener, the
  storage thread/task) shuts the process down non-zero. Shutdown runs in
  stages, each within `SHUTDOWN_STAGE_DEADLINE` (30 s): workers, then the
  messaging service (awaited), then HTTP, then hand-offs
  (`AppState::background`), then storage — so the last flush and persist
  see every write. Spawn new long-running work on the supervisor, not
  with a bare `tokio::spawn`.
- **Route changes.** The daemon merges server (public DID resolution
  only) + control (its Trust Task listener, `/api/health`, the browser
  sign-in routes and the UI) at root. Neither has a REST management surface:
  every management operation is a Trust Task. The server has no
  management routes at all — an edge serves resolution, `/api/health` and
  its Trust Task listener (`POST /api/trust-tasks`, which the daemon does
  not mount: the control plane's listener serves that path). Route
  additions to either service must be tested in daemon mode.
- **DIDComm message types.** The daemon runs the control plane's
  inbound DIDComm listener (`build_control_router`). Any new `MSG_*`
  routed there is automatically picked up; no separate daemon wiring
  needed.
- **Service identity rotation.** The daemon's *own* DID identity — the
  generation model, the rotation trigger, the expiry sweep, and the
  old-mediator drain — is owned by the **control plane**, because in
  daemon mode the control plane runs the only DIDComm listener. The
  embedded server's and witness's rotation paths are inert by
  construction: neither starts a listener, so their `didcomm_service`
  slot stays empty and `rebuild_listener` no-ops. **Do not mirror
  rotation into the embedded server** — the no-op falls out of the
  daemon's existing shape and needs no conditional skip. See
  `docs/identity-rotation-design.md`.

- **TSP transport.** The daemon inherits TSP for free: it starts the
  control plane's `start_didcomm_service`, which carries TSP on the same
  mediator socket (which transports it serves follows its DID document
  unless `features.*` is set). Inbound TSP frames dispatch through the same
  transport-agnostic `dispatch_inbound` core, so new Trust-Task handlers
  are reachable over TSP with no separate daemon wiring. See
  `docs/tsp-transport.md`.

### What the daemon intentionally does NOT mirror

These are deliberate omissions, not parity violations. If you find
yourself about to "fix" one of these, check first whether it makes
sense in the all-in-one model. Each background task they mean is named
in the daemon's `DAEMON_SKIPPED_TASKS`; the control plane's
`domain-purge-sweep` is skipped there too, because the server's
`purge-sweep` (which the daemon runs, under the control plane's path
locks) deletes the domain record as well.

- **The server's own DIDComm listener.** The daemon's embedded server
  does not run its own DIDComm — the control plane's listener handles
  the full provisioning protocol on the authoritative store. The
  server's DIDComm path applies only to the distributed deployment
  where it receives sync updates from a remote control plane.
- **Stats sync.** A standalone edge periodically sends its stats deltas
  to its control plane as a signed `server/stats-sync` Trust Task over the
  transport the control plane's DID document advertises. In the daemon,
  stats are shared in-process via `Arc<StatsCollector>` — there is no
  round-trip and the sync task is not spawned.
- **Outbound ATM / mediator client for inter-service sync.** No
  external servers exist to push DID updates to from a daemon's
  control plane, so `server_push` is effectively a no-op against an
  empty registry. Don't conditionally skip it — the no-op is cheap and
  the same code keeps working if an operator does register a remote
  instance.
- **Registry health-check loop.** The standalone control plane pings
  registered service instances periodically. In a default daemon
  deployment the registry is empty (the daemon is self-contained), so
  the health-check is redundant and not spawned. The daemon *can* host
  remote service instances if an operator populates
  `[[registry.instances]]` or accepts inbound `MSG_SERVER_REGISTER`
  messages — that's an unusual deployment, and in that case the
  dashboard's "last seen" indicator and each instance's advertised-service
  badges (`ServiceInstance.advertised_services`, refreshed on the same
  loop) will be stale until you switch to standalone control or wire the
  loop in manually. Instances still get their badges resolved once, at
  registration. Use standalone control for managing remote services as
  the supported path.
- **Self-registration with an external control plane.** A daemon does
  not register itself anywhere — it *is* the control plane.

### When in doubt

Contributors hesitating between "mirror this in the daemon" and "skip
it" should ask: *does this capability require coordinating with
something outside this process?* If yes, it's probably one of the
intentional omissions above. If no, it's parity work: put it in the
shared function, group or task list both sides consume (above), and the
daemon picks it up.

## Source of record: control plane authoritative, edges ephemeral

There is one source of record for DID hosting: **the control plane.** It owns
the authoritative state — the `DidRecord`, the signed `did.jsonl`, the
**agent-name registry** (`record.agent_names` + the `name:{domain}:{name}`
index), owner and domain assignments. Everything else is downstream of it.

- **The agent (VTA) is an external publisher *into* the control plane.** It
  holds the DID's update key and produces signed `did.jsonl` versions, but it
  publishes them *to* the control plane (`register_did_atomic` — the
  `did/register` task — and the agent-name ops). It is a source of *documents*, not of record — the
  control plane decides what is stored and served.

- **Hosting servers (edges) are lossy and ephemeral — treat them as caches.**
  An edge *derives* its view (served names, the index) from the logs the
  control plane syncs to it (`control_register::apply_single_update`); it can
  be wiped and rebuilt from the control plane at any time. Never keep state on
  an edge that isn't reconstructible from a control-plane sync, and never treat
  an edge's derived view as authoritative.

**The load-bearing consequence:** every control-plane write must keep the
authoritative state correct *by itself* — you cannot lean on an edge to hold or
repair it. Concretely, `register_did_atomic` (`did/register`, the only live publish
path) **reconciles the agent-name registry against the published document** (`reconcile_agent_names`):
a name the signed document claims via `alsoKnownAs` is registered `enabled` with
its index; a previously-served name the document drops is released; a **parked**
(`enabled: false`) name is preserved even though it's absent from the document
(parking deliberately drops the claim while holding the reservation, which the
log alone can't express). This is why a name can be bound by a *plain* publish
(the VTA editing `alsoKnownAs`) and then parked — the registry is authoritative
and always in step, not dependent on the explicit `agent-name/*` ops having been
the one to add it. Edge derivation mirrors the same rule so an edge structurally
cannot serve a name the document doesn't claim (Layer-1), but the control plane's
reconciled registry — not the edge — is the truth.

**Reconciling is not trusting.** Deriving the registry from `alsoKnownAs` says
what a document *claims*, never that the claim is allowed. So the reconcile
applies the same preconditions the explicit `set` verb does — reserved names
refused, a name held by another DID refused, all under `path_locks.guard` for
the DID *and* a per-name lock (`did_ops::lock_agent_names`; the DID's lock
first, then the names in sorted order) — and the invariant to preserve when
touching any of this is:

> **A name only ever changes owner through an explicit `remove` by its current
> holder** (or the deletion of the DID that holds it, which releases its
> names).

Layer-1 verification cannot enforce that for you, and it is worth understanding
why: after a hijack the new holder's document genuinely claims the name and the
index genuinely points at them, so a resolver's `alsoKnownAs` round-trip passes.
Layer-1 proves a served name is claimed by the DID it resolves to; it says
nothing about *who was entitled to claim it*. That check exists only here.

### Three roles — and why the control plane is never advertised

Keep these distinct; conflating them is what makes "where do I manage this DID?"
sound like a protocol gap when it isn't:

- **Owner** — a VTA *or some other external system*, **never** the hosting
  platform. It authenticates to the control plane and the record stores `owner =
  auth.did` (that authenticated DID; see `register_did_atomic`). The owner holds
  the update key and knows its control plane out-of-band, because it registered
  the server.
- **Control plane** — the authoritative registry **and** the publishing
  endpoint. Custodian of the DID; pushes to edges. **Not** the owner — just the
  infrastructure the owner publishes through.
- **Edges** — lossy caches the control plane publishes into.

**Decision (settled): a managed DID does *not* advertise its control plane, and
the control plane is not otherwise discoverable from the DID.** This was
considered — a signed `WebVHControlPlane` service entry in each managed
document, or a `.well-known` / `server-info` pointer — and rejected:

- **It leaks the wrong thing.** Per-DID advertisement publishes an enumerable
  map ("these N DIDs → control plane X") of the single highest-value,
  authoritative endpoint in the system, for a benefit that evaporates on
  inspection. The *association* is the sensitive part; do not stamp it into
  permanent public documents.
- **The only real driver was operator recovery** (a VTA that lost its local
  server-map), and that is **operator state, not identity data** — it belongs in
  the operator's backups / config / runbook alongside the seed, not in a public
  DID document. A holder's DID document stays about the holder (their keys, the
  services *they* offer), never about the infrastructure hosting it.
- **Cross-owner hand-off** (a different VTA taking over) is the one case that
  might seem to need discovery, but it hits the ownership model first
  (`owner = the old VTA`; transfer needs `change_did_owner`, authorized by the
  current owner or an admin). That is a recovery/authorization problem, not a
  discovery one — discovery was never the bottleneck.

If a genuine cross-agent need ever appears, the *only* acceptable shape is a
**domain-level, auth-gated** lookup at the **edge** (the domain is already in
the DID string): the caller proves it controls a DID on that domain, and only
then does the edge reveal its control plane — one relationship, not per-DID, and
nothing visible to anyone who could not already act on it. Until then, note that
the unauthenticated `server/info` Trust Task is served by the **control plane**
(not the edge), so nothing about the topology leaks today. Keep it that way.

## Privileged messages are authorised on their proof, never on the transport

Every inbound message that changes state or discloses more than public data —
control→edge sync and domain ops, edge→control registration/stats/pongs/acks,
DID management, ACL, auth — is a Trust Task document authorised on its **own
Data Integrity proof**: `issuer` in-band and exactly the expected peer, the
proof's `verificationMethod` controlled by that issuer, `recipient` = this
service, fresh `issuedAt`, replay-keyed on `(issuer, id)`, and
`proofPurpose: authentication` with the key under the signer's `authentication`
relationship — these are operational messages; `assertionMethod` is for
attestations (credentials) only. The one entry point
is `did_hosting_common::server::trust_tasks::bound::verify_sender_bound`
(the control plane's `dispatch_trust_task_doc` gate; the edge's
`verify_control_plane`).

- **One table, one rule per task.** The control plane's Trust Tasks are the
  rows of `did-hosting-control/src/control_tasks` (`control_tasks!`), keyed on
  the generated `Payload::TYPE_URI`, typed with the generated request and
  response, each with a `ProofRule` the gate enforces: `Optional` (only
  `server/info`, `auth/passkey/login/start` and
  `auth/passkey/enroll/redeem/{start,finish}` — whose authorisation is the
  invite's token and claim code — plus discovery and `auth/challenge`),
  `Authentication` (operational), `AssertionMethod` (an
  approver's decision), `SessionKey` (a passkey login, signed by the `did:key`
  its session is bound to), `BoundKey(purposes)` (see below). A new task is a
  new row; never a hand-built reply. `POST /api/trust-tasks` is the HTTPS
  binding of the same dispatch: the document's proof authorises, a bearer
  session is optional context.
- **Console sessions in cookies** (`did_hosting_common::server::auth::console_session`,
  `did-hosting-control/src/console.rs`). A cookie is read, or set, only for a
  request with `X-Console-Session` that passed `console_request` (its `Origin`
  is `public_url`'s); never as a fallback for a bearer. The console
  (`did-hosting-ui/lib/session.ts`) uses nothing else: never give its page a
  token to hold. A new task that issues
  tokens asks `console::delivery` before it spends anything, and keeps the
  tokens out of the answer with `ConsoleExchange::keep` or `withhold`: replies
  are signed, so nothing can take them out later.
- **Bound-key rows: `auth/oob/*`** (wallet sign-in with a trigger link,
  `did-hosting-control/src/oob`). Served through **`vti_oob_server`**, the
  one implementation of the exchange the VTI services share: never extend a
  local copy of the state machine; a change to the exchange lands there and
  arrives here as a version bump. The control plane supplies only its
  `OobHost` (`oob::host`: the ACL as the eligibility rule, its identity as
  the step signer, `TransportBoundVerifier` for the carried `identify` and
  `grant`, the console session `redeem` issues). Each version
  `vti_oob_server::URIS` serves is a `@bound_key(...)` row of the table,
  typed with `did_hosting_common::tasks::auth::oob`. Their issuers are fresh
  Ed25519 `did:key`s the exchange binds (`K_a`, `K_b`), never in the ACL, so
  `ProofRule::BoundKey` differs from the other rules in exactly these ways,
  and no others: HTTPS only; any bearer session is ignored (a `redeem` beside an
  `Authorization` header is refused: it sets a cookie session); the family's
  admission (size, per-address and global limits, the portal `Origin` on
  `request`) runs before any proof work; the proof must be by the issuer's
  own key for a purpose the row lists, verified locally
  (`verify_bound_key`); no ACL pre-filter; and no shared replay cache — the
  family keeps its own accepted-id record (`oob::http::exchange`, which also
  checks the outer document's recipient and freshness, as a spine would),
  because a stranger can mint keys for free and the shared cache fails closed
  for every task. Its records live in a small local fjall store of their own
  under the data directory, emptied at boot. Its replies are
  `RoutedReply::Sealed`: steps signed by `vti_oob_server` through the host,
  so the router does not re-sign them. Don't give `BoundKey` to a task whose
  signer is a DID the service knows; that is what the other rules are for.
- **Key assurance level 2 and wallet sign-in.** At level 2 or 3 the service
  signs Trust Tasks with its `operational` key only (VTI-KEY-081;
  `identity::kids_from_document` picks it by role, `vta_sdk::node_keys`), and
  serves none of the attested exchange (`claim/0.2`, `prove/0.3`,
  `respond/0.3`), answering them `unsupportedVersion` (VTI-KEY-087,
  `OobRuntime::serves_attested_steps`, read from its own DID document). The
  operational exchange (`claim/0.4`, `prove/0.6`, `respond/0.4`) is served at
  every level.
  The signing *key* must match: a VTA bundle is imported by role and
  `key_id` (`identity::identity_keys_from_bundle`), and boot and every
  reload refuse a stored signing key that is not the document's key for the
  signing kid (`identity::signing_secret_matches`). A level is believed only
  for the signing kid it was read for (`serves_attested_steps_with`), and is
  forgotten *before* a reload. A retired generation never signs: its signing
  key is never loaded. Every reload re-checks the live signing key against
  the document (`settle_signing`); a key the document no longer lists
  suspends signing (`ServiceIdentity::suspend_signing`), and
  `identity_signing_secret` refuses while suspended, so every Trust Task is
  answered `unavailable`, and the key leaves the resolver and `secrets()`. An
  unreadable key form refuses, never passes. A reload reads the local log
  first (`own_document_versioned`), ignores a document older than the
  generation's `doc_version`, and resumes only on a document at least as new
  as the one that suspended (never an unversioned network one; and when
  this store hosts the own log at all, an unversioned document decides
  nothing — `hosts_own_log`). The version mark carries over only for the
  same DID (`carried_doc_version`). Boot refuses to start on a hosted log
  that cannot be read or validated (never a network copy in its place) or
  that is older than the mark (`screen_boot_log`); only the offline
  `identity-accept-older-log` resets the mark, with a security alert, and
  records it on the generation (`older_log_accepted`), which the next boot
  reports once. Boot reads generations strictly (`load_generations_strict`):
  one that cannot be decoded refuses to start and is never persisted over. Any
  change of suspension state rebuilds the messaging listener, whatever the
  outcome: its profile copied the secrets. The rebuild is claimed against
  the mark the listener was last built at
  (`ServiceIdentity::claim_listener_rebuild`, noted by
  `rebuild_own_listener`), so a failed one is retried and concurrent reloads
  rebuild once. Wallet sign-in records at most `MAX_IDS_PER_REQUEST` ids per
  request, spent where the id is recorded and refunded when it is not; a
  `redeem` takes its poll slot before either. The service never signs its own DID log at level 2 or
  3 (`own_did_entry::OwnEntryRefusal::KeyRoles`, `identity_rotate`): the VTA
  holds that log's update key.
- **Wallet sign-in's bounds — do not loosen.** `auth/oob/*` documents are
  accepted for five minutes (`OobHost::freshness_policy`; `expiresAt` only
  shortens). An `id` is recorded only for a `request` or a document about a
  request that exists, under a fail-closed row cap (`MAX_ACCEPTED_IDS`).
  Global ceilings on non-`request` documents (charged in `admit`, before the
  proof check, after the one `names_a_request` lookup, whose answer reaches
  `exchange` through `HttpsFacts::admitted`), open requests and open polls;
  the crate's per-address caps get `client_ips.key_of`, never the raw IP. The
  records are opened eagerly at startup under a per-data-directory lock
  (one control-plane process per data directory) and swept by the
  `auth-oob-sweep` periodic task. A wallet session lasts at most eight hours;
  a `redeem` whose reply cannot be signed ends the session it created. Its
  tokens go only into cookies (`ConsoleExchange::sign_in`, header or not), and
  only for a completed sign-in: `redeem/0.7` also answers 200 for a
  declined or cancelled request, and 202 for "not yet", both signed without
  tokens.
- **Two passkey stores.** Login (`purpose: session`) passkeys live in
  `KS_SESSIONS`; step-up-only passkeys in `KS_PASSKEY_STEP_UP`. The login
  ceremony reads `KS_SESSIONS` only — never make it read both. Enrolment
  invites are stored hashed (`passkey::invite`); never store or log a token
  or claim code.
- **A transport's sender is a routing hint.** `ctx.sender_did`, a TSP sender
  VID, a DIDComm `from` — each is only required to *agree* with the proof.
  Never authorise, ACL-check, or key a replay cache on one. Don't add a bare
  `MSG_*` route that acts on `ctx.sender_did`; add a trust-task arm behind the
  gate.
- **Replies are signed** (`seal_reply` on both sides) — every non-error
  trust-task response, every transport. A `trust-task-error` is signed when the
  request verified: an edge signs those to its control plane, and the control
  plane those to ACL members (and admitted watchers), sign-in tasks included, but
  not again for a copy of the document. To anyone else it stays unsigned, except
  the refusal for want of a post-quantum proof, which is signed once per document
  and within a per-source limit.
  No signing identity → the control plane refuses to start
  (`signing::require_signing_identity`, called by both `server::run` and the
  daemon's `build_control`); the dispatch path also refuses at request time.
- **Only a human approver's decision is `assertionMethod`.** Everything a
  service signs, approval *requests* included, is `authentication`. Decisions
  (consent, step-up) are checked with `TransportBoundVerifier::verify_approval`
  — `assertionMethod` purpose *and* relationship, deactivation check — never
  the bare `ProofVerifier::verify`. **The one exception** is the attested
  `auth/oob/*` exchange at key assurance level 1: its replies to the
  approver's wallet key `K_a` (step 1 `claim/0.2`, step 2 `prove/0.3`,
  `respond/0.3`, and a `cancel` sent by `K_a`) are signed for
  `assertionMethod`, as that exchange's specifications require. The
  operational exchange (`claim/0.4`, `prove/0.6`, `respond/0.4`) signs every
  step for `authentication`, and at level 2 or 3 it is the only one served.
  Don't widen the exception further; it goes when the attested exchange does.
- **An edge never answers a document that failed `verify_control_plane`** —
  no signed refusal (it would settle an op the control plane never sent), no
  unsigned one. Transient failures (unresolvable signer DID, storage/I-O) are
  reported retryable so the control plane keeps the op queued. On HTTPS that
  is a bare `403` (unverified) or `503` with `Retry-After` (transient), never
  a document; on DIDComm and TSP, no reply.
- **Outbound privileged documents are signed** (`build_signed_request`, signed
  at send time so retries stay fresh). A new control↔edge op needs both halves.
- **`TransportBoundVerifier` requires an in-band `issuer`.** Don't reintroduce
  an issuer-absent path; the passkey session delegate is per-request, HTTPS-only
  (`with_session_delegate`).
- **A signer whose DID this host holds is verified against the host's own
  stored log** (`crate::local_signer`, `Authentication`-rule rows), not by
  resolving it back to this host: only the servable (witnessed) part of the
  log, a deactivated log authenticates no one, and a disabled slot does not
  lock its holder out (authority is the ACL entry's). Only a proof by the
  signer's own key takes this path; a UI session's `did:key` delegate goes
  through the shared verifier. Approvals
  (`AssertionMethod`) keep the resolving path. A slot that is gone or does not
  hold exactly the signer's DID falls back to resolution.
- **A proof failing against a cached DID document is re-resolved once**
  (rate-limited per DID with its path, query and fragment removed, bounded
  map) before refusal, so a rotation
  doesn't strand a peer; the cache TTL is `DID_CACHE_TTL_SECS`. A DID that
  could not be resolved at all is not re-resolved (it is reported retryable).
- **Signers outside the ACL never touch the shared replay cache.**
  `messaging::replay_partition` picks where a signed document is recorded:
  open reads (`server/info`, discovery, an unserved `auth/oob/*` version)
  nowhere; ACL members (and admitted watchers) in the shared cache; any
  other signer of a sign-in row (`auth/*`, passkey login, invite redemption)
  in `crate::unlisted_signers`' sign-in cache, with a per-source quota; a
  `did:webs` self-registration in a third, small cache. A record in any of
  these three is a replay for all of them. A fourth, `refusals`, is no replay
  cache: it records which documents of such signers got a signed refusal. Such a signer's proof (unless it is a
  self-registration, verified against its own key event log, or the
  delegate of a member whose signed evidence names it —
  `trust_tasks_auth::vouched_delegate`) is verified under bounds: key-free
  checks first, then — only for a DID that needs a network resolution — a
  bounded number of resolution slots, a shared rate and a timeout, with no
  forced re-resolution. A proxied login's principal must be in the ACL
  before its delegation evidence is checked, and that check resolves only
  the principal. Keys like `did:key` cost nothing to mint; never let such a
  signer's records or resolutions reach what ACL members depend on.
- **Edges verify what they serve.** A synced webvh log must pass the chain
  check and strictly extend the held log and the per-DID high-water mark
  (`control_register::verify_history`); a deactivated DID takes no further
  entries. Every path that replaces an edge's log goes through
  `verify_history` and `stage_high_water`.
- **Re-sync compares identity, not just versions** (`server_push::
  edge_is_current`), and domain assign/unassign/purge are re-sent on each
  registration until acknowledged (`server_push::resend_domain_intents`).

## Cross-service networking & integration discipline

This service's primary client is the VTA's `webvh_client`
(verifiable-trust-infrastructure) — its DID publish/update/delete lifecycle
depends on this server's exact wire behavior. Before changing any Trust Task
payload, validation rule, or response shape, read the ecosystem doc set in
`../design-docs/`. That is an internal Affinidi document set for the wider
trust-infrastructure stack, checked out beside this repository by maintainers
and not published (CONTRIBUTING.md says so for outside contributors); the
rules below are the ones that bind this repository, restated so they stand on
their own:

- **`vti-stack-development-guide.md`** — binding rules (R-numbers below);
  paste its pre-merge checklist into PRs.
- **`vti-networking-remediation-plan.md`** — deliverable **D4** covers the
  VTA↔webvh boundary.
- **`vti-architectural-direction.md`** — design-level rationale.

The human-readable architecture and trust model is `docs/architecture.md`; keep
it in step when you change a rule here.

Rules that bite hardest here:

- **The request contract includes what you *ignore* (R3.2; R3.6: find every
  consumer before changing a contract).** Worked example, now resolved: the VTA
  sends the domain it intends as a cross-tenant safety check and documents a
  `did-management:unknown_domain` rejection. When management was REST, the
  handlers had no `Query` extractor, so the parameter was silently dropped and
  the protection did not exist on the wire. Today the domain is a Trust Task
  payload field, and the control plane enforces it: `did/register` checks it
  against the DID's host (`did_ops::ensure_requested_domain_matches_did`) and
  `did/list` refuses an unknown one, both as `unknown_domain`. Keep it that
  way for any new safety field: enforce it, or coordinate its removal with the
  VTA; never accept-and-ignore.
- **Validation rules are contract too:** `validate_mnemonic` is still
  lowercase-only (`server::mnemonic`). As of 2026-11 that means a VTA cannot
  pick a slot path that is a mixed-case base58 SCID; whether the VTA's
  final-mode create still depends on doing so has to be checked against
  `webvh_client` in verifiable-trust-infrastructure, not assumed from here.
  Changing or relying on validation behavior requires checking the VTA-side
  callers in the same pass.
- **R3.2 — reject unknown fields on state-changing bodies** rather than
  ignoring them; a field a client sends and the server drops is a latent
  cross-tenant or authorization bug. The generated Trust Task payloads are
  `deny_unknown_fields`, and so are the config structs.

## Node DID transport model — the document is authoritative

Every node (server, control, daemon, witness) mints its own `did:webvh` and
advertises **how to reach it in that DID document**. Changes to how nodes talk
to each other must keep the document as the source of truth.

- **Advertise messaging transports, not HTTP.** A mediator-configured node's
  DID carries only `TSPTransport` (`#tsp`) and/or `DIDCommMessaging`
  (`#vta-didcomm`) services — **not** a `WebVHHosting` HTTP endpoint. The
  resolution URL is derivable from the `did:webvh` identifier itself, inter-node
  traffic is DIDComm/TSP, and clients reach the control plane's
  `POST /api/trust-tasks` by explicit config (`WebVHClient` takes an explicit
  `server_url`), so nothing discovers the endpoint from the document. Only a **no-mediator (HTTP-only)** node advertises
  `WebVHHosting`, because it has no messaging transport to advertise instead.

- **One builder mints them all.** Every setup path (interactive / recipe /
  online / offline) for server, control, and daemon packages its DID through
  `build_webvh_provision_ask` (a `WebvhDidShape`) in `did-hosting-common`'s
  `server::vta_setup`. Change the `Hosted` template selection there once and it
  applies to all three binaries — don't special-case one. The transport-only
  templates (`did-host-didcomm` / `did-host-tsp`) are still URL-hosted (the
  `URL` var tells the VTA where to publish the log) but emit no `WebVHHosting`
  service. No new vta-sdk template is needed for the mediator-configured shape.

- **Send precedence: document → config → fail.** Outbound trust-task delivery
  picks its binding via `resolve_send_binding` (`server::didcomm_profile`): the
  peer's advertised `TSPTransport` (preferred), then `DIDCommMessaging`, then
  `TrustTaskHTTPS` wins; if the document advertises none of them, the node's
  own configured mediator is the fallback (the compatibility bridge for DIDs
  minted before transports were published; TSP/DIDComm only — a
  document-silent peer is never guessed to speak HTTPS); if nothing yields a
  binding, the send **fails** as unroutable. Do **not** reintroduce a
  blind-DIDComm default. The `TrustTaskHTTPS` tier is the same Trust Task
  `POST`ed to the peer's `{endpoint}/trust-tasks` — the HTTPS binding of the
  same dispatch TSP and DIDComm reach, never a separate REST API — with the
  reply verified synchronously (`trust_tasks::send`).

- **A peer-advertised URL is the peer's to name, not to aim.** The
  `TrustTaskHTTPS` endpoint comes from the peer's own DID document, so it goes
  through the peer endpoint egress policy (`http::vet_peer_endpoint` /
  `http::peer_endpoint_client`, on `affinidi-net-guard`): `https` to a public
  host only — loopback, private, link-local and special-use names are treated
  as not advertised, and the resolved addresses are checked again at connect
  time; no redirects, finite timeouts, a 1 MiB reply cap. URLs an operator
  configured (a control plane, witness or hosting URL) use
  `http::outbound_client` instead. Tests whose peers listen on `127.0.0.1`
  opt in with `send::allow_loopback_peer_endpoints_for_tests()`
  (`test-support` only). Both clients, and each service's
  `TransportBoundVerifier`, are built once and shared: pass the service's
  `trust_tasks_verifier` to a send (`send::Peers`), never a verifier built per
  call. Reply checks use `TransportBoundVerifier::for_replies`, a separate
  forced-refresh allowance over the same DID cache, so unsolicited inbound
  documents cannot spend it.

- **Nothing gates on `WebVHHosting`.** `resolve_send_binding` reads only the
  transport services (`TSPTransport`, `DIDCommMessaging`, `TrustTaskHTTPS`);
  registration and health use the DIDComm identity; the registry's
  `advertised_services` is display-only; DID resolution is identifier-derived.
  Keep it that way — don't make behaviour depend on the hosting service being
  present.

## `did:webs` is hosted, and it breaks two of the shared rules on purpose

`method-webs` (off by default on every binary) lets this service host
`did:webs`. Read `docs/did-webs-hosting.md` before touching it. Two
things there deliberately do *not* follow the patterns the rest of the
multi-method work established — if you "fix" either, you break the
method:

- **It publishes two artifacts and stores one.** `keri.cesr` goes under
  the ordinary `content:{mnemonic}:log` key; `did.json` is **derived on
  every read**, never stored. The only document the service may serve is
  the one the key event log implies, so a stored copy could only ever be
  right or stale — and stale means serving a document from before a key
  rotation. Do not add a second content key or a second cache entry for
  it.

- **Its paths bypass `validate_custom_path`.** A `did:webs` slot's last
  segment *is* the identifier's KERI AID — case-sensitive base64url —
  which the shared lowercase-only grammar rejects on the first
  character. `validate_webs_mnemonic` exempts the trailing AID only.
  Do **not** loosen the shared rule instead: it is what stops two slots
  differing only by case, and operator-chosen path segments still need
  it.

Also worth knowing before you go looking for them:

- **The identifier is built from the slot, not read from the content.** A
  KEL establishes an AID and nothing else, so `did:webs:{domain}:{mnemonic}`
  is constructed and the log is then required to establish exactly that
  AID. This is why `register_did_atomic` takes a `domain`, why a webs
  record's `domain` is load-bearing rather than cosmetic, and why the
  host's port separator has to be percent-encoded when the DID is built.
- **There is no `.well-known` form** — the AID is always the final path
  segment. Don't add one.
- **`resolve_webs` must stay ahead of `resolve_web`** in the fallback
  dispatcher; both serve `/did.json`, and only webs can tell whether the
  slot behind it is a webs record.
- **A `did:webs` outside the ACL may register itself** — only
  `did/register/0.1`, only on a domain in `[[hosting.webs_self_register]]`,
  and only with a proof under a key the *submitted* `keri.cesr` establishes
  (`webs_self_register.rs`). Never verify that proof against a resolved
  document (the DID does not exist yet), never extend it to another task or
  method, and grant the ACL entry only after the slot commits.
- **The service never creates a `did:webs` DID.** `affinidi-did-webs` is
  taken without its `create` feature — the controller holds the KERI
  keys and publishes the stream here, exactly as a VTA publishes a
  signed `did.jsonl`.

## Self-registration: a stranger registers its own `did:webvh`

`did-management/account/register/0.1` admits a party with **no** ACL entry —
typically a VTA embedded in openvtc that minted its DID before it had anywhere
to publish it. Whether a domain admits anyone, and on what terms, is runtime
state (`account::policy`, `did-management/account/policy/{list,set}`);
`[[hosting.guest_register]]` only seeds it at first start. Read
`docs/guest-registration-design.md` before touching it. What must hold:

- **Two separate proofs, and neither is the other.** The submitted log is
  self-certifying, so the request's proof is checked against the document that
  log implies (`crate::self_certify`, shared with `did:webs`) — never a resolved
  one; that says *who*. The invite or voucher says *may*. Never admit on the
  log alone: a self-certifying DID costs nothing to mint.
- **Cheap checks first** (`account_register::admit`, in the gate): an ACL entry
  (`alreadyRegistered`), the domain's stored terms, the rate limits, the
  evidence, and only then the log and the proof. A stranger without evidence
  must cost a key lookup and a claim-code hash, nothing more.
- **The registration never takes the ACL path**, and the gate refuses it rather
  than falling through. Evidence is re-checked under its lock in the row and
  consumed, and the owner's entry granted, only after the slot commits.
- **The signer is the DID or its listed `did:scid` alias** (VTI-KEY-164: a
  distinct identity, verified by the same log). The proof's key is under the
  document's `authentication`, never an update key. The account is keyed on the
  form that signed, without `src`.
- **The account is an ordinary owner; its terms set it apart.** While its
  `AccountRecord` (`account:{subject}`) exists: every DID it holds sits under
  the domain's path prefixes (`ensure_account_path`), it holds no agent names
  (a publish whose document claims one is refused, not stripped, and so is
  `agent-name/check`), no
  `did/change-owner` (`Cx::auth_unrestricted`), and the terms' quotas — or the
  service's ordinary limits where they state none. Don't key any of this on a
  role.
- **Self-registered accounts expire** (`account_lifecycle`, the
  `account-lifecycle` periodic task, which the daemon runs too). It acts on the
  account's DIDs with the holder's own claims, so a renewal can lift what it
  did — never an administrator's suspension — and it restores only the slots it
  disabled itself. `account/status` is not a liveness signal; renewal and any
  other signed task are. Closing a domain stops new registrations, never the
  lifecycle of the accounts it holds.
- **A self-registered account's `account/renew` and `account/status` never
  depend on its DID resolving**: a disabled account's DID answers 404, and
  renew is how it is restored. They, like every operational request signed by
  a DID this host holds, go through `local_signer` (below).
- **An administrator can exempt an account** (`account/exempt`): the terms and
  the lifecycle stop applying (`is_held_to_terms`), and DIDs the lifecycle
  disabled are restored. Check `is_held_to_terms`, not mere existence of the
  record, wherever a term is enforced.
- **A referral is attribution, never authority.** Verified only when the
  admitting voucher (issuer = `via`) or invite (operator-set) supports it.

## Gotchas worth knowing

- **Wire enums are camelCase.** Vault `secretKind` values are `didSelfIssued`,
  `didcommPeer`, `oauthTokens`, … — never kebab-case. The browser extension
  passes a page-supplied `secretKind` verbatim, so an RP page (e.g. the login
  UI) that sends `did-self-issued` fails schema validation at the VTA. Match the
  shared `vault/_shared/*/vault-entry.schema.json` `SecretKind` enum exactly;
  type the outbound filter as a union so a kebab value fails to compile.

- **Trust Task types are generated here, not imported from `trust-tasks-rs`.**
  Every task version the workspace speaks is pinned in
  `did-hosting-common/trust-tasks.lock` (bundles vendored in
  `did-hosting-common/trust-tasks/`) and generated by that crate's `build.rs`
  into `did_hosting_common::tasks` — the same paths the deprecated
  `trust_tasks_rs::specs` used (`tasks::acl::grant::v0_2`). Only the framework's
  own specs (`trust_tasks_rs::specs::trust_task_discovery`) come from the
  runtime. To add or move a task, run the `trust-tasks` CLI from
  `did-hosting-common/` (`trust-tasks add <slug>/<M.N>`) and commit the toml,
  lock and bundles together; then regenerate the UI's types from the same lock
  (`did-hosting-ui`). Never name a task by a hand-written Type URI string when
  a generated `Payload::TYPE_URI` exists.

- **The `server` code is behind the `server-core` feature.** Tests for
  `did-hosting-common`'s server modules only compile/run with
  `--features server-core` (or `store-fjall`, which enables it). A plain
  `cargo test -p did-hosting-common` silently skips them — and store-backed
  tests need a `store-*` backend feature or they panic on "no storage backend".

- **Never edit a `version =` by hand.** Releases are `major.minor`, live on
  `release/<major.minor>` branches cut from `nightly`, and every crate carries
  the release's version; patches happen only on the release branch. Versions
  move only through the *Cut a release* workflow (`scripts/cut-release.py`;
  `main` goes to the next minor) and the *Prepare a release* workflow (rc /
  GA / patch), and the
  `branch rules` check fails any other PR that changes one. A fix for a
  supported release lands on `main` first, then gets a `backport
  release/<major.minor>` label. See `RELEASES.md`.

  The tooling (`scripts/release_lib.py::set_version`) also moves the internal
  path-dep pins (`major.minor` at a cut, the full version for a patch) and
  refreshes `fuzz/Cargo.lock`. That detached workspace's
  committed lock records `did-hosting-common`'s version, and the Fuzz job
  gates on `cargo fetch --locked` — so a **dependency-requirement bump** in a
  normal PR also needs `fuzz/Cargo.lock` refreshed (`cargo update
  --manifest-path fuzz/Cargo.toml -p <crate>`), or the Fuzz job's short PR
  pass (run for changes under `did-hosting-common/` or `fuzz/`) fails.

- **Never edit `CHANGELOG.md` in a PR.** Record a user-facing change as a new
  file `changelog.d/<short-kebab-name>.md` holding one or more
  `### <Kind> — <title>` entries (Breaking, Changed, Fixed, Added, …; see
  `changelog.d/README.md`). Main's `## Unreleased` holds only a pointer line;
  the release tooling assembles the fragments (`scripts/changelog_fragments.py`)
  at the cut and at GA. The `branch rules` check fails any other PR that
  changes `CHANGELOG.md`, and `release guards` checks the fragments' format
  (`python3 scripts/changelog_fragments.py --check`).

- **Publishing needs `cargo publish --allow-dirty`.** The control plane embeds
  the management UI from `did-hosting-control/ui-dist/` — a gitignored build
  artifact (`npm run build:web` exports there) that an explicit `include` list
  in that crate's `Cargo.toml` carries into the tarball, because the
  `did-hosting-ui` sibling is outside the package and never gets collected.
  Cargo counts the untracked bundle as an uncommitted change, so the flag is
  required; **confirm `git status` is otherwise clean first**, since it
  suppresses the dirty check for everything, not just `ui-dist`. Build the UI
  before publishing — the packaged crate embeds whatever is in `ui-dist` at
  package time and deliberately cannot rebuild it (no Node in a consumer's
  build).
