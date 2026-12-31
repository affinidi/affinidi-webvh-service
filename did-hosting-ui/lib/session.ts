/**
 * The browser's session state: who is signed in, until when, and by which
 * login. Never a token: the control plane keeps the access and refresh tokens
 * in `HttpOnly` cookies this page cannot read (`X-Console-Session`, see
 * docs/architecture.md), and tells it only the facts below.
 *
 * Nothing here is trusted for authorisation — the control plane checks the
 * cookie and the document proof on every request. The UI reads it to name its
 * own `issuer`, to renew in time, and to show whose session this is.
 *
 * Storage: an in-memory cache first — every read in this module is synchronous
 * — mirrored to IndexedDB so a reload can restore it, the same way
 * `session-key.ts` restores the signing keypair. Consoles before this one kept
 * the tokens themselves there; that database is deleted on first load.
 *
 * What protects a session against a script on this origin is that it can copy
 * neither the cookies nor the session keypair, which is generated
 * non-extractable (`session-key.ts`) and signs every task that acts. A script
 * can still use both while the page is open — keeping script off the origin
 * (the CSP) is the boundary for that.
 *
 * The cookies belong to the browser, so every tab is in the same session. A
 * sign-in, a renewal and a sign-out are announced to the other tabs
 * ([`listenForSession`]), and tabs take turns to renew.
 */

import {
  clearSessionKeypair,
  forgetSessionKeypair,
  hasSessionKeypair,
  restoreSessionKeypair,
} from "./session-key";
import { T } from "./task-types";
import type {
  Payload as RefreshPayload,
  Response as RefreshResponse,
} from "./trust-tasks/auth/refresh/0.2/payload";
// `trust-task.ts` imports `endSession`/`getSessionSubjectDid` from this
// module, so a static top-level import back the other way is a genuine
// cycle, not one that "resolves fine": `trust-task.ts` declares `class
// TrustTaskRejection extends ApiError` at module-eval time, and whichever of
// the two modules a caller reaches first leaves the other only partially
// evaluated when that class body runs — `ApiError` is still unbound and the
// `extends` throws. A dynamic `import()` inside `sendRefresh` below defers
// the load until first call, by which point both modules have finished
// evaluating.

/** Which auth path produced the current session. Passkey, wallet holder and
 *  wallet proxy logins all bind the browser's session keypair, which then
 *  signs trust tasks; a session whose key this browser no longer holds ends.
 *  Only step-up branches on this: a wallet session steps up through the
 *  wallet. */
export type AuthMethod = "passkey" | "wallet";

/** What the console knows of its session. Times are epoch seconds. */
export interface ConsoleSession {
  id: string;
  /** The DID signed in: the `issuer` of every document the session signs. */
  subject: string;
  role: string;
  /** When the access cookie lapses. */
  expiresAt: number;
  /** When the refresh cookie lapses; `null` if the session cannot be renewed. */
  renewableUntil: number | null;
  authMethod: AuthMethod;
}

/** The request header that makes a request the console's: `current` acts in
 *  the cookies' session, `issue` signs in or renews. */
export const CONSOLE_SESSION_HEADER = "X-Console-Session";

/** What `auth/refresh` carries for a refresh token, which is in a cookie. */
export const REFRESH_COOKIE_REFERENCE = "cookie:did-hosting-refresh";

/** The `ext` namespace a sign-in's answer describes the session under. */
const SESSION_EXT = "com.affinidi.did-hosting";

function parseSession(value: unknown): ConsoleSession | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Partial<ConsoleSession>;
  const ok =
    typeof v.id === "string" &&
    v.id.length > 0 &&
    typeof v.subject === "string" &&
    v.subject.length > 0 &&
    typeof v.role === "string" &&
    Number.isFinite(v.expiresAt) &&
    (v.renewableUntil === null || Number.isFinite(v.renewableUntil)) &&
    (v.authMethod === "passkey" || v.authMethod === "wallet");
  if (!ok) return null;
  // Only these members: a stored record never carries anything else along.
  return {
    id: v.id!,
    subject: v.subject!,
    role: v.role!,
    expiresAt: v.expiresAt!,
    renewableUntil: v.renewableUntil!,
    authMethod: v.authMethod!,
  };
}

/**
 * The session a sign-in or renewal issued, from its answer's `ext`. Throws
 * when there is none: the control plane then set no cookies, and there is no
 * session to go on with.
 */
export function sessionFromReply(payload: unknown, authMethod: AuthMethod): ConsoleSession {
  const ext = (payload as { ext?: Record<string, { session?: Record<string, unknown> }> } | null)
    ?.ext;
  const s = ext?.[SESSION_EXT]?.session;
  const seconds = (t: unknown) =>
    typeof t === "string" ? Math.floor(Date.parse(t) / 1000) : undefined;
  const session = parseSession({
    id: s?.id,
    subject: s?.subject,
    role: s?.role,
    expiresAt: seconds(s?.expiresAt),
    renewableUntil: s?.renewableUntil === undefined ? null : seconds(s.renewableUntil),
    authMethod,
  });
  if (!session) {
    throw new Error("The control plane signed in without setting the session's cookies.");
  }
  return session;
}

// ---------------------------------------------------------------------------
// In-memory cache + IndexedDB persistence
// ---------------------------------------------------------------------------

let sessionMem: ConsoleSession | null = null;

/** Cached promise of an in-flight IDB restore; coalesces concurrent callers
 *  onto one round-trip, exactly like `session-key.ts`'s `restoreInFlight`. */
let sessionRestoreInFlight: Promise<void> | null = null;
/** Set once a restore (successful or not) has completed, so later callers —
 *  everything after the first page paint — skip the round-trip entirely. */
let sessionRestored = false;

const IDB_NAME = "did-hosting-console";
const IDB_STORE = "session";
const IDB_VERSION = 1;
/** Stable key for the one-and-only persisted record. */
const SESSION_KEY = "current";

/** Where consoles before this one stored the access and refresh tokens. */
const TOKEN_DATABASE = "did-hosting-ui-session";

/** Open (or upgrade-and-open) the per-origin database. Returns `null` when
 *  IndexedDB is unavailable — callers then treat persistence as a no-op, the
 *  same fallback `session-key.ts` uses. */
function openDb(): Promise<IDBDatabase | null> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      resolve(null);
      return;
    }
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("indexedDB.open failed"));
    req.onblocked = () => reject(new Error("indexedDB.open blocked by an older connection"));
  });
}

/** Run `op` on the one record's store, and resolve with its result once the
 *  transaction has completed. `undefined` without IndexedDB. */
async function withStore(
  mode: IDBTransactionMode,
  op: (store: IDBObjectStore) => IDBRequest,
): Promise<unknown> {
  const db = await openDb();
  if (!db) return undefined;
  try {
    return await new Promise<unknown>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, mode);
      const req = op(tx.objectStore(IDB_STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB aborted"));
    });
  } finally {
    db.close();
  }
}

/** Mirror the cache to IndexedDB. Never rejects: storage that fails costs a
 *  sign-in after the next reload, nothing else. */
async function persistSession(): Promise<void> {
  const session = sessionMem;
  try {
    await withStore("readwrite", (store) =>
      session ? store.put(session, SESSION_KEY) : store.delete(SESSION_KEY),
    );
  } catch (e) {
    console.warn("session: IDB persist failed", e);
  }
}

async function readStoredSession(): Promise<ConsoleSession | null> {
  return parseSession(await withStore("readonly", (store) => store.get(SESSION_KEY)));
}

/** Delete the tokens an earlier console stored. Asked on every load: a tab
 *  still running that console can write them again. */
function deleteStoredTokens(): void {
  if (typeof indexedDB === "undefined") return;
  try {
    const req = indexedDB.deleteDatabase(TOKEN_DATABASE);
    req.onerror = () => console.warn("session: could not delete the old token database");
  } catch (e) {
    console.warn("session: could not delete the old token database", e);
  }
}

/**
 * Restore the session from IndexedDB into the in-memory cache. No-op once a
 * restore has already run this page load (successful or not) — the cache is
 * then the single source of truth.
 *
 * Callers that read the cache without going through `request()` first
 * (`AuthProvider`'s mount effect, `api.stepUp()`) await this so a cold reload
 * sees the same session `request()` would.
 */
export async function restoreSession(): Promise<void> {
  if (sessionRestored) return;
  if (sessionRestoreInFlight) return sessionRestoreInFlight;

  sessionRestoreInFlight = (async () => {
    deleteStoredTokens();
    try {
      const stored = await readStoredSession();
      // Unless a sign-in or sign-out settled it meanwhile.
      if (!sessionRestored) sessionMem = stored;
    } catch (e) {
      console.warn("session: IDB restore failed", e);
    } finally {
      sessionRestored = true;
      sessionRestoreInFlight = null;
    }
  })();
  return sessionRestoreInFlight;
}

export function getSession(): ConsoleSession | null {
  return sessionMem;
}

/** Go on with `session`, whose cookies this browser now holds, here and in
 *  the other tabs. */
export function startSession(session: ConsoleSession): void {
  sessionMem = session;
  sessionRestored = true;
  void persistSession();
  announce({ type: "signed-in", session });
}

/**
 * Reset the in-memory cache to empty, without touching IndexedDB or the
 * session keypair. For tests: a suite that seeds one session per `it()`
 * (`fake-control-plane.ts`'s `seedSession`) needs a clean cache first, since
 * the cache is a module-scope singleton that otherwise leaks a session from
 * one test into the next.
 */
export function resetSessionCacheForTests(): void {
  sessionMem = null;
  sessionRestored = true;
  sessionRestoreInFlight = null;
  signOutInFlight = null;
  renewInFlight = null;
  lastRenewAttemptMs = 0;
  transientRenewFailures = 0;
}

// ---------------------------------------------------------------------------
// One tab at a time
// ---------------------------------------------------------------------------

const SESSION_LOCK = "did-hosting-console-session";
/** Longest wait for another tab's renewal or sign-out. */
const LOCK_WAIT_MS = 15_000;

/**
 * Run `run` while no other tab renews or ends the session: a renewal spends
 * the refresh cookie all tabs share. Browsers without Web Locks run it at
 * once; a renewal that loses the race there is refused, and signs out.
 */
async function exclusively<R>(run: () => Promise<R>): Promise<R> {
  const locks = typeof navigator === "undefined" ? undefined : navigator.locks;
  if (!locks) return run();
  return (await locks.request(
    SESSION_LOCK,
    { signal: AbortSignal.timeout(LOCK_WAIT_MS) },
    run,
  )) as R;
}

/** Take over what another tab renewed. Only the session held here, and only
 *  when it is newer. */
async function catchUp(): Promise<void> {
  const stored = await readStoredSession().catch(() => null);
  if (stored && sessionMem && stored.id === sessionMem.id) {
    if (stored.expiresAt > sessionMem.expiresAt) sessionMem = stored;
  }
}

/** Whether the session was renewed since `held` was read, here or in another
 *  tab: a request refused with the cookies of before can go again. Not when
 *  another session took its place, whose key did not sign that request. */
export async function sessionRenewedSince(held: ConsoleSession): Promise<boolean> {
  try {
    // Waits for a renewal under way.
    await exclusively(catchUp);
  } catch {
    return false;
  }
  return sessionMem !== null && sessionMem !== held && sessionMem.id === held.id;
}

const REFRESH_TASK_URI = T.refresh;

/** Renew when the access cookie has this long or less to live. */
const RENEW_WITHIN_SECS = 60;
/** Floor between renewal attempts, so a failing one cannot spin. Doubled
 *  after each consecutive transient failure, up to {@link MAX_RETRY_GAP_MS}. */
const MIN_RETRY_GAP_MS = 5_000;
/** Ceiling on the backoff between renewals that keep failing transiently. */
const MAX_RETRY_GAP_MS = 60_000;

let renewInFlight: Promise<void> | null = null;
let lastRenewAttemptMs = 0;
/** Renewals in a row that failed for a reason worth trying again (network,
 *  a 5xx, `unavailable`); reset by a success. Drives the backoff. */
let transientRenewFailures = 0;

/** How long to wait after the last attempt before the next one. */
function renewRetryGapMs(): number {
  if (transientRenewFailures === 0) return MIN_RETRY_GAP_MS;
  return Math.min(MIN_RETRY_GAP_MS * 2 ** (transientRenewFailures - 1), MAX_RETRY_GAP_MS);
}

/**
 * The control plane refused a renewal for good: the session reached its
 * absolute lifetime, idled out, was revoked or is unknown, or this browser
 * lost the key it is bound to. Nothing a retry can change — only a fresh
 * sign-in. Thrown by the renewal, after the session has been ended here.
 */
export class SessionEndedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SessionEndedError";
  }
}

/**
 * Is `e`, thrown by a renewal, a refusal no retry can change?
 *
 * A Trust Task rejection says so itself: the control plane marks every
 * terminal refusal of `auth/refresh` non-retryable (`permissionDenied` for an
 * idled-out, revoked or unknown session; `auth/refresh:sessionLifetimeExceeded`
 * and the other `auth/refresh:*` codes) and a failure of its own
 * `unavailable`, which is retryable. A 401 is the session key gone from this
 * browser. Anything else — a network error, a proxy's 5xx page, a reply that
 * failed its checks — says nothing about the session, so it is transient.
 *
 * Read by shape, not `instanceof`: `trust-task.ts` and `http.ts` import this
 * module, and a static import back would be the cycle the note at the top
 * of this file describes.
 */
function isTerminalRefusal(e: unknown): boolean {
  if (e instanceof SessionEndedError) return true;
  if (!(e instanceof Error)) return false;
  const err = e as Error & { status?: unknown; payload?: { retryable?: unknown } };
  if (e.name === "TrustTaskRejection" && err.payload) {
    return err.payload.retryable !== true;
  }
  return e.name === "ApiError" && err.status === 401;
}

/**
 * Renew the session if its access cookie is nearly out.
 *
 * Single-flight, in this tab and across tabs, and that matters more than
 * ordinary dedupe: a refresh **rotates** the token and the control plane
 * claims the old one atomically, so a second simultaneous renewal would
 * present a token the first had already consumed and be rejected.
 *
 * Sent as an `auth/refresh/0.2` Trust Task. The control plane refuses a
 * renewal once the session has been idle past `auth.admin_idle_timeout` (its
 * own policy layered in front of the shared handler, unrelated to the Trust
 * Task spec), which is what stops this timer from keeping a tab signed in
 * forever, and once the session has reached its `absoluteExpiresAt` — that one
 * only a fresh sign-in can lift.
 *
 * Never throws. A refusal no retry can change ends the session here, once,
 * in every tab (see {@link endSession}). Any other failure leaves the session
 * alone, backs the next attempt off, and lets the caller's own request report
 * it.
 */
export async function renewIfNeeded(): Promise<void> {
  // After a reload the cache is empty until this restores it — same reason
  // the session keypair restore below exists.
  await restoreSession();
  if (!sessionMem || sessionMem.renewableUntil === null || !nearlyOut(sessionMem)) return;

  if (renewInFlight) return renewInFlight;
  if (Date.now() - lastRenewAttemptMs < renewRetryGapMs()) return;
  lastRenewAttemptMs = Date.now();

  renewInFlight = (async () => {
    try {
      await renew({ evenIfFresh: false });
    } catch {
      // Swallowed by design — see the doc comment. A terminal refusal has
      // already ended the session inside `renew`.
    } finally {
      renewInFlight = null;
    }
  })();
  return renewInFlight;
}

function nearlyOut(session: ConsoleSession): boolean {
  return Math.floor(Date.now() / 1000) >= session.expiresAt - RENEW_WITHIN_SECS;
}

/**
 * Renew the session now, whatever the access cookie's remaining life, and
 * throw if it does not renew. A step-up calls this once the control plane has
 * raised the session's level: `auth/refresh` re-reads the session, so the
 * tokens it mints carry the new level.
 *
 * A timer renewal already in flight is waited for first, because it rotates
 * the refresh token this one would otherwise present.
 */
export async function renewSessionNow(): Promise<void> {
  await restoreSession();
  if (renewInFlight) await renewInFlight;
  if (!sessionMem || sessionMem.renewableUntil === null) {
    throw new Error("This session cannot be renewed — sign in again.");
  }
  const run = renew({ evenIfFresh: true });
  const slot: Promise<void> = run
    .then(
      () => undefined,
      () => undefined,
    )
    .finally(() => {
      if (renewInFlight === slot) renewInFlight = null;
    });
  renewInFlight = slot;
  lastRenewAttemptMs = Date.now();
  await run;
}

/**
 * Take this tab's turn, and send one `auth/refresh/0.2` signed by the session
 * key, unless another tab has renewed meanwhile and that is enough. Throws on
 * any failure; the callers decide whether that matters.
 *
 * A terminal refusal ({@link isTerminalRefusal}) ends the session before it
 * is thrown, as a {@link SessionEndedError}, whichever caller asked; a
 * transient failure is rethrown as it is and counted towards the backoff.
 */
async function renew({ evenIfFresh }: { evenIfFresh: boolean }): Promise<void> {
  try {
    await exclusively(async () => {
      await catchUp();
      const held = sessionMem;
      if (!held) throw new SessionEndedError("The session ended — sign in again.");
      if (!evenIfFresh && !nearlyOut(held)) return;
      try {
        await sendRefresh(held);
      } catch (e) {
        if (!isTerminalRefusal(e)) throw e;
        endSession(held);
        throw e instanceof SessionEndedError
          ? e
          : new SessionEndedError(
              e instanceof Error ? e.message : "The session ended — sign in again.",
            );
      }
    });
    transientRenewFailures = 0;
  } catch (e) {
    if (!(e instanceof SessionEndedError)) transientRenewFailures += 1;
    throw e;
  }
}

async function sendRefresh(held: ConsoleSession): Promise<void> {
  const next = await refreshIntoCookies(REFRESH_COOKIE_REFERENCE, held.authMethod, "renewal");
  // Signed out, or in as someone else, while this was in flight.
  if (sessionMem !== held) return;
  sessionMem = next;
  announce({ type: "renewed", session: next });
  // Before the lock is released: the next tab reads it from there.
  await persistSession();
}

/**
 * Turn a refresh token an older wallet extension handed this page into a
 * session in cookies. The renewal spends the token and replaces the access
 * token that came with it, so what the page was handed is worthless after.
 */
export async function adoptHandedSession(
  refreshToken: string,
  authMethod: AuthMethod,
): Promise<ConsoleSession> {
  if (!refreshToken) {
    throw new Error("The wallet signed in without a session this console can keep.");
  }
  return refreshIntoCookies(refreshToken, authMethod, "sign-in");
}

async function refreshIntoCookies(
  refreshToken: string,
  authMethod: AuthMethod,
  issuesSession: "sign-in" | "renewal",
): Promise<ConsoleSession> {
  // After a reload the key is only in IndexedDB. Without restoring it
  // first, the refresh would go out unsigned and be refused.
  if (!hasSessionKeypair()) {
    await restoreSessionKeypair();
  }
  if (!hasSessionKeypair()) {
    throw new SessionEndedError("This browser no longer holds the session key — sign in again.");
  }

  // Through the one Trust Task client, so the reply is checked like every
  // other: the service's signed answer to this request, addressed back to
  // the session key that asked. The auth family verifies a proof bound to
  // its own `issuer` — the session key signs as *itself*
  // (`"session-key"`), not as a delegate for the session's subject (unlike
  // an ordinary authenticated call; see `trust-task.ts`'s `"session"`
  // signer). `issuesSession`: the current session is not presented, and
  // `request()` must not try to renew from inside a renewal.
  const { trustTask } = await import("./trust-task");
  const reply = await trustTask<RefreshPayload, RefreshResponse>(
    REFRESH_TASK_URI,
    { refreshToken },
    { signer: "session-key", issuesSession },
  );
  return sessionFromReply(reply, authMethod);
}

export function getAuthMethod(): AuthMethod | null {
  return sessionMem?.authMethod ?? null;
}

/** The DID signed in. Every signed document names it as its `issuer`. */
export function getSessionSubjectDid(): string | null {
  return sessionMem?.subject ?? null;
}

/** The session's id — what a step-up elevates. */
export function getSessionId(): string | null {
  return sessionMem?.id ?? null;
}

// ---------------------------------------------------------------------------
// Ending the session
// ---------------------------------------------------------------------------

/** The sign-outs that are not finished, waiting for their turn included. */
let signOutInFlight: Promise<void> | null = null;

/** Resolves when no sign-out is on its way. A sign-in waits for it, or the
 *  sign-out could end the new session and clear its cookies. A renewal must
 *  not: a sign-out waits for that. */
export async function signOutSettled(): Promise<void> {
  while (signOutInFlight) await signOutInFlight;
}

function track(signingOut: Promise<void>): Promise<void> {
  const slot: Promise<void> = Promise.all([signOutInFlight, signingOut]).then(() => {
    if (signOutInFlight === slot) signOutInFlight = null;
  });
  signOutInFlight = slot;
  return signingOut;
}

/**
 * Have the control plane end the cookies' session and clear them. Only it can:
 * this page does not see them. It needs no proof, so it works after the session
 * key is gone.
 *
 * Never throws. When it does not get through, the cookies stay until they
 * lapse; without the session key, which signing out drops, the session behind
 * them can do nothing.
 */
export function signOutAtServer(): Promise<void> {
  return track(postSignOut());
}

async function postSignOut(): Promise<void> {
  try {
    const res = await fetch("/api/auth/sign-out", {
      method: "POST",
      headers: { [CONSOLE_SESSION_HEADER]: "current" },
      credentials: "same-origin",
      // Also when the page is on its way out.
      keepalive: true,
    });
    if (!res.ok) console.warn(`session: sign-out answered ${res.status}`);
  } catch (e) {
    console.warn("session: sign-out did not reach the control plane", e);
  }
}

/** Forget the session and its key here, and tell the other tabs. */
function forgetSession(): void {
  announce({ type: "signed-out", sessionId: getSessionId() });
  sessionMem = null;
  // A restore that is still in flight (or has not run yet) must not resurrect
  // what sign-out just cleared.
  sessionRestored = true;
  void persistSession();
  // Drop the session keypair from both memory and IndexedDB.
  // Fire-and-forget; sign-out shouldn't block on storage.
  clearSessionKeypair();
}

/**
 * Sign out: forget the session here at once, then end it at the control plane.
 * Waits for a renewal under way, in any tab, so that the cookies it is about
 * to set are the ones ended.
 */
export function signOut(): Promise<void> {
  const renewing = renewInFlight;
  forgetSession();
  return track(signOutAfter(renewing));
}

async function signOutAfter(renewing: Promise<void> | null): Promise<void> {
  await renewing;
  try {
    await exclusively(postSignOut);
  } catch {
    // Another tab holds the lock too long, or locks are refused.
    await postSignOut();
  }
}

/**
 * End the session `held` because the control plane, or a lost key, ended it:
 * as a sign-out, and with the "session expired — sign in again" prompt
 * (`webvh:unauthorized`). Once: nothing starts another renewal after it.
 *
 * Only while `held` is still the session: a sign-in that landed since is a
 * different one, and stays.
 */
export function endSession(held: ConsoleSession | null): void {
  if (!held || sessionMem !== held) return;
  forgetSession();
  void signOutAtServer();
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event("webvh:unauthorized"));
  }
}

// ---------------------------------------------------------------------------
// Across tabs
// ---------------------------------------------------------------------------

/** The `BroadcastChannel` the tabs of this origin share. */
const SESSION_CHANNEL = "did-hosting-console";

type SessionMessage =
  | { type: "signed-out"; sessionId: string | null }
  | { type: "signed-in"; session: ConsoleSession }
  | { type: "renewed"; session: ConsoleSession };

/** Tell the other tabs. Not delivered to the posting channel itself. No-op
 *  where `BroadcastChannel` does not exist (native builds). */
function announce(message: SessionMessage): void {
  if (typeof BroadcastChannel === "undefined") return;
  try {
    const channel = new BroadcastChannel(SESSION_CHANNEL);
    channel.postMessage(message);
    channel.close();
  } catch {
    // Best effort: the other tabs still find out on their next request.
  }
}

/**
 * Follow what other tabs do to the session this tab is in. A sign-out drops
 * this tab's copy (`onSignedOut`). A sign-in replaced the cookies, so this tab
 * goes on in the new session with its key (`onSignedIn`). A renewal moves the
 * expiry. A tab that is signed out ignores them all. Storage is not touched:
 * the other tab has done that. Returns a function that stops listening.
 */
export function listenForSession(on: {
  onSignedOut: () => void;
  onSignedIn: (session: ConsoleSession) => void;
}): () => void {
  if (typeof BroadcastChannel === "undefined") return () => {};
  let channel: BroadcastChannel;
  try {
    channel = new BroadcastChannel(SESSION_CHANNEL);
  } catch {
    return () => {};
  }
  channel.onmessage = (event: MessageEvent) => {
    const message = event.data as Partial<{
      type: string;
      sessionId: string | null;
      session: unknown;
    }> | null;
    const mine = sessionMem;
    if (!mine) return;
    if (message?.type === "signed-out") {
      if (message.sessionId && message.sessionId !== mine.id) return;
      sessionMem = null;
      sessionRestored = true;
      forgetSessionKeypair();
      on.onSignedOut();
      return;
    }
    const session = parseSession(message?.session);
    if (!session) return;
    if (message?.type === "renewed" && session.id === mine.id) {
      sessionMem = session;
    } else if (message?.type === "signed-in") {
      sessionMem = session;
      // The new session is bound to the key that tab made and stored.
      forgetSessionKeypair();
      on.onSignedIn(session);
    }
  };
  return () => channel.close();
}
