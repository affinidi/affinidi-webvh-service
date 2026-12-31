/**
 * Wallet sign-in started by a trigger link (`auth/oob/*`): the starter side.
 *
 * A stand-in for `@openvtc/rp-sdk/browser`'s `createSignIn` (contract C9),
 * with the same API, so the page can switch to the package once a version
 * with the `./browser` entry is published (0.2.0 on npm has none). Swap by
 * replacing this import; nothing else in the page should change.
 *
 * Differences from the reference that are deliberate, because contract C9 and
 * the `auth/oob/*` schemas fixed them after it was written:
 *  - `request`'s `claimClosesAt` and `redeem`'s `sessionEndsAt` are RFC 3339
 *    date-times (0.2); the trigger link's `_exp` stays integer epoch seconds,
 *    converted from `claimClosesAt`;
 *  - error codes are `auth/oob:*` / `auth/oob/<task>:*` (matched here on the
 *    part after the last `:`, so either spelling works);
 *  - `K_b` is this console's session key (`session-key.ts`), so after
 *    `redeem` the session's calls are signed with it without another step.
 *
 * The QR encoder is a pluggable {@link QrEncoder}, as in rp-sdk: this module
 * imports no QR library. The page passes the default one from `qr-encoder.ts`
 * (`qrcode-generator`); swap it there.
 *
 * Free of `react-native` so the test runner can reach it.
 */

import { clearSessionKeypair, generateSessionKeypair, signEnvelope } from "./session-key";
import { scidHost } from "./did-scid";
import { wrongAddress } from "./http";
import type * as OobRequest from "./trust-tasks/auth/oob/request/0.2/payload";
import type * as OobRedeem from "./trust-tasks/auth/oob/redeem/0.2/payload";
import type * as OobCancel from "./trust-tasks/auth/oob/cancel/0.1/payload";

// ---- trigger links (VTI spec 07a, contract C1) --------------------------------

/** The shared link host (C1). Never on the page's own domain (VTI-LNK-084). */
export const DEFAULT_LINK_HOST = "link.trustoverip.org";
export const DEFAULT_LINK_PATH = "/t";
export const SIGN_IN_FLOW = "https://link.trustoverip.org/vti/flow/sign-in/0.1";
/** VTI-LNK-081: the longest link a level-M QR code may carry. */
export const TRIGGER_LINK_MAX_BYTES = 251;
/** VTI-LNK-100. */
export const SIGN_IN_MAX_LIFETIME_SECS = 300;

/** Checked against the generated modules, which are imported for types only
 *  so their schemas stay out of the bundle. */
export const OOB_TYPES = {
  request:
    "https://trusttasks.org/spec/auth/oob/request/0.2" as const satisfies typeof OobRequest.TYPE_URI,
  redeem:
    "https://trusttasks.org/spec/auth/oob/redeem/0.2" as const satisfies typeof OobRedeem.TYPE_URI,
  cancel:
    "https://trusttasks.org/spec/auth/oob/cancel/0.1" as const satisfies typeof OobCancel.TYPE_URI,
} as const;

/** An RFC 3339 instant as integer epoch seconds, rounded down so nothing
 *  derived from it outlives the instant; `null` when it does not parse. */
function epochSecondsOf(instant: unknown): number | null {
  if (typeof instant !== "string") return null;
  const ms = Date.parse(instant);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

export class TriggerLinkError extends Error {
  constructor(
    readonly reason:
      | "bad-from"
      | "bad-id"
      | "bad-exp"
      | "bad-host"
      | "same-domain-host"
      | "non-ascii"
      | "too-long",
    message: string,
  ) {
    super(`trigger link refused (${reason}): ${message}`);
    this.name = "TriggerLinkError";
  }
}

/** Percent-encode `&`, `=`, `#` and `%` in `_from`, and nothing else (C1). */
export function encodeFromParam(from: string): string {
  return from.replace(
    /[&=#%]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
  );
}

/** Last two labels, or three under a two-letter ccTLD with a short second level. */
export function approximateRegistrableDomain(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, "").split(".");
  const n =
    labels.length >= 3 &&
    labels[labels.length - 1]!.length === 2 &&
    labels[labels.length - 2]!.length <= 3
      ? 3
      : 2;
  return labels.slice(-n).join(".");
}

export interface BuildTriggerLinkParams {
  from: string;
  requestId: string;
  /** Epoch seconds. */
  exp: number;
  linkHost?: string;
  linkPath?: string;
  /** Host of the page showing the link, for VTI-LNK-084. */
  pageHost?: string;
  nowSecs?: number;
}

/** What a DID method offers a reader, for the contact rule of VTI-LNK-102. */
export interface ContactMethodCapabilities {
  /** The identifier names the host that serves the DID document. */
  namesHost: boolean;
  /** The DID document can list services (the `SignInPortal` service). */
  listsServices: boolean;
  /** Readers verify the document under VTI-LNK-052. */
  verified: boolean;
}

/**
 * DID methods by capability (VTI-LNK-102 / 112), mirroring the wallet
 * reader's table. An allow-list by capability: a method absent here is
 * refused, and a new method with all three properties qualifies by adding
 * its row.
 */
export const CONTACT_METHOD_CAPABILITIES: Readonly<Record<string, ContactMethodCapabilities>> = {
  "did:webvh": { namesHost: true, listsServices: true, verified: true },
  "did:web": { namesHost: true, listsServices: true, verified: true },
  // Names its host only as a DID URL with `src` (VTI-LNK-119): a bare
  // did:scid is refused below, whatever this row says.
  "did:scid": { namesHost: true, listsServices: true, verified: true },
  // Self-certifying, and named after no host: no domain to show, and nothing
  // ties a portal origin in the document to anyone the person recognises.
  "did:key": { namesHost: false, listsServices: false, verified: true },
  "did:peer": { namesHost: false, listsServices: true, verified: true },
};

function didMethodOf(did: string): string {
  const parts = did.split(":");
  return parts.length >= 2 ? `${parts[0]}:${parts[1]}` : did;
}

/**
 * The contact rule of VTI-LNK-102 / 112: a DID of a method whose identifier
 * names the host serving its document, whose document can list services, and
 * whose document readers verify. In practice `did:webvh` and `did:web`.
 */
export function isHostNamedServiceContact(did: string): boolean {
  const method = didMethodOf(did);
  if (method === "did:scid" && scidHost(did) === null) return false;
  // Own properties only: `did:constructor` must not find Object.prototype.
  const caps = Object.prototype.hasOwnProperty.call(CONTACT_METHOD_CAPABILITIES, method)
    ? CONTACT_METHOD_CAPABILITIES[method]
    : undefined;
  return caps !== undefined && caps.namesHost && caps.listsServices && caps.verified;
}

/** Build `https://<host>/t#_from=…&_id=…&_exp=…&_type=…`, enforcing the producer rules. */
export function buildTriggerLink(p: BuildTriggerLinkParams): string {
  const linkHost = p.linkHost ?? DEFAULT_LINK_HOST;
  const linkPath = p.linkPath ?? DEFAULT_LINK_PATH;
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(linkHost)) {
    throw new TriggerLinkError("bad-host", `invalid link host ${linkHost}`);
  }
  if (
    p.pageHost &&
    approximateRegistrableDomain(linkHost) === approximateRegistrableDomain(p.pageHost)
  ) {
    throw new TriggerLinkError(
      "same-domain-host",
      `link host ${linkHost} is on the page's own domain`,
    );
  }
  if (!/^did:[a-z0-9]+:\S+$/.test(p.from) || p.from.includes("/@")) {
    throw new TriggerLinkError("bad-from", "_from must be a DID");
  }
  if (!isHostNamedServiceContact(p.from)) {
    throw new TriggerLinkError(
      "bad-from",
      `${didMethodOf(p.from)} is not an allowed contact (VTI-LNK-102): the contact must be a DID whose method ` +
        "names the host serving its document, can list services, and is verified (did:webvh, did:web)",
    );
  }
  if (!/^[A-Za-z0-9_-]{22,43}$/.test(p.requestId)) {
    throw new TriggerLinkError("bad-id", "_id must be 16 to 32 bytes of unpadded base64url");
  }
  if (!Number.isSafeInteger(p.exp) || p.exp < 0) {
    throw new TriggerLinkError("bad-exp", "_exp must be integer epoch seconds");
  }
  if (p.nowSecs !== undefined && p.exp > p.nowSecs + SIGN_IN_MAX_LIFETIME_SECS) {
    throw new TriggerLinkError("bad-exp", `_exp is more than ${SIGN_IN_MAX_LIFETIME_SECS} s away`);
  }
  const flow = new URL(SIGN_IN_FLOW);
  // VTI-LNK-042: the path form when the flow is on the link's own host.
  const type = flow.host === linkHost ? flow.pathname : SIGN_IN_FLOW;
  const link =
    `https://${linkHost}${linkPath}#_from=${encodeFromParam(p.from)}` +
    `&_id=${p.requestId}&_exp=${p.exp}&_type=${type}`;
  if (!/^[\x21-\x7e]*$/.test(link))
    throw new TriggerLinkError("non-ascii", "a trigger link must be ASCII");
  if (link.length > TRIGGER_LINK_MAX_BYTES) {
    throw new TriggerLinkError(
      "too-long",
      `link is ${link.length} bytes; the level-M limit is ${TRIGGER_LINK_MAX_BYTES}`,
    );
  }
  return link;
}

// ---- QR -----------------------------------------------------------------------

/** A QR symbol: a square of modules, `true` for dark. */
export interface QrMatrix {
  size: number;
  isDark(row: number, col: number): boolean;
}

/** Encodes ASCII text in byte mode at error-correction level M. */
export type QrEncoder = (text: string) => QrMatrix;

/** The laid-out code: modules plus the quiet zone, as one SVG path. */
export interface QrLayout {
  /** Width and height in modules, quiet zone included. */
  units: number;
  /** Width and height in CSS px. */
  pixels: number;
  /** The dark modules as 1x1 squares in module units. */
  path: string;
}

/**
 * Lay out the code: a quiet zone of 4 modules and at least 4 CSS px per
 * module (C1). Colours are the renderer's: always dark on light, never
 * inverted, in either theme.
 */
export function layoutQr(text: string, encoder: QrEncoder, moduleSize = 4): QrLayout {
  const quiet = 4;
  const px = Math.max(4, Math.floor(moduleSize));
  const m = encoder(text);
  let path = "";
  for (let r = 0; r < m.size; r++) {
    for (let c = 0; c < m.size; c++)
      if (m.isDark(r, c)) path += `M${c + quiet} ${r + quiet}h1v1h-1z`;
  }
  const units = m.size + 2 * quiet;
  return { units, pixels: units * px, path };
}

/** Dark modules and the light background behind them, in both themes. */
export const QR_DARK = "#000000";
export const QR_LIGHT = "#ffffff";

/** The code as an SVG string (see {@link layoutQr}). */
export function renderQrSvg(text: string, encoder: QrEncoder, moduleSize = 4): string {
  const { units, pixels, path } = layoutQr(text, encoder, moduleSize);
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Sign-in code" width="${pixels}" ` +
    `height="${pixels}" viewBox="0 0 ${units} ${units}" shape-rendering="crispEdges">` +
    `<rect width="${units}" height="${units}" fill="${QR_LIGHT}"/><path d="${path}" fill="${QR_DARK}"/></svg>`
  );
}

// ---- the starter ----------------------------------------------------------------

/** Everything the page needs to draw (same shape as the reference). */
export type SignInState =
  | { status: "idle" }
  | { status: "starting" }
  | { status: "waiting"; requestId: string; link: string; expiresAt: Date; codeVisible: boolean }
  | { status: "claimed"; requestId: string; matchNumber: string }
  | { status: "confirm"; subject: string; displayName?: string; notAfter?: Date }
  | { status: "signedIn"; subject: string; displayName?: string; notAfter?: Date }
  | { status: "declined" }
  | { status: "cancelled" }
  | { status: "expired" }
  | { status: "error"; code: string; message: string };

/** How `K_b` is made, used and dropped. Defaults to the console's session key. */
export interface StarterKeys {
  generate(): Promise<{ didKey: string }>;
  sign<T extends Record<string, unknown>>(doc: T): Promise<T>;
  clear(): void;
}

const sessionKeys: StarterKeys = {
  generate: () => generateSessionKeypair(),
  sign: (doc) => signEnvelope(doc),
  clear: () => clearSessionKeypair(),
};

export interface SignInOptions {
  /** The URL the documents are POSTed to, e.g. `/api/trust-tasks`: the
   *  service's `TrustTaskHTTPS` base (`/api`) with `/trust-tasks` appended
   *  (HTTPS binding 0.2 section 6). */
  endpoint: string;
  /** The service DID: `recipient` of every document and `_from`. */
  serviceDid: string;
  /** Default `link.trustoverip.org`. */
  linkHost?: string;
  linkPath?: string;
  onStateChange?: (state: SignInState) => void;
  /** Extra headers for every document sent. Addition to the reference API:
   *  this service sets its session's cookies only when asked to. */
  headers?: Record<string, string>;
  /**
   * The raw successful `redeem` payload, before the "Continue as …?" step.
   * Addition to the reference API: it says which session the cookies hold.
   */
  onRedeemed?: (payload: Record<string, unknown>) => void;
  /**
   * Renew an unclaimed code when its claim window closes, instead of ending
   * on `expired`: a fresh `K_b` and request while the page is visible, or as
   * soon as it is visible again — never from a hidden tab, which nobody is
   * looking at. A claimed request that expires still ends on `expired`.
   * Default: off. Addition to the reference API.
   */
  renew?: boolean;
  /**
   * Skip "Continue as …?" for the identity this browser last confirmed: a
   * redeem for that subject goes straight to `signedIn`, and `confirm()`
   * remembers the subject it confirms. Any other subject is still asked, so
   * someone signing this browser in as themselves is still caught. Default:
   * always ask. Mirrors `@openvtc/rp-sdk`'s option of the same name.
   */
  knownSubject?: KnownSubjectStore;
  requestTimeoutMs?: number;
  pollTimeoutMs?: number;
  fetch?: typeof fetch;
  document?: Document;
  pageHost?: string;
  keys?: StarterKeys;
}

/** Where the identity this browser last confirmed is kept. */
export interface KnownSubjectStore {
  get(): string | null;
  set(subject: string): void;
}

/** A {@link KnownSubjectStore} in `localStorage` under `key`. Storage that is
 *  missing, blocked or cleared reads as no subject, so the page asks again. */
export function localStorageKnownSubject(key: string): KnownSubjectStore {
  return {
    get() {
      try {
        return globalThis.localStorage?.getItem(key) ?? null;
      } catch {
        return null;
      }
    },
    set(subject) {
      try {
        globalThis.localStorage?.setItem(key, subject);
      } catch {
        // The next sign-in asks again.
      }
    },
  };
}

export class SignInError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "SignInError";
  }
}

type PostResult =
  | { ok: true; payload: Record<string, unknown> }
  | { ok: false; code: string; message: string; details?: Record<string, unknown> };

/** The last segment of an error code: `auth/oob/redeem:pending` → `pending`. */
export function shortCode(code: string): string {
  const i = code.lastIndexOf(":");
  return i < 0 ? code : code.slice(i + 1);
}

export function createSignIn(options: SignInOptions): SignInController {
  return new SignInController(options);
}

export class SignInController {
  private current: SignInState = { status: "idle" };
  private readonly listeners = new Set<(s: SignInState) => void>();
  private keyDid: string | null = null;
  private requestId: string | null = null;
  private run = 0;
  private poll: AbortController | null = null;
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly keys: StarterKeys;
  private readonly doc: Document | undefined;
  private readonly onVisibility = () => this.visibilityChanged();
  /** A start put off until the page is visible ({@link startWhenVisible}). */
  private startOnVisible = false;

  constructor(private readonly opts: SignInOptions) {
    this.keys = opts.keys ?? sessionKeys;
    this.doc = opts.document ?? (typeof document !== "undefined" ? document : undefined);
    if (opts.onStateChange) this.listeners.add(opts.onStateChange);
    this.doc?.addEventListener("visibilitychange", this.onVisibility);
  }

  get state(): SignInState {
    return this.current;
  }

  subscribe(listener: (s: SignInState) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * {@link start} now if the page is visible, else as soon as it becomes
   * visible: the page shows its code without a click, and a hidden tab opens
   * no request. Addition to the reference API.
   */
  startWhenVisible(): void {
    if (this.doc?.visibilityState === "hidden") {
      this.startOnVisible = true;
      return;
    }
    void this.start();
  }

  /** A fresh `K_b`, `auth/oob/request`, then the code. */
  async start(): Promise<void> {
    this.startOnVisible = false;
    await this.abandon();
    const run = ++this.run;
    this.set({ status: "starting" });
    try {
      this.keyDid = (await this.keys.generate()).didKey;
      const res = await this.post(
        await this.signed(OOB_TYPES.request, { purpose: "login", mode: "scan" }),
        this.opts.requestTimeoutMs ?? 15_000,
      );
      if (run !== this.run) return;
      if (!res.ok) throw new SignInError(res.code, res.message, res.details);
      const { requestId, claimClosesAt } = res.payload as Partial<
        Record<keyof OobRequest.Response, unknown>
      >;
      const claimDeadline = epochSecondsOf(claimClosesAt);
      if (typeof requestId !== "string" || claimDeadline === null) {
        throw new SignInError("malformedResponse", "the service returned an unusable request");
      }
      const link = buildTriggerLink({
        from: this.opts.serviceDid,
        requestId,
        exp: claimDeadline,
        linkHost: this.opts.linkHost,
        linkPath: this.opts.linkPath,
        pageHost:
          this.opts.pageHost ?? (typeof location !== "undefined" ? location.hostname : undefined),
        nowSecs: Math.floor(Date.now() / 1000),
      });
      this.requestId = requestId;
      this.set({
        status: "waiting",
        requestId,
        link,
        expiresAt: new Date(claimDeadline * 1000),
        codeVisible: this.doc?.visibilityState !== "hidden",
      });
      this.expiryTimer = setTimeout(
        () => {
          if (run !== this.run || this.current.status !== "waiting") return;
          if (this.opts.renew) void this.renew();
          else void this.finish("expired");
        },
        Math.max(0, claimDeadline * 1000 - Date.now()),
      );
      void this.pollLoop(run);
    } catch (e) {
      if (run !== this.run) return;
      this.dropKey();
      this.fail(e);
    }
  }

  /** Cancel the open request (`auth/oob/cancel`). */
  async cancel(): Promise<void> {
    if (this.current.status !== "waiting" && this.current.status !== "claimed") return;
    await this.abandon();
    this.set({ status: "cancelled" });
  }

  /** "Continue as …?": confirmed. */
  confirm(): void {
    if (this.current.status !== "confirm") return;
    const { subject, displayName, notAfter } = this.current;
    this.opts.knownSubject?.set(subject);
    this.set({ status: "signedIn", subject, displayName, notAfter });
  }

  /** "Not me": sign out at once. */
  async notMe(): Promise<void> {
    await this.signOut();
  }

  /** Forget `K_b` and return to idle. The page ends its own session. */
  async signOut(): Promise<void> {
    this.run++;
    this.startOnVisible = false;
    this.stopPolling();
    this.dropKey();
    this.requestId = null;
    this.set({ status: "idle" });
  }

  destroy(): void {
    this.run++;
    this.startOnVisible = false;
    this.stopPolling();
    this.doc?.removeEventListener("visibilitychange", this.onVisibility);
    this.listeners.clear();
  }

  private async pollLoop(run: number): Promise<void> {
    let failures = 0;
    while (run === this.run && this.requestId) {
      const requestId = this.requestId;
      this.poll = new AbortController();
      let res: PostResult;
      try {
        res = await this.post(
          await this.signed(OOB_TYPES.redeem, { requestId }),
          this.opts.pollTimeoutMs ?? 35_000,
          this.poll.signal,
        );
      } catch (e) {
        if (run !== this.run) return;
        if (++failures > 5) return this.fail(e);
        await sleep(Math.min(1000 * failures, 5000));
        continue;
      }
      if (run !== this.run) return;
      failures = 0;
      if (res.ok) {
        const body = res.payload;
        if (typeof body.subject !== "string") {
          return this.fail(new SignInError("malformedResponse", "redeem returned no subject"));
        }
        const sessionEnds = epochSecondsOf(body.sessionEndsAt);
        this.clearTimers();
        this.requestId = null;
        try {
          this.opts.onRedeemed?.(body);
        } catch (e) {
          return this.fail(e);
        }
        const known = this.opts.knownSubject?.get();
        this.set({
          status: known && known === body.subject ? "signedIn" : "confirm",
          subject: body.subject,
          displayName: typeof body.displayName === "string" ? body.displayName : undefined,
          notAfter: sessionEnds === null ? undefined : new Date(sessionEnds * 1000),
        });
        return;
      }
      switch (shortCode(res.code)) {
        case "pending": {
          const n = res.details?.matchNumber;
          if (typeof n === "string" && this.current.status === "waiting") {
            this.clearTimers();
            this.set({ status: "claimed", requestId, matchNumber: n });
          }
          continue;
        }
        case "rateLimited":
          await sleep(1000);
          continue;
        case "declined":
          return this.finish(res.details?.state === "cancelled" ? "cancelled" : "declined");
        case "requestExpired":
        case "requestNotFound":
          return this.finish("expired");
        default:
          return this.fail(new SignInError(res.code, res.message, res.details));
      }
    }
  }

  /** The unclaimed code's claim window closed: drop it and show a new one
   *  (see {@link SignInOptions.renew}). Nothing to cancel: it has expired. */
  private renew(): void {
    this.run++;
    this.stopPolling();
    this.requestId = null;
    this.dropKey();
    this.set({ status: "idle" });
    this.startWhenVisible();
  }

  private async finish(status: "declined" | "cancelled" | "expired"): Promise<void> {
    this.run++;
    this.stopPolling();
    this.requestId = null;
    this.dropKey();
    this.set({ status });
  }

  private async abandon(): Promise<void> {
    this.run++;
    this.stopPolling();
    const requestId = this.requestId;
    this.requestId = null;
    if (requestId && this.keyDid) {
      try {
        await this.post(
          await this.signed(OOB_TYPES.cancel, { requestId }),
          this.opts.requestTimeoutMs ?? 15_000,
        );
      } catch {
        // Best effort: the request expires on its own.
      }
    }
    this.dropKey();
  }

  /**
   * C9: on `visibilitychange` to hidden, hide the code but keep the request
   * and keep polling. On a phone, tapping the code opens the wallet and hides
   * this tab, and that sign-in must still complete. On visible, show the
   * still-unclaimed code again, or open the request {@link startWhenVisible}
   * put off (a renewal of a code that expired while hidden).
   */
  private visibilityChanged(): void {
    const visible = this.doc?.visibilityState !== "hidden";
    if (this.startOnVisible && visible) {
      void this.start();
      return;
    }
    if (this.current.status !== "waiting") return;
    if (this.current.codeVisible !== visible) {
      this.set({ ...this.current, codeVisible: visible });
    }
  }

  private stopPolling(): void {
    this.poll?.abort();
    this.poll = null;
    this.clearTimers();
  }

  private clearTimers(): void {
    if (this.expiryTimer) clearTimeout(this.expiryTimer);
    this.expiryTimer = null;
  }

  private dropKey(): void {
    if (this.keyDid) this.keys.clear();
    this.keyDid = null;
  }

  private fail(e: unknown): void {
    this.run++;
    this.stopPolling();
    this.requestId = null;
    const code = e instanceof SignInError ? e.code : ((e as { name?: string })?.name ?? "error");
    this.set({ status: "error", code, message: e instanceof Error ? e.message : String(e) });
  }

  private set(state: SignInState): void {
    this.current = state;
    for (const l of [...this.listeners]) {
      try {
        l(state);
      } catch {
        // A listener's bug must not stop the flow.
      }
    }
  }

  private async signed<P>(type: string, payload: P): Promise<Record<string, unknown>> {
    return this.keys.sign({
      id: `urn:uuid:${crypto.randomUUID()}`,
      type,
      issuer: this.keyDid,
      recipient: this.opts.serviceDid,
      // Whole seconds: the service re-serialises `issuedAt` before hashing.
      issuedAt: `${new Date().toISOString().slice(0, 19)}Z`,
      payload,
    } as Record<string, unknown>);
  }

  private async post(doc: unknown, timeoutMs: number, signal?: AbortSignal): Promise<PostResult> {
    const f = this.opts.fetch ?? fetch;
    const ctl = new AbortController();
    const timer = setTimeout(
      () => ctl.abort(new SignInError("timeout", "the service did not answer")),
      timeoutMs,
    );
    const onAbort = () => ctl.abort(signal!.reason);
    signal?.addEventListener("abort", onAbort);
    try {
      const res = await f(this.opts.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...this.opts.headers,
        },
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        body: JSON.stringify(doc),
        signal: ctl.signal,
      });
      const body = (await res.json().catch(() => null)) as {
        type?: string;
        payload?: Record<string, unknown>;
      } | null;
      const isError =
        !res.ok || (typeof body?.type === "string" && body.type.includes("/trust-task-error/"));
      if (!isError) return { ok: true, payload: body?.payload ?? {} };
      const p = body?.payload ?? {};
      return {
        ok: false,
        code:
          typeof p.code === "string"
            ? p.code
            : res.status === 429
              ? "rateLimited"
              : `http${res.status}`,
        message:
          typeof p.message === "string"
            ? p.message
            : (wrongAddress(res.status, JSON.stringify(body)) ??
              `${res.status} from the sign-in service`),
        ...(p.details && typeof p.details === "object"
          ? { details: p.details as Record<string, unknown> }
          : {}),
      };
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  }
}

// ---- the number, for a wallet on this device (contract C11) ----------------------

/**
 * The attributes the element showing the match number carries while the
 * request is claimed (contract C11), and only then: `data-oob-request-id` and
 * `data-oob-match-number`. The browser plugin reads them — only on the page
 * where the person clicked that request's code — and types the number for
 * them. The page posts nothing and reads nothing back; a phone wallet reads
 * the number off the screen as before. `undefined` in every other state.
 */
export function matchNumberHandOff(
  state: SignInState,
): { "data-oob-request-id": string; "data-oob-match-number": string } | undefined {
  if (state.status !== "claimed") return undefined;
  return { "data-oob-request-id": state.requestId, "data-oob-match-number": state.matchNumber };
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Whether a failed start means this server does not offer the sign-in at
 * all: not configured (503, no service DID or public URL), or a control plane
 * that predates it (no such route or task).
 */
export function isUnavailable(state: SignInState): boolean {
  return (
    state.status === "error" &&
    (state.code === "http503" || state.code === "http404" || state.code === "http405")
  );
}

/** The link host this console uses: `EXPO_PUBLIC_TRIGGER_LINK_HOST`, else the default. */
export function configuredLinkHost(): string {
  return process.env.EXPO_PUBLIC_TRIGGER_LINK_HOST || DEFAULT_LINK_HOST;
}
