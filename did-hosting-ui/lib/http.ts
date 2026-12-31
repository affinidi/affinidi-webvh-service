/** Plain HTTP to the control plane: the error type, and the one helper both
 *  `GET /api/health` and the Trust Task binding (`POST /api/trust-tasks`) go
 *  through. */

import {
  CONSOLE_SESSION_HEADER,
  endSession,
  getSession,
  renewIfNeeded,
  restoreSession,
  sessionRenewedSince,
  signOutSettled,
} from "./session";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    /**
     * The raw response body, when there was one.
     *
     * Kept because a Trust-Task rejection arrives *as a document* at a non-2xx
     * status (`status_for_code` maps `permissionDenied` → 403, `taskFailed` →
     * 422, …). Throwing on the status alone discards that document, and with it
     * the `code` / `retryable` / `retryAfter` members the §8.4 retry policy is
     * written against — leaving the caller to match on message text, which is
     * the thing that policy exists to avoid.
     */
    public body?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/**
 * Header on a request the console sends on its own schedule — a dashboard
 * refresh, a status poll — rather than because the operator did something.
 * The control plane serves it as usual but does not count it as activity, so
 * a page left open still signs out after `auth.admin_idle_timeout`.
 */
export const BACKGROUND_REQUEST_HEADER = "X-Background-Request";

export interface RequestOptions extends RequestInit {
  /** Take no part in the session, whatever is held — for a public read. Sends
   *  no cookie. */
  anonymous?: boolean;
  /** Signs in or renews: the answer sets the session's cookies. The current
   *  session is not presented. */
  issuesSession?: "sign-in" | "renewal";
  /** Sent by a timer, not by the operator: marked with
   *  {@link BACKGROUND_REQUEST_HEADER} so it does not keep the session alive. */
  background?: boolean;
  /**
   * The body was signed as the session's subject, so it is only good with the
   * session. When the session has ended by the time it is sent — a
   * renewal just ahead of it was refused — it is not sent bare: the control
   * plane could only answer `proofInvalid`, which says nothing about why. It
   * fails here as the 401 it is, and raises the "session expired" prompt.
   */
  requireSession?: boolean;
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  // Renew ahead of expiry, so an operator who is using the console is not
  // signed out mid-task. Skipped for a request that issues a session,
  // which the renewal itself is, so it cannot recurse.
  // The session cache lives in memory, restored from IndexedDB lazily — a
  // fresh page load has not populated it yet. No-op after the first call.
  await restoreSession();
  const {
    anonymous = false,
    issuesSession,
    background = false,
    requireSession = false,
    ...init
  } = options;
  const inSession = !anonymous && !issuesSession;
  if (inSession) {
    await renewIfNeeded();
  }
  if (issuesSession === "sign-in") {
    await signOutSettled();
  }
  let held = inSession ? getSession() : null;
  if (inSession && requireSession && !held) {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("webvh:unauthorized"));
    }
    throw new ApiError(401, "Your session has ended. Sign in again.");
  }
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string>),
  };

  // The cookies carry the session, and only a request with this header may use
  // them (docs/architecture.md, "Console sessions in cookies").
  if (issuesSession) {
    headers[CONSOLE_SESSION_HEADER] = "issue";
  } else if (held) {
    headers[CONSOLE_SESSION_HEADER] = "current";
  }
  if (background) {
    headers[BACKGROUND_REQUEST_HEADER] = "1";
  }

  const credentials: RequestCredentials = held || issuesSession ? "same-origin" : "omit";
  const send = () => fetch(path, { ...init, headers, credentials });
  let res = await send();
  // Sent with the cookies from before a renewal in this or another tab. A 401
  // is decided before the document is read, so the same one can go again.
  if (res.status === 401 && held && (await sessionRenewedSince(held))) {
    held = getSession();
    res = await send();
  }

  if (!res.ok) {
    // A 401 on a request that carried the session means the session is gone.
    // One that carried none says nothing about it.
    if (res.status === 401) endSession(held);
    const text = await res.text().catch(() => res.statusText);
    throw new ApiError(res.status, wrongAddress(res.status, text) ?? text, text);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  // Guard against HTML fallback responses (e.g., SPA catch-all returning index.html)
  const contentType = res.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new ApiError(
      res.status,
      `Expected JSON response but got ${contentType || "unknown content type"} — is the API endpoint available?`,
    );
  }

  return res.json() as Promise<T>;
}

/**
 * What to tell someone whose console was opened at another address than the
 * control plane's `public_url`, which refuses its session with `403
 * console_origin`; `null` for any other answer.
 */
export function wrongAddress(status: number, body: string): string | null {
  if (status !== 403) return null;
  let answer: { error?: unknown; console?: unknown } | null;
  try {
    answer = JSON.parse(body) as typeof answer;
  } catch {
    return null;
  }
  return answer?.error === "console_origin"
    ? wrongAddressMessage(typeof answer.console === "string" ? answer.console : null)
    : null;
}

/** `console` is the right address, or `null` when the server allows none. */
export function wrongAddressMessage(console: string | null): string {
  return console
    ? `This console works only at ${console}. Open it there to sign in.`
    : "Nobody can sign in to this console yet: the server's public_url is not set to an https address. Ask its administrator.";
}
