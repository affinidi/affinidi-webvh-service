/**
 * Session renewal, and the requests it touches.
 *
 * Renewal goes through the Trust Task client, so its reply is held to the
 * same checks as every other: an unsigned or misaddressed reply does not
 * replace the session.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { request } from "../http";
import {
  type ConsoleSession,
  getSession,
  renewIfNeeded,
  renewSessionNow,
  signOut,
} from "../session";
import { generateSessionKeypair, getSessionDidKey } from "../session-key";
import { resetServiceInfo } from "../trust-task";
import { type Databases, stubIndexedDb, stubLocks } from "./browser-fakes";
import {
  SERVICE_DID,
  type Sent,
  inCookies,
  installControlPlane,
  jsonResponse,
  seal,
  seedSession,
  signOuts,
} from "./fake-control-plane";

const REFRESH = "https://trusttasks.org/spec/auth/refresh/0.2";
const SUBJECT = "did:webvh:QmAdmin:example.com:admin";
const IN_COOKIES = { id: "sess-1", subject: SUBJECT };

const refreshes = (sent: Sent[]) => sent.filter((s) => s.doc.type === REFRESH);
const inSecs = (secs: number) => Math.floor(Date.now() / 1000) + secs;

beforeEach(async () => {
  resetServiceInfo();
  seedSession(SUBJECT);
  await generateSessionKeypair();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("renewSessionNow", () => {
  it("sends auth/refresh signed by the session key as itself, naming the cookie", async () => {
    const before = getSession();
    const sent = installControlPlane((req) =>
      req.type === REFRESH ? seal(req, inCookies(IN_COOKIES)) : undefined,
    );

    await renewSessionNow();

    const doc = refreshes(sent)[0]!;
    expect(doc.console).toBe("issue");
    expect(doc.credentials).toBe("same-origin");
    expect(doc.doc.id).toMatch(/^urn:uuid:/);
    expect(doc.doc.issuer).toBe(getSessionDidKey());
    expect(doc.doc.recipient).toBe(SERVICE_DID);
    expect(doc.doc.payload).toEqual({ refreshToken: "cookie:did-hosting-refresh" });
    expect(getSession()).not.toBe(before);
    expect(getSession()).toMatchObject(IN_COOKIES);
  });

  it("keeps the old session when the reply is not the service's signed answer", async () => {
    const before = getSession();
    installControlPlane((req) =>
      req.type === REFRESH
        ? seal(req, inCookies({ id: "forged", subject: "did:example:eve" }), {
            issuer: "did:example:someone-else",
          })
        : undefined,
    );

    await expect(renewSessionNow()).rejects.toThrow(/not the service/);
    expect(getSession()).toBe(before);
  });

  it("does not bring back a session signed out meanwhile, and ends its new cookies", async () => {
    let answered = false;
    let signedOutAfterAnswer = false;
    let leaving: Promise<void> | undefined;
    installControlPlane((req) => {
      if (req.type !== REFRESH) return undefined;
      leaving = signOut();
      signedOutAfterAnswer = signOuts.length === 0;
      answered = true;
      return seal(req, inCookies(IN_COOKIES));
    });

    await renewSessionNow().catch(() => undefined);
    await leaving;

    expect(answered && signedOutAfterAnswer).toBe(true);
    expect(getSession()).toBeNull();
    expect(signOuts).toHaveLength(1);
  });
});

describe("with another tab open", () => {
  let databases: Databases;
  const stored = () => databases.get("did-hosting-console")!;
  /** Another tab renews: it holds the lock, then leaves the result. */
  function otherTabRenews(session: ConsoleSession): void {
    void navigator.locks.request("did-hosting-console-session", async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      stored().set("current", session);
    });
  }

  beforeEach(async () => {
    databases = stubIndexedDb();
    stubLocks();
    seedSession(SUBJECT, { expiresAt: inSecs(30) });
    await vi.waitFor(() => expect(stored()?.get("current")).toBeDefined());
  });

  it("waits for its renewal and uses that, instead of spending the token twice", async () => {
    const sent = installControlPlane(() => undefined);
    const renewed = { ...getSession()!, expiresAt: inSecs(900) };
    otherTabRenews(renewed);

    await renewIfNeeded();

    expect(refreshes(sent)).toHaveLength(0);
    expect(getSession()).toEqual(renewed);
  });

  it("sends a request again when it was refused with the cookies from before", async () => {
    seedSession(SUBJECT);
    await vi.waitFor(() => expect(stored().get("current")).toEqual(getSession()));
    const renewed = { ...getSession()!, expiresAt: inSecs(1800) };
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        calls += 1;
        if (calls > 1) return jsonResponse({ ok: true });
        otherTabRenews(renewed);
        return jsonResponse({}, 401);
      }),
    );

    await expect(request("/api/x")).resolves.toEqual({ ok: true });
    expect(calls).toBe(2);
    expect(getSession()).toEqual(renewed);
  });

  it("waits for its turn to sign out, and a new sign-in waits for that", async () => {
    let done = () => {};
    void navigator.locks.request(
      "did-hosting-console-session",
      () => new Promise<void>((resolve) => (done = resolve)),
    );
    const order: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (path: string) => {
        order.push(path);
        return jsonResponse({});
      }),
    );
    const out = signOut();
    const signIn = request("/api/trust-tasks", { issuesSession: "sign-in" });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(getSession()).toBeNull();
    expect(order).toEqual([]);

    done();
    await Promise.all([out, signIn]);
    expect(order).toEqual(["/api/auth/sign-out", "/api/trust-tasks"]);
  });

  it("does not send it again in a session that is not the one that signed it", async () => {
    seedSession(SUBJECT);
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        calls += 1;
        otherTabRenews({ ...getSession()!, id: "sess-2", expiresAt: inSecs(1800) });
        return jsonResponse({}, 401);
      }),
    );
    await expect(request("/api/x")).rejects.toMatchObject({ status: 401 });
    expect(calls).toBe(1 + 1); // the request, then the sign-out it ends in
    expect(getSession()).toBeNull();
  });
});

describe("a request", () => {
  function answer(status: number, body: unknown) {
    const fetched = vi.fn(async (_path: string, _init?: RequestInit) => jsonResponse(body, status));
    vi.stubGlobal("fetch", fetched);
    return fetched;
  }

  it("in the session says so, and holds no token", async () => {
    const fetched = answer(200, {});
    await request("/api/x");
    const init = fetched.mock.calls[0]![1]!;
    expect(init.credentials).toBe("same-origin");
    expect(init.headers).toMatchObject({ "X-Console-Session": "current" });
    expect(init.headers).not.toHaveProperty("Authorization");
  });

  it("without a session, or for a public read, sends no cookie", async () => {
    const fetched = answer(200, {});
    await request("/api/x", { anonymous: true });
    seedSession(null);
    await request("/api/x");
    for (const [, init] of fetched.mock.calls) {
      expect(init!.credentials).toBe("omit");
      expect(init!.headers).not.toHaveProperty("X-Console-Session");
    }
  });

  it("refused as signed out ends the session once", async () => {
    const fetched = answer(401, {});
    await expect(request("/api/x")).rejects.toMatchObject({ status: 401 });
    expect(getSession()).toBeNull();
    expect(fetched.mock.calls.map(([path]) => path)).toEqual(["/api/x", "/api/auth/sign-out"]);
  });

  it("refused for the page's address names the right one, and keeps the session", async () => {
    answer(403, { error: "console_origin", console: "https://right.example" });
    await expect(request("/api/x")).rejects.toThrow(/only at https:\/\/right\.example/);
    answer(403, { error: "console_origin", console: null });
    await expect(request("/api/x")).rejects.toThrow(/public_url/);
    answer(403, { error: "forbidden" });
    await expect(request("/api/x")).rejects.toThrow(/forbidden/);
    expect(getSession()).not.toBeNull();
  });
});

describe("a sign-in", () => {
  it("waits for a sign-out under way, whose answer clears the cookies", async () => {
    let release = () => {};
    const order: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (path: string) => {
        order.push(path);
        if (path === "/api/auth/sign-out") {
          await new Promise<void>((resolve) => (release = resolve));
          order.push("signed out");
        }
        return jsonResponse({});
      }),
    );
    const out = signOut();
    await vi.waitFor(() => expect(order).toEqual(["/api/auth/sign-out"]));
    const signIn = request("/api/trust-tasks", { issuesSession: "sign-in" });
    await new Promise((resolve) => setTimeout(resolve, 10));
    release();
    await Promise.all([out, signIn]);
    expect(order).toEqual(["/api/auth/sign-out", "signed out", "/api/trust-tasks"]);
  });
});
