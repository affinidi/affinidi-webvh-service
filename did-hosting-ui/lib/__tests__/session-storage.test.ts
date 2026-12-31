/**
 * What the console keeps of a session: facts, never a token. A script on this
 * origin can read `localStorage` and IndexedDB, so neither may hold anything
 * that signs in, and what an earlier console stored there is deleted.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  type ConsoleSession,
  getSession,
  resetSessionCacheForTests,
  sessionFromReply,
  signOut,
} from "../session";
import { type Databases, stubIndexedDb } from "./browser-fakes";
import { inCookies, installControlPlane, seedSession } from "./fake-control-plane";

const SUBJECT = "did:example:alice";
const OLD_DATABASE = "did-hosting-ui-session";

let databases: Databases;
let localStorageCalls: number;

const stored = () => databases.get("did-hosting-console")?.get("current") as ConsoleSession;

beforeEach(() => {
  resetSessionCacheForTests();
  databases = stubIndexedDb();
  localStorageCalls = 0;
  const count = () => {
    localStorageCalls += 1;
    return null;
  };
  vi.stubGlobal("localStorage", { getItem: count, setItem: count, removeItem: count });
});

afterEach(() => {
  vi.unstubAllGlobals();
  resetSessionCacheForTests();
});

/** The module as a page load finds it: nothing in memory. */
async function freshLoad(): Promise<typeof import("../session")> {
  vi.resetModules();
  return import("../session");
}

describe("what is stored", () => {
  it("is the session's facts, in IndexedDB only", async () => {
    seedSession(SUBJECT);
    await vi.waitFor(() => expect(stored()).toBeDefined());

    expect(Object.keys(stored()).sort()).toEqual([
      "authMethod",
      "expiresAt",
      "id",
      "renewableUntil",
      "role",
      "subject",
    ]);
    expect(localStorageCalls).toBe(0);
  });

  it("is restored by a reload, and gone after signing out", async () => {
    installControlPlane(() => undefined);
    seedSession(SUBJECT);
    const session = getSession();
    await vi.waitFor(() => expect(stored()).toBeDefined());

    const reloaded = await freshLoad();
    expect(reloaded.getSession()).toBeNull();
    await reloaded.restoreSession();
    expect(reloaded.getSession()).toEqual(session);

    await signOut();
    await vi.waitFor(() => expect(stored()).toBeUndefined());
    const after = await freshLoad();
    await after.restoreSession();
    expect(after.getSession()).toBeNull();
  });

  it("is ignored when it is not a session", async () => {
    databases.set(
      "did-hosting-console",
      new Map([["current", { id: "s", subject: SUBJECT, accessToken: "t" }]]),
    );
    const page = await freshLoad();
    await page.restoreSession();
    expect(page.getSession()).toBeNull();
  });
});

describe("the tokens an earlier console stored", () => {
  it("are deleted on load, and do not sign anyone in", async () => {
    databases.set(OLD_DATABASE, new Map([["tokens", { access: "at", refresh: "rt" }]]));
    const page = await freshLoad();
    await page.restoreSession();
    expect(databases.has(OLD_DATABASE)).toBe(false);
    expect(page.getSession()).toBeNull();
  });
});

describe("a sign-in's answer", () => {
  it("gives the session without what stands for the tokens", () => {
    const session = sessionFromReply(inCookies({ id: "s", subject: SUBJECT }), "passkey");
    expect(session).toMatchObject({ id: "s", subject: SUBJECT, role: "admin" });
    expect(JSON.stringify(session)).not.toContain("cookie:");
  });

  it("without a renewal end is a session that cannot be renewed", () => {
    const reply = inCookies({ id: "s", subject: SUBJECT });
    delete reply.ext["com.affinidi.did-hosting"].session.renewableUntil;
    expect(sessionFromReply(reply, "passkey").renewableUntil).toBeNull();
  });

  it("with tokens in it, or an unreadable session, is refused", () => {
    const tokens = { tokens: { accessToken: "at", refreshToken: "rt" } };
    expect(() => sessionFromReply(tokens, "passkey")).toThrow(/without setting/);
    expect(() => sessionFromReply(null, "passkey")).toThrow(/without setting/);
    const reply = inCookies({ id: "s", subject: SUBJECT });
    reply.ext["com.affinidi.did-hosting"].session.expiresAt = "soon";
    expect(() => sessionFromReply(reply, "passkey")).toThrow(/without setting/);
  });
});
