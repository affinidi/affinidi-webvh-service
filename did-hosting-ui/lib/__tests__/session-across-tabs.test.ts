/**
 * The browser has one session, in cookies, so its tabs share it: signing out,
 * signing in and renewing are announced on a `BroadcastChannel`, and
 * `listenForSession` applies them to the copy a tab holds in memory.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getSession, listenForSession, signOut, startSession } from "../session";
import { generateSessionKeypair, hasSessionKeypair } from "../session-key";
import { installControlPlane, seedSession, signOuts } from "./fake-control-plane";

const CHANNEL = "did-hosting-console";
const SUBJECT = "did:example:alice";

/** Let queued channel messages arrive. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

const onSignedOut = vi.fn();
const onSignedIn = vi.fn();
let stop: (() => void) | null = null;

/** What another tab posts. */
async function otherTabSays(message: unknown): Promise<void> {
  const channel = new BroadcastChannel(CHANNEL);
  channel.postMessage(message);
  channel.close();
  await settle();
}

beforeEach(async () => {
  installControlPlane(() => undefined);
  seedSession(SUBJECT);
  await settle();
  stop = listenForSession({ onSignedOut, onSignedIn });
});

afterEach(() => {
  stop?.();
  stop = null;
  seedSession(null);
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

describe("another tab", () => {
  it("signing out of this session ends it here, without a second sign-out", async () => {
    await otherTabSays({ type: "signed-out", sessionId: "sess-1" });
    expect(getSession()).toBeNull();
    expect(onSignedOut).toHaveBeenCalledOnce();
    expect(signOuts).toHaveLength(0);
  });

  it("signing out of a different session is ignored", async () => {
    await otherTabSays({ type: "signed-out", sessionId: "s-old" });
    expect(getSession()).toMatchObject({ id: "sess-1" });
    expect(onSignedOut).not.toHaveBeenCalled();
  });

  it("signing in moves this tab to the new session and its key", async () => {
    await generateSessionKeypair();
    const next = { ...getSession()!, id: "sess-2", subject: "did:example:bob" };
    await otherTabSays({ type: "signed-in", session: next });
    expect(getSession()).toEqual(next);
    expect(onSignedIn).toHaveBeenCalledWith(next);
    // The old key signs nothing more: the new one is read from storage.
    expect(hasSessionKeypair()).toBe(false);
  });

  it("renewing moves the expiry of this session only", async () => {
    const renewed = { ...getSession()!, expiresAt: getSession()!.expiresAt + 900 };
    await otherTabSays({ type: "renewed", session: { ...renewed, id: "s-other" } });
    expect(getSession()).not.toEqual(renewed);
    await otherTabSays({ type: "renewed", session: renewed });
    expect(getSession()).toEqual(renewed);
    expect(onSignedIn).not.toHaveBeenCalled();
  });

  it("signing in does not sign in a tab that is signed out", async () => {
    const next = getSession();
    seedSession(null);
    await otherTabSays({ type: "signed-in", session: next });
    expect(getSession()).toBeNull();
    expect(onSignedIn).not.toHaveBeenCalled();
  });

  it("saying anything else changes nothing", async () => {
    const before = getSession();
    for (const message of [null, "x", {}, { type: "signed-in", session: { id: "s" } }]) {
      await otherTabSays(message);
    }
    expect(getSession()).toBe(before);
  });
});

it("this tab's sign-in and sign-out are announced", async () => {
  const received: { type: string }[] = [];
  const other = new BroadcastChannel(CHANNEL);
  other.onmessage = (e: MessageEvent) => received.push(e.data);

  const next = { ...getSession()!, id: "sess-3" };
  startSession(next);
  await signOut();
  await settle();
  other.close();

  expect(received).toEqual([
    { type: "signed-in", session: next },
    { type: "signed-out", sessionId: "sess-3" },
  ]);
});
