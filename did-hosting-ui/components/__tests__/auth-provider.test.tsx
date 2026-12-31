// @vitest-environment jsdom
/**
 * Session expiry versus sign-out: an expired session is flagged and keeps its
 * claims (so the page under the prompt renders as before); signing out
 * clears both.
 */

import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const session = { id: "s-1", role: "admin", subject: "did:example:admin" };
type Listeners = Parameters<typeof import("../../lib/api").listenForSession>[0];
let otherTab: Listeners;
vi.mock("../../lib/api", () => ({
  api: { logout: vi.fn(async () => {}) },
  getSession: () => session,
  listenForSession: (on: Listeners) => {
    otherTab = on;
    return () => {};
  },
  restoreSession: async () => {},
  startSession: vi.fn(),
}));

import { AuthProvider, useAuth } from "../AuthProvider";

function Probe() {
  const a = useAuth();
  return (
    <>
      <span>{`auth:${a.isAuthenticated} expired:${a.sessionExpired} role:${a.role}`}</span>
      <button onClick={a.logout}>out</button>
    </>
  );
}

afterEach(cleanup);

describe("AuthProvider", () => {
  it("flags an expired session and keeps its role until sign-out", async () => {
    await act(async () => {
      render(
        <AuthProvider>
          <Probe />
        </AuthProvider>,
      );
    });
    expect(screen.getByText("auth:true expired:false role:admin")).toBeTruthy();

    act(() => {
      window.dispatchEvent(new Event("webvh:unauthorized"));
    });
    expect(screen.getByText("auth:false expired:true role:admin")).toBeTruthy();

    act(() => {
      screen.getByText("out").click();
    });
    expect(screen.getByText("auth:false expired:false role:null")).toBeTruthy();
  });

  it("follows another tab's sign-in and sign-out", async () => {
    await act(async () => {
      render(
        <AuthProvider>
          <Probe />
        </AuthProvider>,
      );
    });
    act(() => {
      window.dispatchEvent(new Event("webvh:unauthorized"));
    });
    act(() => {
      otherTab.onSignedIn({
        ...session,
        id: "s-2",
        role: "owner",
        expiresAt: 1,
        renewableUntil: null,
        authMethod: "passkey",
      });
    });
    expect(screen.getByText("auth:true expired:false role:owner")).toBeTruthy();

    act(() => {
      otherTab.onSignedOut();
    });
    expect(screen.getByText("auth:false expired:false role:null")).toBeTruthy();
  });
});
