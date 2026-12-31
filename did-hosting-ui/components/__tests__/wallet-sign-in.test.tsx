// @vitest-environment jsdom
/**
 * A redeemed wallet sign-in has its cookies set before the person says
 * "Continue": anything but that must end the session at the control plane.
 */

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { SignInOptions } from "../../lib/oob-sign-in";

const signOutAtServer = vi.fn(async () => {});
const session = { id: "s-1", subject: "did:example:me" };
vi.mock("../../lib/api", () => ({
  CONSOLE_SESSION_HEADER: "X-Console-Session",
  sessionFromReply: () => session,
  signOutAtServer: () => signOutAtServer(),
  signOutSettled: async () => {},
}));

let options: SignInOptions;
const controller = {
  startWhenVisible: vi.fn(),
  destroy: vi.fn(),
  notMe: vi.fn(async () => {}),
  confirm: vi.fn(() =>
    options.onStateChange?.({ status: "signedIn", subject: session.subject } as never),
  ),
};
vi.mock("../../lib/oob-sign-in", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/oob-sign-in")>()),
  createSignIn: (o: SignInOptions) => {
    options = o;
    return controller;
  },
}));

import { WalletSignIn } from "../WalletSignIn";

const onSignedIn = vi.fn();

/** Show the widget, redeemed and asking "Continue as …?". */
async function redeemed() {
  const view = render(<WalletSignIn serviceDid="did:web:s.example" onSignedIn={onSignedIn} />);
  await act(async () => {
    options.onRedeemed?.({});
    options.onStateChange?.({ status: "confirm", subject: session.subject } as never);
  });
  return view;
}

beforeEach(() => vi.clearAllMocks());
afterEach(cleanup);

describe("wallet sign-in", () => {
  it("asks for the session in cookies", async () => {
    await redeemed();
    expect(options.headers).toEqual({ "X-Console-Session": "issue" });
  });

  it("hands the session over on Continue, and does not end it on leaving", async () => {
    const view = await redeemed();
    expect(onSignedIn).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(screen.getByText("Continue"));
    });
    expect(onSignedIn).toHaveBeenCalledExactlyOnceWith(session);
    view.unmount();
    expect(signOutAtServer).not.toHaveBeenCalled();
  });

  it("ends the session on Not me", async () => {
    await redeemed();
    await act(async () => {
      fireEvent.click(screen.getByText("Not me"));
    });
    expect(signOutAtServer).toHaveBeenCalledOnce();
    expect(onSignedIn).not.toHaveBeenCalled();
  });

  it("ends the session when the page is left unanswered", async () => {
    (await redeemed()).unmount();
    expect(signOutAtServer).toHaveBeenCalledOnce();
    expect(onSignedIn).not.toHaveBeenCalled();
  });
});
