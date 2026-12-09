// @vitest-environment jsdom
/**
 * A panel whose read failed: a session failure under the "session expired"
 * prompt shows nothing of its own (the prompt is the message), while any other
 * failure — and a session failure the prompt is not up for — says what went
 * wrong in words a person can act on.
 */

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

let auth = { sessionExpired: false };
vi.mock("../AuthProvider", () => ({ useAuth: () => auth }));

import { ErrorWithRetry, StaleMarker } from "../QueryState";
import { SESSION_ENDED } from "../../lib/errors";
import { TrustTaskRejection } from "../../lib/trust-task";

function sessionProofRejection(): TrustTaskRejection {
  const e = new TrustTaskRejection("proof verification failed", {
    code: "proofInvalid",
    message: "proof verification failed",
    retryable: false,
  });
  e.sessionProof = true;
  return e;
}

afterEach(() => {
  cleanup();
  auth = { sessionExpired: false };
});

describe("ErrorWithRetry", () => {
  it("defers to the session-expired prompt for a session failure", () => {
    auth = { sessionExpired: true };
    render(<ErrorWithRetry error={sessionProofRejection()} what="the DIDs" onRetry={() => {}} />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/proof verification failed/)).toBeNull();
  });

  it("never prints the verifier's words, even with no prompt up", () => {
    render(<ErrorWithRetry error={sessionProofRejection()} what="the DIDs" onRetry={() => {}} />);
    expect(screen.getByRole("alert").textContent).toContain(SESSION_ENDED);
    expect(screen.queryByText(/proof verification failed/)).toBeNull();
  });

  it("still reports a genuine failure while the prompt is up", () => {
    auth = { sessionExpired: true };
    render(
      <ErrorWithRetry
        error={new TypeError("Failed to fetch")}
        what="the DIDs"
        onRetry={() => {}}
      />,
    );
    expect(screen.getByRole("alert").textContent).toMatch(/Could not reach the control plane/);
  });
});

describe("StaleMarker", () => {
  it("does not call a refresh failing because the session ended", () => {
    auth = { sessionExpired: true };
    render(<StaleMarker updatedAt={Date.now()} error={sessionProofRejection()} />);
    expect(screen.queryByText(/refresh failing/)).toBeNull();
  });
});
