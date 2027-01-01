// @vitest-environment jsdom
/** What the agent-name field says about the name being typed. */

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const checkAgentName = vi.fn();
const api = { checkAgentName };
vi.mock("../ApiProvider", () => ({ useApi: () => api }));

import { TrustTaskRejection } from "../../lib/trust-task";
import { AgentNamesCard } from "../did/AgentNamesCard";

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
});

/** Type `name` and wait until its check has been answered. */
async function typeName(name: string) {
  render(
    <AgentNamesCard
      mnemonic="agents/alice"
      agentDomain="did.example.com"
      hasDidId
      registry={null}
      boundNames={[]}
      parkedNames={[]}
      canBindCommunityName={false}
      canDelegate
      publishing={false}
      onBind={() => true}
      onBindCommunityName={vi.fn()}
      onPark={vi.fn()}
      onUnbind={vi.fn()}
      onResume={vi.fn()}
      consentPanel={null}
    />,
  );
  fireEvent.change(screen.getByLabelText("Agent name to bind"), { target: { value: name } });
  await act(() => vi.advanceTimersByTimeAsync(500));
}

describe("the agent-name check", () => {
  it("offers a free name", async () => {
    checkAgentName.mockResolvedValue({ available: true, reserved: false });
    await typeName("alice");
    expect(checkAgentName).toHaveBeenCalledWith("alice", "did.example.com");
    expect(screen.getByText("Available")).toBeTruthy();
  });

  it("says when the account may hold no names", async () => {
    checkAgentName.mockRejectedValue(
      new TrustTaskRejection(
        "a self-registered account may not hold agent names",
        {
          code: "permissionDenied",
          message: "a self-registered account may not hold agent names",
          retryable: false,
        },
        403,
      ),
    );
    await typeName("alice");
    expect(screen.getByText("This account may not hold agent names")).toBeTruthy();
    expect(screen.queryByText("Available")).toBeNull();
  });

  it("does not blame the account for another failure", async () => {
    checkAgentName.mockRejectedValue(new Error("offline"));
    await typeName("alice");
    expect(screen.getByText("Could not check availability")).toBeTruthy();
  });
});
