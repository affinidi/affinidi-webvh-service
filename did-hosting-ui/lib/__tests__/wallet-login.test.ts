/**
 * Wallet login binds this browser's session key (`auth/authenticate/0.2`).
 *
 * The key is the real one (WebCrypto Ed25519); the wallet is a stub that
 * answers the way the extension does.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getSessionDidKey, hasSessionKeypair, signEnvelope } from "../session-key";
import { resetServiceInfo } from "../trust-task";
import {
  SERVICE_DID,
  installControlPlane,
  rejection,
  seal,
  seedSession,
  inCookies,
  type Doc,
  type Sent,
} from "./fake-control-plane";
import {
  authenticateIdTokenBindingSessionKey,
  loginBindingSessionKey,
  type VtaWalletLoginParams,
} from "../wallet-login";

const PARAMS = { rpDid: "did:webvh:QmRp:example.com", baseUrl: "https://console.example.com/api" };
const TOKENS = {
  accessToken: "AT",
  refreshToken: "RT",
  sessionId: "sess-1",
  holderDid: "did:peer:2.holder",
};

const REFRESH = "https://trusttasks.org/spec/auth/refresh/0.2";
const HOLDER = { id: "sess-1", subject: "did:peer:2.holder" };

afterEach(() => {
  vi.restoreAllMocks();
});

describe("wallet login", () => {
  let sent: Sent[];
  beforeEach(() => {
    resetServiceInfo();
    seedSession(null);
    sent = installControlPlane((req) =>
      req.type === REFRESH ? seal(req, inCookies(HOLDER)) : undefined,
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("exchanges the tokens the wallet hands over for cookies at once", async () => {
    const wallet = {
      login: async (p: VtaWalletLoginParams) => ({ ...TOKENS, sessionKey: p.sessionKey }),
    };

    const session = await loginBindingSessionKey(wallet, PARAMS);

    const refresh = sent.filter((s) => s.doc.type === REFRESH);
    expect(refresh).toHaveLength(1);
    expect(refresh[0]!.console).toBe("issue");
    expect(refresh[0]!.doc.payload).toEqual({ refreshToken: "RT" });
    // Neither token is in what the console goes on with.
    expect(JSON.stringify(session)).not.toMatch(/"(AT|RT)"/);
    expect(session).toMatchObject({ ...HOLDER, authMethod: "wallet" });
  });

  it("fails, and drops the key, when the exchange is refused", async () => {
    installControlPlane(() => rejection("permissionDenied"));
    const wallet = {
      login: async (p: VtaWalletLoginParams) => ({ ...TOKENS, sessionKey: p.sessionKey }),
    };
    await expect(loginBindingSessionKey(wallet, PARAMS)).rejects.toThrow(/permissionDenied/);
    expect(hasSessionKeypair()).toBe(false);
  });

  it("asks the wallet to bind a fresh non-extractable did:key and keeps it", async () => {
    let asked: VtaWalletLoginParams | undefined;
    const wallet = {
      login: vi.fn(async (p: VtaWalletLoginParams) => {
        asked = p;
        return { ...TOKENS, sessionKey: p.sessionKey };
      }),
    };

    const result = await loginBindingSessionKey(wallet, PARAMS);

    expect(asked).toMatchObject(PARAMS);
    expect(asked!.sessionKey).toMatch(/^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$/);
    expect(result.id).toBe("sess-1");
    expect(getSessionDidKey()).toBe(asked!.sessionKey);
    expect(hasSessionKeypair()).toBe(true);
  });

  it("uses a new key for every login", async () => {
    const keys: string[] = [];
    const wallet = {
      login: async (p: VtaWalletLoginParams) => {
        keys.push(p.sessionKey!);
        return { ...TOKENS, sessionKey: p.sessionKey };
      },
    };
    await loginBindingSessionKey(wallet, PARAMS);
    await loginBindingSessionKey(wallet, PARAMS);
    expect(keys[0]).not.toBe(keys[1]);
  });

  it("fails, and drops the key, when the wallet signs in without binding it", async () => {
    const wallet = { login: async () => ({ ...TOKENS }) };
    await expect(loginBindingSessionKey(wallet, PARAMS)).rejects.toThrow(/without binding/);
    expect(hasSessionKeypair()).toBe(false);
  });

  it("drops the key when the login is refused", async () => {
    const wallet = {
      login: async () => {
        throw new Error("login denied by user");
      },
    };
    await expect(loginBindingSessionKey(wallet, PARAMS)).rejects.toThrow(/denied/);
    expect(hasSessionKeypair()).toBe(false);
  });
});

describe("wallet proxy login", () => {
  const AUTHENTICATE = "https://trusttasks.org/spec/auth/authenticate/0.3";
  const ARGS = {
    idToken: "h.p.s",
    sessionId: "sess-1",
    challenge: "the-challenge-nonce",
    principalDid: "did:webvh:QmP:example.com:persona",
  };
  const OK_PAYLOAD: Doc = {
    session: {
      id: "sess-1",
      subject: "did:webvh:QmP:example.com:persona",
      issuedAt: "",
      expiresAt: "",
    },
    ...inCookies({ id: "sess-1", subject: "did:webvh:QmP:example.com:persona" }),
  };

  beforeEach(() => {
    resetServiceInfo();
    seedSession(null);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("signs an auth/authenticate/0.3 proxied document with a fresh session key and keeps it", async () => {
    // Without a bound key every call went through the wallet's
    // `signTrustTask`, which prompts each time: one popup per request.
    const sent = installControlPlane((req) =>
      req.type === AUTHENTICATE ? seal(req, OK_PAYLOAD) : undefined,
    );

    const response = await authenticateIdTokenBindingSessionKey(ARGS);

    const doc = sent.find((s) => s.doc.type === AUTHENTICATE)!;
    // The document's own proof is the credential, not a session held before.
    expect(doc.console).toBe("issue");
    expect(doc.doc.recipient).toBe(SERVICE_DID);
    expect(doc.doc.payload).toMatchObject({
      challenge: ARGS.challenge,
      sessionId: "sess-1",
      principal: ARGS.principalDid,
      delegationEvidence: { kind: "siopIdToken", credential: { idToken: "h.p.s" } },
    });
    const didKey = doc.doc.issuer as string;
    expect(didKey).toMatch(/^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$/);
    // The document's own issuer and the bound `sessionKey` are the same
    // fresh key — the delegate that signed doubles as the session key.
    expect(doc.doc.payload.sessionKey).toBe(didKey);
    expect((doc.doc.proof as { verificationMethod: string }).verificationMethod).toBe(
      `${didKey}#${didKey.slice("did:key:".length)}`,
    );
    // The key held is the one bound, so `trust-task.ts` signs with it.
    const signed = await signEnvelope<{ type: string; proof?: unknown }>({ type: "t" });
    expect((signed.proof as { verificationMethod: string }).verificationMethod).toBe(
      `${didKey}#${didKey.slice("did:key:".length)}`,
    );
    expect(response).toMatchObject({
      id: "sess-1",
      subject: ARGS.principalDid,
      authMethod: "wallet",
    });
  });

  it("refuses, and drops the key, when the reply is not the service's signed answer", async () => {
    // The raw `fetch` this used to be accepted any JSON with a token in it.
    installControlPlane((req) =>
      req.type === AUTHENTICATE ? seal(req, OK_PAYLOAD, { proof: undefined }) : undefined,
    );
    await expect(authenticateIdTokenBindingSessionKey(ARGS)).rejects.toThrow(/unsigned/);
    expect(hasSessionKeypair()).toBe(false);
  });

  it("drops the key when the control plane refuses the login", async () => {
    installControlPlane((req) =>
      req.type === AUTHENTICATE ? rejection("permissionDenied") : undefined,
    );
    await expect(authenticateIdTokenBindingSessionKey(ARGS)).rejects.toThrow(/permissionDenied/);
    expect(hasSessionKeypair()).toBe(false);
  });

  it("drops the key when the reply says no cookies were set", async () => {
    installControlPlane((req) =>
      req.type === AUTHENTICATE
        ? seal(req, { session: OK_PAYLOAD.session, tokens: OK_PAYLOAD.tokens })
        : undefined,
    );
    await expect(authenticateIdTokenBindingSessionKey(ARGS)).rejects.toThrow(
      /without setting the session/,
    );
    expect(hasSessionKeypair()).toBe(false);
  });

  it("drops the key when the request never arrives", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    await expect(authenticateIdTokenBindingSessionKey(ARGS)).rejects.toThrow(/Failed to fetch/);
    expect(hasSessionKeypair()).toBe(false);
  });
});
