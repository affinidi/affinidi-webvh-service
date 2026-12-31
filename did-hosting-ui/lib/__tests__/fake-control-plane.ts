/**
 * A stand-in for the control plane's `POST /api/trust-tasks`, for the API
 * tests. It answers the way the real one does: a reply threaded to the
 * request, issued by the service DID, addressed back to the requester, with a
 * proof under a key of the service DID; errors as unsigned documents at the
 * status `status_for_code` maps their code to.
 *
 * The proof is shaped, not real — the console checks the binding, not the
 * signature bytes (see `trust-task.ts`).
 */

import { vi } from "vitest";

import {
  type AuthMethod,
  type ConsoleSession,
  resetSessionCacheForTests,
  startSession,
} from "../session";

export const SERVICE_DID = "did:webvh:QmTest:control.example.com";
export const SERVER_INFO = "https://trusttasks.org/spec/did-management/server/info/0.2";
export const TT_ERROR = "https://trusttasks.org/spec/trust-task-error/0.3";

export type Doc = Record<string, any>;

/**
 * What a sign-in or renewal answers a console with, beside the task's own
 * members: the session in `ext`, and references where the tokens would be.
 */
export function inCookies(session: {
  id: string;
  subject: string;
  role?: string;
  expiresIn?: number;
}): Doc {
  const at = (secs: number) => new Date(Date.now() + secs * 1000).toISOString();
  return {
    tokens: {
      accessToken: "cookie:did-hosting-access",
      refreshToken: "cookie:did-hosting-refresh",
      tokenType: "Bearer",
      expiresIn: session.expiresIn ?? 900,
    },
    ext: {
      "com.affinidi.did-hosting": {
        session: {
          id: session.id,
          subject: session.subject,
          role: session.role ?? "admin",
          expiresAt: at(session.expiresIn ?? 900),
          renewableUntil: at(86_400),
        },
      },
    },
  };
}

/** The control plane's signed reply to `req`. `overrides` replace members
 *  after sealing, to forge a bad one. */
export function seal(req: Doc, payload: unknown, overrides: Doc = {}): Doc {
  return {
    id: `urn:uuid:${crypto.randomUUID()}`,
    threadId: req.id,
    type: `${req.type}#response`,
    issuer: SERVICE_DID,
    ...(req.issuer ? { recipient: req.issuer } : {}),
    issuedAt: new Date().toISOString(),
    payload,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${SERVICE_DID}#key-0`,
      proofPurpose: "authentication",
      created: new Date().toISOString(),
      proofValue: "z3FakeSignature",
    },
    ...overrides,
  };
}

/** A `trust-task-error` document. */
export function rejection(code: string, retryable = false): Doc {
  return {
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: TT_ERROR,
    payload: { code, message: `${code} from test`, retryable },
  };
}

const STATUS_FOR_CODE: Record<string, number> = {
  permissionDenied: 403,
  notFound: 404,
  malformedRequest: 400,
  taskFailed: 422,
  unavailable: 503,
  internalError: 500,
};

export interface StubResponse {
  ok: boolean;
  status: number;
  statusText?: string;
  headers: Headers;
  json: () => Promise<unknown>;
  text: () => Promise<string>;
}

export function jsonResponse(body: unknown, status = 200): StubResponse {
  const text = JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => text,
  };
}

function asResponse(doc: Doc): StubResponse {
  if (typeof doc.type === "string" && doc.type.includes("/trust-task-error/")) {
    const status = STATUS_FOR_CODE[doc.payload?.code] ?? 422;
    return jsonResponse(doc, status);
  }
  return jsonResponse(doc);
}

export interface Sent {
  doc: Doc;
  /** The `X-Console-Session` header, when one was sent. */
  console: string | undefined;
  /** Whether the browser was allowed to attach cookies. */
  credentials: RequestCredentials | undefined;
  /** Whether the request was marked as a background (timer-driven) one. */
  background: boolean;
}

/** The sign-outs the fake was sent since it was installed. */
export const signOuts: RequestInit[] = [];

/** What the fake answers a request with: a reply document, or `undefined` for
 *  "not expected". */
export type Handler = (req: Doc) => Doc | undefined;

/**
 * Install the fake as `fetch`. `server/info` is answered for you (override it
 * by handling it); everything else goes to `handler`. Returns every document
 * sent, `server/info` included, in order.
 */
export function installControlPlane(handler: Handler, serverInfo?: Handler): Sent[] {
  const sent: Sent[] = [];
  signOuts.length = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init?: RequestInit) => {
      if (path === "/api/auth/sign-out") {
        signOuts.push(init ?? {});
        return jsonResponse(null, 204);
      }
      if (path !== "/api/trust-tasks") throw new Error(`unexpected fetch: ${path}`);
      const doc = JSON.parse(String(init?.body ?? "{}")) as Doc;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      // No request of the console's ever carries a token.
      if ("Authorization" in headers) throw new Error("the console sent a bearer token");
      sent.push({
        doc,
        console: headers["X-Console-Session"],
        credentials: init?.credentials,
        background: headers["X-Background-Request"] === "1",
      });
      if (doc.type === SERVER_INFO) {
        const reply =
          serverInfo?.(doc) ??
          seal(doc, { serviceDid: SERVICE_DID, agentNames: true, serviceNames: [] });
        return asResponse(reply);
      }
      const reply = handler(doc);
      if (!reply) throw new Error(`unexpected task: ${doc.type}`);
      return asResponse(reply);
    }),
  );
  return sent;
}

/** Be signed in as `subject`, or signed out. The cache is a module-scope
 *  singleton, so a test that expects no session asks for that. */
export function seedSession(
  subject: string | null,
  over: Partial<ConsoleSession> & { authMethod?: AuthMethod } = {},
): void {
  resetSessionCacheForTests();
  if (subject === null) return;
  const now = Math.floor(Date.now() / 1000);
  startSession({
    id: "sess-1",
    subject,
    role: "admin",
    expiresAt: now + 900,
    renewableUntil: now + 86_400,
    authMethod: "passkey",
    ...over,
  });
}
