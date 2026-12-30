/**
 * The API layer over the Trust Task binding: what each call sends, how the
 * reply is checked, and how it is projected for the screens.
 *
 * The session key is the real one (WebCrypto Ed25519), so a passkey-style
 * session signs for real; the control plane is `fake-control-plane.ts`.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  api,
  checkReply,
  looksLikeAgentName,
  resetServiceInfo,
  splitAgentName,
} from "../api";
import { generateSessionKeypair } from "../session-key";
import { domainFromWire, logMetadataFromEntries } from "../wire";
import {
  SERVICE_DID,
  SERVER_INFO,
  installControlPlane,
  rejection,
  seal,
  stubStorage,
  tokenFor,
  type Doc,
  type Sent,
} from "./fake-control-plane";

const SUBJECT = "did:webvh:QmAdmin:example.com:admin";
const DM = "https://trusttasks.org/spec/did-management/";
const TT = "https://trusttasks.org/spec/";
const TOKEN = tokenFor(SUBJECT, { session_id: "sess-1" });

beforeEach(() => {
  resetServiceInfo();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** Only the documents that are not the `server/info` bootstrap. */
const tasks = (sent: Sent[]) => sent.filter((s) => s.doc.type !== SERVER_INFO);

// ---------------------------------------------------------------------------

describe("server/info", () => {
  beforeEach(() => {
    stubStorage({ webvh_token: TOKEN });
  });

  it("is sent anonymously — no bearer, no proof, no issuer — and cached", async () => {
    const sent = installControlPlane(() => undefined);

    const info = await api.serverInfo();
    await api.serverInfo();

    expect(info.serviceDid).toBe(SERVICE_DID);
    expect(sent).toHaveLength(1);
    const { doc, bearer } = sent[0]!;
    expect(bearer).toBeUndefined();
    expect(doc.proof).toBeUndefined();
    expect(doc.issuer).toBeUndefined();
    expect(doc.recipient).toBeUndefined();
  });

  it("refuses a reply not signed by the service DID it names", async () => {
    installControlPlane(
      () => undefined,
      (req) =>
        seal(
          req,
          { serviceDid: SERVICE_DID, agentNames: false, serviceNames: [] },
          {
            proof: {
              type: "DataIntegrityProof",
              cryptosuite: "eddsa-jcs-2022",
              verificationMethod: "did:web:attacker.example#key-1",
              proofPurpose: "authentication",
              proofValue: "zForged",
            },
          },
        ),
    );
    await expect(api.serverInfo()).rejects.toThrow(/not a key of/);
  });

  it("refuses an unsigned reply, and does not cache the failure", async () => {
    let unsigned = true;
    installControlPlane(
      () => undefined,
      (req) => {
        const reply = seal(req, { serviceDid: SERVICE_DID, agentNames: false, serviceNames: [] });
        if (unsigned) delete reply.proof;
        return reply;
      },
    );
    await expect(api.serverInfo()).rejects.toThrow(/unsigned/);
    unsigned = false;
    await expect(api.serverInfo()).resolves.toMatchObject({ serviceDid: SERVICE_DID });
  });
});

// ---------------------------------------------------------------------------

describe("checkReply", () => {
  const sent = { id: "urn:uuid:req", type: `${DM}did/list/0.2`, issuer: SUBJECT };
  const good = () => seal(sent, { records: [] });

  it("accepts the service's signed answer to this request", () => {
    expect(() => checkReply(sent, good() as never, SERVICE_DID)).not.toThrow();
  });

  it.each([
    ["another task's response type", { type: `${DM}did/info/0.1#response` }, /unexpected type/],
    ["a reply to another request", { threadId: "urn:uuid:other" }, /does not answer/],
    ["another issuer", { issuer: "did:web:other.example" }, /not the service/],
    ["another recipient", { recipient: "did:web:someone.else" }, /addressed to/],
    ["no proof", { proof: undefined }, /unsigned/],
  ])("refuses %s", (_what, overrides, why) => {
    const reply = { ...good(), ...overrides };
    expect(() => checkReply(sent, reply as never, SERVICE_DID)).toThrow(why);
  });

  it.each([
    ["an assertionMethod proof", { proofPurpose: "assertionMethod" }, /proof purpose/],
    ["a key of another DID", { verificationMethod: "did:web:other.example#k" }, /not a key of/],
    ["another cryptosuite", { cryptosuite: "ecdsa-rdfc-2019" }, /not a Data Integrity proof/],
    ["no signature", { proofValue: undefined }, /no signature/],
  ])("refuses %s", (_what, proofOverrides, why) => {
    const reply = good();
    const refused = { ...reply.proof, ...proofOverrides };
    // Alone, or as any member of a proof set.
    for (const proof of [refused, [reply.proof, refused], [refused, reply.proof]]) {
      expect(() => checkReply(sent, { ...reply, proof } as never, SERVICE_DID)).toThrow(why);
    }
  });

  it("accepts a proof set by the service's Ed25519 and ML-DSA keys", () => {
    const reply = good();
    const mlDsa = {
      ...reply.proof,
      cryptosuite: "mldsa65-jcs-2024",
      verificationMethod: `${SERVICE_DID}#key-2`,
      proofValue: "uSig",
    };
    const proof = [reply.proof, mlDsa];
    expect(() => checkReply(sent, { ...reply, proof } as never, SERVICE_DID)).not.toThrow();
  });

  it("refuses an empty proof set", () => {
    const reply = { ...good(), proof: [] };
    expect(() => checkReply(sent, reply as never, SERVICE_DID)).toThrow(/unsigned/);
  });

  it("is a 502, so it reads as the upstream's fault", () => {
    const reply = { ...good(), proof: undefined };
    expect(() => checkReply(sent, reply as never, SERVICE_DID)).toThrow(ApiError);
    try {
      checkReply(sent, reply as never, SERVICE_DID);
    } catch (e) {
      expect((e as ApiError).status).toBe(502);
    }
  });
});

// ---------------------------------------------------------------------------

describe("management calls (passkey session)", () => {
  let didKey: string;

  beforeEach(async () => {
    stubStorage({ webvh_token: TOKEN, webvh_auth_method: "passkey" });
    ({ didKey } = await generateSessionKeypair());
  });

  it("sends a signed did/list for the session subject, addressed to the service, and pages", async () => {
    const record = (m: string) => ({
      mnemonic: m,
      owner: SUBJECT,
      createdAt: "2026-01-02T03:04:05Z",
      updatedAt: "2026-01-02T03:04:06Z",
      versionCount: 2,
      didId: `did:webvh:Qm:example.com:${m}`,
      didUrl: `https://example.com/${m}/did.jsonl`,
      disabled: false,
      totalResolves: 7,
      ext: {
        "vnd.affinidi.webvh": { agentNames: [{ name: m, enabled: true, createdAt: 1 }] },
      },
    });
    const sent = installControlPlane((req) =>
      req.payload.cursor === "page-2"
        ? seal(req, { records: [record("c")] })
        : seal(req, { records: [record("a"), record("b")], nextCursor: "page-2" }),
    );

    const dids = await api.listDids();

    expect(dids.map((d) => d.mnemonic)).toEqual(["a", "b", "c"]);
    expect(dids[0]).toMatchObject({
      createdAt: Date.parse("2026-01-02T03:04:05Z") / 1000,
      totalResolves: 7,
      agentNames: [{ name: "a", enabled: true, createdAt: 1 }],
    });
    const [first, second] = tasks(sent);
    expect(first!.doc).toMatchObject({
      type: `${DM}did/list/0.2`,
      issuer: SUBJECT,
      recipient: SERVICE_DID,
      payload: { limit: 1000 },
      proof: {
        proofPurpose: "authentication",
        verificationMethod: expect.stringMatching(new RegExp(`^${didKey}#`)),
      },
    });
    expect(first!.bearer).toBe(`Bearer ${TOKEN}`);
    expect(second!.doc.payload).toEqual({ limit: 1000, cursor: "page-2" });
  });

  it("listDidPage asks for one page, filtered server-side, and hands back the cursor", async () => {
    const sent = installControlPlane((req) =>
      seal(req, {
        records: [
          {
            mnemonic: "alice",
            owner: SUBJECT,
            createdAt: "2026-01-02T03:04:05Z",
            updatedAt: "2026-01-02T03:04:05Z",
            versionCount: 1,
          },
        ],
        nextCursor: "next",
      }),
    );

    const page = await api.listDidPage({
      domain: "example.com",
      search: "ali",
      limit: 50,
      cursor: "prev",
    });

    expect(page.records.map((d) => d.mnemonic)).toEqual(["alice"]);
    expect(page.nextCursor).toBe("next");
    const [only] = tasks(sent);
    expect(tasks(sent)).toHaveLength(1);
    expect(only!.doc.payload).toEqual({
      domain: "example.com",
      limit: 50,
      cursor: "prev",
      ext: { "vnd.affinidi.webvh": { search: "ali" } },
    });
  });

  it("listDidPage sends no ext without a filter, and no cursor on the last page", async () => {
    const sent = installControlPlane((req) => seal(req, { records: [] }));
    const page = await api.listDidPage();
    expect(page).toEqual({ records: [] });
    expect(tasks(sent)[0]!.doc.payload).toEqual({ limit: 1000 });
  });

  it("getDomainStats reads one domain's totals with the webvh domain extension", async () => {
    const sent = installControlPlane((req) =>
      seal(req, { totalDids: 4, totalResolves: 10, totalUpdates: 2 }),
    );
    const stats = await api.getDomainStats("example.com");
    expect(stats).toMatchObject({ totalDids: 4, totalResolves: 10, totalUpdates: 2 });
    const [only] = tasks(sent);
    expect(only!.doc.type).toBe(`${DM}stats/get/0.1`);
    expect(only!.doc.payload).toEqual({
      ext: { "vnd.affinidi.webvh": { domain: "example.com" } },
    });
  });

  it("refuses an unsigned reply to a management call", async () => {
    installControlPlane((req) => {
      const reply = seal(req, { entries: [], truncated: false });
      delete reply.proof;
      return reply;
    });
    await expect(api.listAcl()).rejects.toThrow(/unsigned/);
  });

  it("refuses a reply signed by a key that is not the service's", async () => {
    installControlPlane((req) =>
      seal(req, { entries: [], truncated: false }, { issuer: "did:web:attacker.example" }),
    );
    await expect(api.listAcl()).rejects.toThrow(/not the service/);
  });

  it("getDid reads the record and summarises the log", async () => {
    const sent = installControlPlane((req) => {
      if (req.type === `${DM}did/info/0.1`) {
        return seal(req, {
          record: {
            mnemonic: "m",
            owner: SUBJECT,
            createdAt: "2026-01-01T00:00:00Z",
            updatedAt: "2026-01-01T00:00:00Z",
            versionCount: 2,
          },
        });
      }
      return seal(req, {
        mnemonic: "m",
        method: "webvh",
        entries: [
          { versionId: "1-a", state: {}, parameters: { method: "did:webvh:1.0", portable: true } },
          { versionId: "2-b", state: {}, parameters: { ttl: 300 } },
        ],
      });
    });

    const detail = await api.getDid("m");

    expect(detail.log).toMatchObject({
      logEntryCount: 2,
      latestVersionId: "2-b",
      portable: true,
      ttl: 300,
      method: "did:webvh:1.0",
    });
    // The entries come back too, so the detail page reads `did/log` once.
    expect(detail.entries.map((e) => e.versionId)).toEqual(["1-a", "2-b"]);
    expect(tasks(sent).filter((s) => s.doc.type === `${DM}did/log/0.1`)).toHaveLength(1);
  });

  it("marks a refused proof on a session-signed call as the session failing", async () => {
    installControlPlane(() => rejection("proofInvalid"));
    const err = await api.listAcl().catch((e: unknown) => e);
    expect(err).toMatchObject({ sessionProof: true });
  });

  it("getDid does not ask a reserved slot for its log", async () => {
    // A "Pending upload" slot has no log; asking would only earn a 422
    // `notFound` in the browser's console.
    const sent = installControlPlane((req) =>
      req.type === `${DM}did/info/0.1`
        ? seal(req, {
            record: {
              mnemonic: "m",
              owner: SUBJECT,
              createdAt: "2026-01-01T00:00:00Z",
              updatedAt: "2026-01-01T00:00:00Z",
              versionCount: 0,
            },
          })
        : rejection("notFound"),
    );
    await expect(api.getDid("m")).resolves.toMatchObject({ mnemonic: "m", log: null });
    expect(tasks(sent).map((s) => s.doc.type)).toEqual([`${DM}did/info/0.1`]);
  });

  it("getDid answers a log gone since the record was read with log: null", async () => {
    installControlPlane((req) =>
      req.type === `${DM}did/info/0.1`
        ? seal(req, {
            record: {
              mnemonic: "m",
              owner: SUBJECT,
              createdAt: "2026-01-01T00:00:00Z",
              updatedAt: "2026-01-01T00:00:00Z",
              versionCount: 1,
            },
          })
        : rejection("notFound"),
    );
    await expect(api.getDid("m")).resolves.toMatchObject({ mnemonic: "m", log: null });
  });

  it("reports an owner's change-owner as an offer, and accepts one by naming the caller", async () => {
    const record = (owner: string) => ({
      mnemonic: "m",
      owner,
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
      versionCount: 1,
    });
    const HEIR = "did:webvh:QmHeir:example.com:heir";
    const sent = installControlPlane((req) =>
      req.payload.newOwner === HEIR
        ? seal(req, {
            record: record(SUBJECT),
            ext: {
              "vnd.affinidi.webvh": {
                ownerTransfer: {
                  status: "offered",
                  newOwner: HEIR,
                  expiresAt: "2026-01-04T00:00:00Z",
                },
              },
            },
          })
        : seal(req, { record: record(SUBJECT) }),
    );

    const offered = await api.changeOwner("m", HEIR);
    expect(offered.record.owner).toBe(SUBJECT);
    expect(offered.offer).toEqual({ newOwner: HEIR, expiresAt: "2026-01-04T00:00:00Z" });

    const accepted = await api.acceptDidTransfer("m", SUBJECT);
    expect(accepted.owner).toBe(SUBJECT);
    const [, accept] = tasks(sent);
    expect(accept!.doc).toMatchObject({
      type: `${DM}did/change-owner/0.1`,
      issuer: SUBJECT,
      payload: { mnemonic: "m", newOwner: SUBJECT },
    });
  });

  it("rolls back exactly the last entry", async () => {
    const sent = installControlPlane((req) =>
      seal(req, {
        record: {
          mnemonic: "m",
          owner: SUBJECT,
          createdAt: "2026-01-01T00:00:00Z",
          updatedAt: "2026-01-01T00:00:00Z",
          versionCount: 2,
        },
        removedVersions: 1,
      }),
    );
    await api.rollbackDid("m", 3);
    expect(tasks(sent)[0]!.doc.payload).toEqual({ mnemonic: "m", targetVersion: 2 });
    await expect(api.rollbackDid("m", 1)).rejects.toThrow(/first log entry/);
  });

  it("maps a timeseries range onto the spec's names and back to epoch points", async () => {
    const sent = installControlPlane((req) =>
      seal(req, {
        range: "lastWeek",
        bucketSeconds: 3600,
        points: [{ startsAt: "2026-01-01T00:00:00Z", resolves: 3, updates: 1 }],
      }),
    );
    const points = await api.getServerTimeseries("7d", "example.com");
    expect(tasks(sent)[0]!.doc.payload).toEqual({ range: "lastWeek", domain: "example.com" });
    expect(points).toEqual([
      {
        timestamp: Date.parse("2026-01-01T00:00:00Z") / 1000,
        resolves: 3,
        updates: 1,
        seconds: 3600,
      },
    ]);
  });

  it("lists invites by inviteId and never expects a token back", async () => {
    installControlPlane((req) =>
      seal(req, {
        invites: [
          {
            inviteId: "inv-1",
            subject: "did:web:new.example",
            purpose: "session",
            role: "owner",
            createdAt: "2026-01-01T00:00:00Z",
            expiresAt: "2026-01-02T00:00:00Z",
            expired: false,
          },
        ],
      }),
    );
    const { invites } = await api.listInvites();
    expect(invites).toEqual([
      {
        inviteId: "inv-1",
        did: "did:web:new.example",
        purpose: "session",
        role: "owner",
        createdAt: Date.parse("2026-01-01T00:00:00Z") / 1000,
        expiresAt: Date.parse("2026-01-02T00:00:00Z") / 1000,
        expired: false,
      },
    ]);
  });

  it("updates an invite with only the members given", async () => {
    const invite = {
      inviteId: "inv-1",
      subject: "did:web:new.example",
      purpose: "session",
      role: "owner",
      createdAt: "2026-01-01T00:00:00Z",
      expiresAt: "2026-01-02T00:00:00Z",
      expired: false,
    };
    const sent = installControlPlane((req) => seal(req, { invite }));
    await api.updateInvite("inv-1", { role: undefined, extendBy: 60 });
    const [task] = tasks(sent);
    expect(task!.doc.payload).toEqual({ inviteId: "inv-1", extendBy: 60 });
  });

  it("a passkey session purges a domain without stepping up", async () => {
    const sent = installControlPlane((req) =>
      seal(req, { name: "old.example", purgedAt: "2026-01-01T00:00:00Z" }),
    );
    await api.deleteDomain("old.example", { purgeServers: true });
    expect(tasks(sent).map((s) => s.doc.payload)).toEqual([
      { name: "old.example", purgeServers: true },
    ]);
  });

  it("does not sign with a new key when the session key is gone", async () => {
    // A key the control plane never bound to this session would only be
    // refused; the user has to sign in again.
    const sessionKey = await import("../session-key");
    vi.spyOn(sessionKey, "hasSessionKeypair").mockReturnValue(false);
    vi.spyOn(sessionKey, "restoreSessionKeypair").mockResolvedValue();
    vi.stubGlobal("window", { dispatchEvent: vi.fn() });
    installControlPlane(() => undefined);
    await expect(api.listAcl()).rejects.toThrow(/sign in again/);
  });
});

// ---------------------------------------------------------------------------

describe("looksLikeAgentName / splitAgentName", () => {
  it.each([
    ["did:web:example.com", false],
    ["did:webvh:QmAdmin:example.com:admin", false],
    ["example.com/@alice", true],
    ["https://example.com/@alice", true],
  ])("looksLikeAgentName(%j) is %j", (input, expected) => {
    expect(looksLikeAgentName(input)).toBe(expected);
  });

  it("splits a bare domain/@name", () => {
    expect(splitAgentName("example.com/@alice")).toEqual({
      domain: "example.com",
      name: "alice",
    });
  });

  it("lower-cases the domain but keeps the local name's case", () => {
    expect(splitAgentName("https://Example.COM/@Alice")).toEqual({
      domain: "example.com",
      name: "Alice",
    });
  });

  it("drops a trailing slash", () => {
    expect(splitAgentName("example.com/@alice/")).toEqual({
      domain: "example.com",
      name: "alice",
    });
  });

  it("ignores a trailing context path segment — the DID identity is the local name alone", () => {
    expect(splitAgentName("firstperson.network/@drummond/h2hsummit")).toEqual({
      domain: "firstperson.network",
      name: "drummond",
    });
  });

  it("refuses the community name (empty local part) — no ACL role binds to a community", () => {
    expect(splitAgentName("example.com/@")).toBeNull();
  });

  it("refuses a community name followed by a path", () => {
    expect(splitAgentName("example.com/@/oops")).toBeNull();
  });

  it("refuses a marker with no domain in front of it", () => {
    expect(splitAgentName("/@alice")).toBeNull();
  });
});

// ---------------------------------------------------------------------------

describe("resolveAclSubject / createAcl (agent names)", () => {
  beforeEach(async () => {
    stubStorage({ webvh_token: TOKEN, webvh_auth_method: "passkey" });
    await generateSessionKeypair();
  });

  /** A `did/list` record serving `name` (enabled) on `domain`. */
  const record = (didId: string, domain: string, name: string) => ({
    mnemonic: didId.split(":").pop(),
    owner: SUBJECT,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    versionCount: 1,
    didId,
    didUrl: `https://${domain}/did.jsonl`,
    disabled: false,
    totalResolves: 0,
    domain,
    ext: {
      "vnd.affinidi.webvh": { agentNames: [{ name, enabled: true, createdAt: 1 }] },
    },
  });

  it("sends a DID straight through, unresolved — no did/list or agent-name/resolve call", async () => {
    const sent = installControlPlane((req) =>
      req.type === `${TT}acl/grant/0.2`
        ? seal(req, {
            entry: {
              subject: "did:web:alice.example",
              role: "admin",
              act: { scope: "all" },
              keys: { scope: "none" },
              capabilities: { scope: "ceiling" },
            },
          })
        : undefined,
    );

    await api.createAcl("did:web:alice.example", "admin");

    const sentTasks = tasks(sent);
    expect(sentTasks).toHaveLength(1);
    expect(sentTasks[0]!.doc).toMatchObject({
      type: `${TT}acl/grant/0.2`,
      // AclEntry 0.2 states every authority member; nothing is implied.
      payload: {
        entry: {
          subject: "did:web:alice.example",
          act: { scope: "all" },
          keys: { scope: "none" },
          capabilities: { scope: "ceiling" },
        },
      },
    });
  });

  it("resolves an agent name to the DID that currently serves it before granting", async () => {
    const alice = "did:webvh:QmAlice:example.com:alice";
    const sent = installControlPlane((req) => {
      if (req.type === `${DM}did/list/0.2`) {
        return seal(req, { records: [record(alice, "example.com", "alice")] });
      }
      if (req.type === `${DM}agent-name/resolve/0.1`) {
        return seal(req, { entries: [{ did: alice, names: ["example.com/@alice"] }] });
      }
      if (req.type === `${TT}acl/grant/0.2`) {
        return seal(req, {
          entry: {
            subject: alice,
            role: "owner",
            act: { scope: "all" },
            keys: { scope: "none" },
            capabilities: { scope: "ceiling" },
          },
        });
      }
      return undefined;
    });

    await api.createAcl("example.com/@alice", "owner", { domains: { kind: "all" } });

    const grant = tasks(sent).find((s) => s.doc.type === `${TT}acl/grant/0.2`);
    expect(grant!.doc.payload.entry.subject).toBe(alice);
    // One did/list request, answered from the name index — not a full listing.
    const lists = tasks(sent).filter((s) => s.doc.type === `${DM}did/list/0.2`);
    expect(lists).toHaveLength(1);
    expect(lists[0]!.doc.payload).toEqual({
      domain: "example.com",
      limit: 1,
      ext: { "vnd.affinidi.webvh": { agentName: "alice" } },
    });
  });

  it("refuses an agent name no hosted DID currently serves — no acl/grant is sent", async () => {
    const sent = installControlPlane((req) =>
      req.type === `${DM}did/list/0.2` ? seal(req, { records: [] }) : undefined,
    );

    await expect(api.createAcl("example.com/@ghost", "owner")).rejects.toThrow(
      /does not resolve to a DID hosted here/,
    );
    expect(tasks(sent).some((s) => s.doc.type === `${TT}acl/grant/0.2`)).toBe(false);
  });

  it("refuses a candidate whose binding agent-name/resolve does not confirm as still served", async () => {
    // did/list's local index has a match, but the DID is no longer served
    // (disabled, or the document dropped it) by the time agent-name/resolve —
    // the authoritative check — is asked.
    const alice = "did:webvh:QmAlice:example.com:alice";
    const sent = installControlPlane((req) => {
      if (req.type === `${DM}did/list/0.2`) {
        return seal(req, { records: [record(alice, "example.com", "alice")] });
      }
      if (req.type === `${DM}agent-name/resolve/0.1`) {
        return seal(req, { entries: [] });
      }
      return undefined;
    });

    await expect(api.createAcl("example.com/@alice", "owner")).rejects.toThrow(
      /does not resolve to a DID hosted here/,
    );
    expect(tasks(sent).some((s) => s.doc.type === `${TT}acl/grant/0.2`)).toBe(false);
  });

  it("refuses a malformed agent-name-like input without calling the control plane", async () => {
    const sent = installControlPlane(() => undefined);

    await expect(api.createAcl("example.com/@/oops", "owner")).rejects.toThrow(
      /not a valid agent name/,
    );
    expect(tasks(sent)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------

describe("updateAcl (AclEntry 0.2: a grant never narrows)", () => {
  const BOB = "did:web:bob.example";
  const owner = (act: unknown, defaultDomain?: string) => ({
    subject: BOB,
    role: "owner",
    act,
    keys: { scope: "none" },
    capabilities: { scope: "ceiling" },
    ...(defaultDomain ? { ext: { "vnd.affinidi.webvh": { defaultDomain } } } : {}),
  });

  it("drops a domain with an acl/revoke act narrowing, then grants the rest", async () => {
    const held = owner({ scope: "contexts", contexts: ["a.example", "b.example"] }, "b.example");
    const sent = installControlPlane((req) => {
      if (req.type === `${TT}acl/show/0.2`) return seal(req, { entry: held });
      if (req.type === `${TT}acl/revoke/0.2`) {
        return seal(req, { entry: owner({ scope: "contexts", contexts: ["a.example"] }) });
      }
      if (req.type === `${TT}acl/grant/0.2`) return seal(req, { entry: req.payload.entry });
      return undefined;
    });

    const entry = await api.updateAcl(BOB, {
      domains: {
        kind: "allowed_with_default",
        domains: ["a.example", "c.example"],
        default: "c.example",
      },
    });

    const [, revoke, grant] = tasks(sent);
    expect(revoke!.doc).toMatchObject({
      type: `${TT}acl/revoke/0.2`,
      payload: {
        subject: BOB,
        revocation: { kind: "act", act: { scope: "contexts", contexts: ["a.example"] } },
      },
    });
    expect(grant!.doc.payload.entry).toEqual({
      subject: BOB,
      role: "owner",
      act: { scope: "contexts", contexts: ["a.example", "c.example"] },
      keys: { scope: "none" },
      capabilities: { scope: "ceiling" },
      ext: { "vnd.affinidi.webvh": { defaultDomain: "c.example" } },
    });
    expect(entry.domains).toEqual({
      kind: "allowed_with_default",
      domains: ["a.example", "c.example"],
      default: "c.example",
    });
  });

  it("widens with a grant alone — no revoke", async () => {
    const sent = installControlPlane((req) => {
      if (req.type === `${TT}acl/show/0.2`) {
        return seal(req, { entry: owner({ scope: "contexts", contexts: ["a.example"] }) });
      }
      if (req.type === `${TT}acl/grant/0.2`) return seal(req, { entry: req.payload.entry });
      return undefined;
    });

    await api.updateAcl(BOB, { domains: { kind: "all" } });

    expect(tasks(sent).map((s) => s.doc.type)).toEqual([`${TT}acl/show/0.2`, `${TT}acl/grant/0.2`]);
    expect(tasks(sent)[1]!.doc.payload.entry.act).toEqual({ scope: "all" });
  });

  describe("diffed against the loaded entry", () => {
    const loaded = {
      did: BOB,
      role: "owner" as const,
      label: "Bob",
      created_at: 0,
      max_total_size: null,
      max_did_count: 5,
      domains: { kind: "allowed" as const, domains: ["a.example"] },
    };

    it("sends nothing when nothing changed", async () => {
      const sent = installControlPlane(() => undefined);
      const entry = await api.updateAcl(
        BOB,
        { role: "owner", label: "Bob", maxDidCount: 5, domains: loaded.domains },
        loaded,
      );
      expect(tasks(sent)).toHaveLength(0);
      expect(entry).toBe(loaded);
    });

    it("sends one grant for a label edit, with no show first", async () => {
      const sent = installControlPlane((req) =>
        req.type === `${TT}acl/grant/0.2` ? seal(req, { entry: req.payload.entry }) : undefined,
      );
      const entry = await api.updateAcl(BOB, { role: "owner", label: "Robert" }, loaded);
      expect(tasks(sent).map((s) => s.doc.type)).toEqual([`${TT}acl/grant/0.2`]);
      expect(tasks(sent)[0]!.doc.payload.entry).toMatchObject({
        label: "Robert",
        act: { scope: "contexts", contexts: ["a.example"] },
        ext: { "vnd.affinidi.webvh": { quota: { maxDidCount: 5 } } },
      });
      expect(entry.label).toBe("Robert");
    });

    it("sends only change-role for a role change", async () => {
      const sent = installControlPlane((req) =>
        req.type === `${TT}acl/change-role/0.2`
          ? seal(req, {
              entry: {
                ...owner({ scope: "contexts", contexts: ["a.example"] }),
                role: "metricsReader",
                label: "Bob",
                ext: { "vnd.affinidi.webvh": { quota: { maxDidCount: 5 } } },
              },
            })
          : undefined,
      );
      await api.updateAcl(BOB, { role: "metricsReader", label: "Bob", maxDidCount: 5 }, loaded);
      expect(tasks(sent).map((s) => s.doc.type)).toEqual([`${TT}acl/change-role/0.2`]);
      expect(tasks(sent)[0]!.doc.payload).toEqual({
        subject: BOB,
        fromRole: "owner",
        toRole: "metricsReader",
      });
    });

    it("names the half-applied state when the grant after a role change fails", async () => {
      installControlPlane((req) => {
        if (req.type === `${TT}acl/change-role/0.2`) {
          return seal(req, {
            entry: {
              ...owner({ scope: "contexts", contexts: ["a.example"] }),
              role: "metricsReader",
            },
          });
        }
        if (req.type === `${TT}acl/grant/0.2`) return rejection("taskFailed");
        return undefined;
      });
      await expect(
        api.updateAcl(BOB, { role: "metricsReader", label: "New" }, loaded),
      ).rejects.toThrow(/after the role change was applied/);
    });
  });

  it("removes an entry with revocation kind entry", async () => {
    const sent = installControlPlane((req) =>
      req.type === `${TT}acl/revoke/0.2` ? seal(req, { entry: null }) : undefined,
    );
    await api.deleteAcl(BOB);
    expect(tasks(sent)[0]!.doc.payload).toEqual({ subject: BOB, revocation: { kind: "entry" } });
  });
});

// ---------------------------------------------------------------------------

describe("step-up (wallet session)", () => {
  const START = `${TT}auth/step-up/start/0.2`;
  const APPROVE_REQUEST = `${TT}auth/step-up/approve-request/0.5`;
  const APPROVE_RESPONSE = `${TT}auth/step-up/approve-response/0.7`;
  const REFRESH = `${TT}auth/refresh/0.2`;
  const CHALLENGE = "c".repeat(64);
  const ELEVATED = tokenFor(SUBJECT, { session_id: "sess-1", acr: "aal2" });

  /** The control plane's signed approve-request for `sess-1`. */
  const approveRequest = (over: Doc = {}): Doc => ({
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: APPROVE_REQUEST,
    issuer: SERVICE_DID,
    recipient: SUBJECT,
    issuedAt: new Date().toISOString(),
    payload: {
      subject: SUBJECT,
      sessionId: "sess-1",
      challenge: CHALLENGE,
      reason: "Elevate this session to aal2",
      targetAcr: "aal2",
      accepts: ["didSigned"],
    },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${SERVICE_DID}#key-0`,
      proofPurpose: "authentication",
      proofValue: "zService",
    },
    ...over,
  });

  /** The wallet's signed decision over `request`. */
  const approveResponse = (request: Doc, payload: Doc = {}): Doc => ({
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: APPROVE_RESPONSE,
    issuer: SUBJECT,
    recipient: SERVICE_DID,
    issuedAt: new Date().toISOString(),
    payload: {
      subject: request.payload.subject,
      sessionId: request.payload.sessionId,
      challenge: request.payload.challenge,
      decision: "approved",
      ...payload,
    },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${SUBJECT}#key-1`,
      proofPurpose: "assertionMethod",
      proofValue: "zWallet",
    },
  });

  function stubWallet<M>(approveSessionStepUp: M): M {
    vi.stubGlobal("window", {
      location: { origin: "https://console.example.com" },
      dispatchEvent: vi.fn(),
      vtaWallet: {
        signTrustTask: vi.fn(),
        approveSessionStepUp,
      },
    });
    return approveSessionStepUp;
  }

  /** A control plane that refuses the first `operation` with `refusal`,
   *  runs the step-up, and answers the retried operation with `done`. */
  function controlPlane(
    operation: string,
    refusal: Doc,
    done: (req: Doc) => Doc,
    over: { request?: Doc; ack?: Doc } = {},
  ) {
    let attempts = 0;
    return installControlPlane((req) => {
      switch (req.type) {
        case operation:
          return ++attempts === 1 ? refusal : done(req);
        case START:
          return seal(req, { approveRequest: over.request ?? approveRequest() });
        case APPROVE_RESPONSE:
          return seal(
            req,
            over.ack ?? {
              status: "elevated",
              session: {
                id: "sess-1",
                subject: SUBJECT,
                issuedAt: "2026-01-01T00:00:00Z",
                expiresAt: "2026-01-01T01:00:00Z",
                acr: "aal2",
              },
            },
          );
        case REFRESH:
          return seal(req, {
            tokens: {
              accessToken: ELEVATED,
              refreshToken: "refresh-2",
              tokenType: "Bearer",
              expiresIn: 900,
            },
          });
        default:
          return undefined;
      }
    });
  }

  const PURGE = `${DM}domain/purge/0.1`;
  const purged = (req: Doc) => seal(req, { name: "old.example", purgedAt: "2026-01-01T00:00:00Z" });

  it("opens the step-up with the session key, hands the wallet only the approve-request, and renews here", async () => {
    const store = stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    const { didKey } = await generateSessionKeypair();
    let decision: Doc | undefined;
    const approve = stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => {
        decision = approveResponse(request);
        return { approveResponse: decision };
      }),
    );
    const sent = controlPlane(PURGE, rejection("stepUpRequired"), purged);

    await api.deleteDomain("old.example");

    expect(tasks(sent).map((s) => s.doc.type)).toEqual([
      PURGE,
      START,
      APPROVE_RESPONSE,
      REFRESH,
      PURGE,
    ]);
    const [, start, answer, refresh, retried] = tasks(sent);

    // 1. The session key opens the step-up for its own session.
    expect(start!.doc.payload).toEqual({ sessionId: "sess-1" });
    expect(start!.doc.issuer).toBe(SUBJECT);
    expect(start!.doc.proof.verificationMethod).toBe(
      `${didKey}#${didKey.slice("did:key:".length)}`,
    );
    expect(start!.bearer).toBe(`Bearer ${TOKEN}`);

    // 2. The wallet gets the service's signed approve-request and nothing
    //    else: no access token, no refresh token, no session id of its own.
    expect(approve).toHaveBeenCalledTimes(1);
    const params = approve.mock.calls[0]![0] as Record<string, unknown>;
    expect(Object.keys(params).sort()).toEqual(["approveRequest", "rpDid"]);
    expect(params.rpDid).toBe(SERVICE_DID);
    expect((params.approveRequest as Doc).type).toBe(APPROVE_REQUEST);
    const handed = JSON.stringify(params);
    expect(handed).not.toContain(TOKEN);
    expect(handed).not.toContain("refresh-1");

    // 3. The wallet's decision is sent exactly as it signed it.
    expect(answer!.doc).toEqual(decision);

    // 4. The console renews with its own session key and refresh token.
    expect(refresh!.doc.issuer).toBe(didKey);
    expect(refresh!.doc.payload).toEqual({ refreshToken: "refresh-1" });
    expect(refresh!.doc.proof.verificationMethod).toBe(
      `${didKey}#${didKey.slice("did:key:".length)}`,
    );
    expect(refresh!.bearer).toBeUndefined();

    expect(store.get("webvh_token")).toBe(ELEVATED);
    expect(store.get("webvh_refresh_token")).toBe("refresh-2");
    // The retried purge carries the stepped-up session.
    expect(retried!.bearer).toBe(`Bearer ${ELEVATED}`);
  });

  it("steps up when an invite is refused as step_up_required, then issues it", async () => {
    stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    const approve = stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => ({
        approveResponse: approveResponse(request),
      })),
    );
    const INVITE = `${TT}auth/passkey/enroll/invite/0.3`;
    const sent = controlPlane(
      INVITE,
      {
        ...rejection("permissionDenied"),
        payload: { code: "permissionDenied", message: "step_up_required", retryable: false },
      },
      (req) =>
        seal(req, {
          invite: { token: "t", url: "https://control.example/enroll#token=t" },
          subject: "did:example:new",
          purpose: "session",
          expiresAt: "2026-01-01T00:00:00Z",
          claimCode: "ABCD-EFGH-IJKL",
        }),
    );

    const issued = await api.createInvite("did:example:new", "owner");

    expect(approve).toHaveBeenCalledTimes(1);
    expect(issued.claimCode).toBe("ABCD-EFGH-IJKL");
    const all = tasks(sent);
    expect(all.map((s) => s.doc.type)).toEqual([INVITE, START, APPROVE_RESPONSE, REFRESH, INVITE]);
    expect(all[4]!.bearer).toBe(`Bearer ${ELEVATED}`);
  });

  it("steps up when a DID delete is refused as step_up_required, then deletes it", async () => {
    stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    const approve = stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => ({
        approveResponse: approveResponse(request),
      })),
    );
    const DELETE = `${DM}did/delete/0.1`;
    const sent = controlPlane(
      DELETE,
      {
        ...rejection("permissionDenied"),
        payload: { code: "permissionDenied", message: "step_up_required", retryable: false },
      },
      (req) =>
        seal(req, {
          record: {
            mnemonic: "alpha",
            owner: SUBJECT,
            createdAt: "2026-01-01T00:00:00Z",
            updatedAt: "2026-01-01T00:00:00Z",
            versionCount: 1,
            contentSize: 0,
          },
        }),
    );

    await api.deleteDid("alpha");

    expect(approve).toHaveBeenCalledTimes(1);
    const all = tasks(sent);
    expect(all.map((s) => s.doc.type)).toEqual([DELETE, START, APPROVE_RESPONSE, REFRESH, DELETE]);
    expect(all[4]!.doc.payload).toEqual({ mnemonic: "alpha" });
    expect(all[4]!.bearer).toBe(`Bearer ${ELEVATED}`);
  });

  it("steps up when granting an administrator is refused as step_up_required", async () => {
    stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    const approve = stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => ({
        approveResponse: approveResponse(request),
      })),
    );
    const GRANT = `${TT}acl/grant/0.2`;
    const sent = controlPlane(
      GRANT,
      {
        ...rejection("permissionDenied"),
        payload: { code: "permissionDenied", message: "step_up_required", retryable: false },
      },
      (req) => seal(req, { entry: req.payload.entry }),
    );

    const entry = await api.createAcl("did:example:new-admin", "admin");

    expect(approve).toHaveBeenCalledTimes(1);
    expect(entry.role).toBe("admin");
    const all = tasks(sent);
    expect(all.map((s) => s.doc.type)).toEqual([GRANT, START, APPROVE_RESPONSE, REFRESH, GRANT]);
    expect(all[4]!.bearer).toBe(`Bearer ${ELEVATED}`);
  });

  it("sends nothing on when the wallet answers a different challenge", async () => {
    const store = stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => ({
        approveResponse: approveResponse(request, { challenge: "d".repeat(64) }),
      })),
    );
    const sent = controlPlane(PURGE, rejection("stepUpRequired"), purged);

    await expect(api.deleteDomain("old.example")).rejects.toThrow(/did not answer this step-up/);
    expect(tasks(sent).map((s) => s.doc.type)).toEqual([PURGE, START]);
    expect(store.get("webvh_token")).toBe(TOKEN);
  });

  it("sends nothing on when the wallet declines", async () => {
    stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    stubWallet(vi.fn().mockRejectedValue(new Error("step-up denied by user")));
    const sent = controlPlane(PURGE, rejection("stepUpRequired"), purged);

    await expect(api.deleteDomain("old.example")).rejects.toThrow(/denied/);
    expect(tasks(sent).map((s) => s.doc.type)).toEqual([PURGE, START]);
  });

  it("does not hand the wallet an approve-request for another session", async () => {
    stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    const approve = stubWallet(vi.fn());
    const other = approveRequest();
    other.payload.sessionId = "sess-2";
    controlPlane(PURGE, rejection("stepUpRequired"), purged, { request: other });

    await expect(api.deleteDomain("old.example")).rejects.toThrow(/no request for this session/);
    expect(approve).not.toHaveBeenCalled();
  });

  it("does not renew when the control plane does not raise the session", async () => {
    const store = stubStorage({
      webvh_token: TOKEN,
      webvh_refresh_token: "refresh-1",
      webvh_auth_method: "wallet",
    });
    await generateSessionKeypair();
    stubWallet(
      vi.fn(async ({ approveRequest: request }: { approveRequest: Doc }) => ({
        approveResponse: approveResponse(request),
      })),
    );
    const sent = controlPlane(PURGE, rejection("stepUpRequired"), purged, {
      ack: { status: "rejected", reason: "no" },
    });

    await expect(api.deleteDomain("old.example")).rejects.toThrow(/did not raise the session/);
    expect(tasks(sent).map((s) => s.doc.type)).toEqual([PURGE, START, APPROVE_RESPONSE]);
    expect(store.get("webvh_refresh_token")).toBe("refresh-1");
  });

  it("does not step up for any other permissionDenied", async () => {
    stubStorage({ webvh_token: TOKEN, webvh_refresh_token: "r", webvh_auth_method: "wallet" });
    await generateSessionKeypair();
    const approve = stubWallet(vi.fn());
    installControlPlane(() => rejection("permissionDenied"));
    await expect(api.createInvite("did:example:new", "owner")).rejects.toThrow();
    expect(approve).not.toHaveBeenCalled();
  });

  it("never hands tokens to a wallet that only offers the older token-carrying step-up", async () => {
    stubStorage({ webvh_token: TOKEN, webvh_refresh_token: "r", webvh_auth_method: "wallet" });
    await generateSessionKeypair();
    const stepUpVta = vi.fn();
    vi.stubGlobal("window", {
      location: { origin: "https://console.example.com" },
      dispatchEvent: vi.fn(),
      vtaWallet: { signTrustTask: vi.fn(), stepUpVta },
    });
    const sent = installControlPlane(() => rejection("stepUpRequired"));
    await expect(api.deleteDomain("old.example")).rejects.toThrow(/stepped-up sign-in/);
    expect(stepUpVta).not.toHaveBeenCalled();
    expect(tasks(sent)).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------

describe("management calls (wallet session)", () => {
  function stubWallet() {
    const signTrustTask = vi.fn(async ({ envelope }: { envelope: Doc }) => ({
      signedEnvelope: {
        ...envelope,
        proof: {
          type: "DataIntegrityProof",
          cryptosuite: "eddsa-jcs-2022",
          verificationMethod: `${SUBJECT}#key-1`,
          proofPurpose: "authentication",
          proofValue: "zWallet",
        },
      },
      holderDid: SUBJECT,
    }));
    vi.stubGlobal("window", { dispatchEvent: vi.fn(), vtaWallet: { signTrustTask } });
    return signTrustTask;
  }

  it("signs with the session key the wallet login bound, without asking the wallet", async () => {
    stubStorage({ webvh_token: TOKEN, webvh_auth_method: "wallet" });
    const { didKey } = await generateSessionKeypair();
    const signTrustTask = stubWallet();
    const sent = installControlPlane((req) => seal(req, { entries: [], truncated: false }));

    await api.listAcl();

    expect(signTrustTask).not.toHaveBeenCalled();
    const { doc, bearer } = tasks(sent)[0]!;
    expect(doc).toMatchObject({
      issuer: SUBJECT,
      proof: {
        proofPurpose: "authentication",
        verificationMethod: `${didKey}#${didKey.slice("did:key:".length)}`,
      },
    });
    expect(bearer).toBe(`Bearer ${TOKEN}`);
  });

  it("signs out by revoking the session with the session key, then forgets it", async () => {
    const store = stubStorage({ webvh_token: TOKEN, webvh_auth_method: "wallet" });
    const { didKey } = await generateSessionKeypair();
    const signTrustTask = stubWallet();
    const sent = installControlPlane((req) => seal(req, { revokedCount: 1 }));

    await api.logout();

    expect(signTrustTask).not.toHaveBeenCalled();
    const { doc, bearer } = tasks(sent)[0]!;
    expect(doc).toMatchObject({
      type: "https://trusttasks.org/spec/auth/revoke-session/0.2",
      payload: { sessionId: "sess-1", reason: "logout" },
      proof: { verificationMethod: expect.stringMatching(new RegExp(`^${didKey}#`)) },
    });
    expect(bearer).toBe(`Bearer ${TOKEN}`);
    expect(store.get("webvh_token")).toBeUndefined();
    const sessionKey = await import("../session-key");
    expect(sessionKey.hasSessionKeypair()).toBe(false);
  });

  it("still signs out locally when the revoke fails", async () => {
    const store = stubStorage({ webvh_token: TOKEN, webvh_auth_method: "wallet" });
    await generateSessionKeypair();
    stubWallet();
    installControlPlane(() => rejection("internalError"));

    await api.logout();

    expect(store.get("webvh_token")).toBeUndefined();
  });

  it("leaves a session that replaced this one during the revoke alone", async () => {
    const store = stubStorage({ webvh_token: TOKEN, webvh_auth_method: "wallet" });
    await generateSessionKeypair();
    stubWallet();
    installControlPlane((req) => {
      // A new sign-in lands while the revoke is in flight.
      store.set("webvh_token", "newer-token");
      return seal(req, { revokedCount: 1 });
    });

    await api.logout();

    expect(store.get("webvh_token")).toBe("newer-token");
  });

  it("ends the session, and never asks the wallet, when the session key is gone", async () => {
    // Falling back to the wallet's `signTrustTask` would prompt for every
    // call — one approval window per request — and switch what each request
    // rests on without saying so. Signing in again is the honest signal.
    const store = stubStorage({ webvh_token: TOKEN, webvh_auth_method: "wallet" });
    const sessionKey = await import("../session-key");
    sessionKey.clearSessionKeypair();
    vi.spyOn(sessionKey, "restoreSessionKeypair").mockResolvedValue();
    const signTrustTask = stubWallet();
    const sent = installControlPlane(() => undefined);

    await expect(api.listAcl()).rejects.toThrow(/sign in again/);

    expect(signTrustTask).not.toHaveBeenCalled();
    expect(tasks(sent)).toHaveLength(0);
    expect(store.get("webvh_token")).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------

describe("passkey login", () => {
  beforeEach(() => {
    stubStorage({});
  });

  it("opens the ceremony anonymously and unsigned", async () => {
    const sent = installControlPlane((req) =>
      seal(req, { authId: "auth-1", options: { challenge: "Y2hhbGxlbmdl" } }),
    );
    const start = await api.passkeyLoginStart();
    expect(start).toEqual({ authId: "auth-1", options: { challenge: "Y2hhbGxlbmdl" } });
    const { doc, bearer } = tasks(sent)[0]!;
    expect(doc).toMatchObject({ payload: { purpose: "login" }, recipient: SERVICE_DID });
    expect(doc.proof).toBeUndefined();
    expect(doc.issuer).toBeUndefined();
    expect(bearer).toBeUndefined();
  });

  it("names a subject when one is given, so its credentials are listed", async () => {
    const sent = installControlPlane((req) =>
      seal(req, { authId: "auth-2", options: { challenge: "Y2hhbGxlbmdl" } }),
    );
    await api.passkeyLoginStart("did:example:dana");
    expect(tasks(sent)[0]!.doc.payload).toEqual({
      purpose: "login",
      subject: "did:example:dana",
    });
  });

  it("finishes signed by a fresh session did:key as its own issuer, with no bearer", async () => {
    stubStorage({ webvh_token: tokenFor("did:web:previous.example") });
    const sent = installControlPlane((req) =>
      seal(req, {
        purpose: "login",
        session: {
          id: "s",
          subject: SUBJECT,
          issuedAt: "2026-01-01T00:00:00Z",
          expiresAt: "2026-01-02T00:00:00Z",
        },
        tokens: { accessToken: "a", refreshToken: "r", tokenType: "Bearer", expiresIn: 900 },
      }),
    );
    const credential = {
      id: "cred",
      rawId: "cred",
      type: "public-key" as const,
      response: { clientDataJSON: "c", authenticatorData: "a", signature: "s" },
    };

    const tokens = await api.passkeyLoginFinish("auth-1", credential);

    expect(tokens).toEqual({ accessToken: "a", refreshToken: "r" });
    const { doc, bearer } = tasks(sent)[0]!;
    expect(bearer).toBeUndefined();
    expect(doc.issuer).toMatch(/^did:key:z6Mk/);
    expect(doc.proof.verificationMethod).toBe(
      `${doc.issuer}#${String(doc.issuer).slice("did:key:".length)}`,
    );
  });

  it("refuses a login reply addressed to another key", async () => {
    installControlPlane((req) =>
      seal(
        req,
        {
          purpose: "login",
          session: { id: "s", subject: SUBJECT, issuedAt: "x", expiresAt: "y" },
          tokens: { accessToken: "a", tokenType: "Bearer", expiresIn: 900 },
        },
        { recipient: "did:key:z6MkSomeoneElse" },
      ),
    );
    await expect(
      api.passkeyLoginFinish("auth-1", {
        id: "c",
        rawId: "c",
        type: "public-key",
        response: { clientDataJSON: "c", authenticatorData: "a", signature: "s" },
      }),
    ).rejects.toThrow(/addressed to/);
  });
});

// ---------------------------------------------------------------------------

describe("wire projections", () => {
  it("reads webvh parameters cumulatively across the log", () => {
    const meta = logMetadataFromEntries([
      {
        versionId: "1",
        versionTime: "t1",
        state: {},
        parameters: {
          method: "did:webvh:1.0",
          nextKeyHashes: ["h"],
          witness: { threshold: 2, witnesses: [{ id: "w1" }, { id: "w2" }, { id: "w3" }] },
          watchers: ["https://w.example"],
        },
      },
      { versionId: "2", versionTime: "t2", state: {}, parameters: { nextKeyHashes: [] } },
      { versionId: "3", versionTime: "t3", state: {}, parameters: { deactivated: true } },
    ]);
    expect(meta).toEqual({
      logEntryCount: 3,
      latestVersionId: "3",
      latestVersionTime: "t3",
      method: "did:webvh:1.0",
      portable: false,
      preRotation: false,
      witnesses: true,
      witnessCount: 3,
      witnessThreshold: 2,
      watchers: true,
      watcherCount: 1,
      watcherUrls: ["https://w.example"],
      deactivated: true,
      ttl: null,
    });
    expect(logMetadataFromEntries([])).toBeNull();
  });

  it("reads a domain's host members from its extension", () => {
    const entry = domainFromWire({
      name: "example.com",
      status: "disabled",
      defaultDomain: false,
      createdAt: "2026-01-01T00:00:00Z",
      disabledAt: "2026-01-02T00:00:00Z",
      purgeAt: "2026-01-09T00:00:00Z",
      ext: {
        "vnd.affinidi.webvh": {
          scheme: "https",
          wellKnownEnabled: true,
          branding: { display_name: "Example", logo_url: null },
          watchers: ["https://w.example"],
          quota: { max_dids: 10 },
        },
      },
    });
    expect(entry).toMatchObject({
      name: "example.com",
      label: null,
      status: "disabled",
      wellKnownEnabled: true,
      branding: { displayName: "Example", logoUrl: null, primaryColor: null },
      watchers: ["https://w.example"],
      quota: { maxDids: 10, maxBytes: null },
      disabledAt: Date.parse("2026-01-02T00:00:00Z") / 1000,
      purgeAt: Date.parse("2026-01-09T00:00:00Z") / 1000,
    });
  });
});
