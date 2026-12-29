// The /api/engagements* routes, with the auth and record layers stubbed. The record
// layer is covered by src/lib/engagements.test.ts, and abort_engagement() by
// tests/db/abortEngagement.db.test.ts.
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({
  requireAdmin: vi.fn(),
  auth: vi.fn(),
  audit: vi.fn(),
  account: vi.fn(),
  load: vi.fn(),
  hostFacts: vi.fn(),
  update: vi.fn(),
  scope: vi.fn(),
  abort: vi.fn(),
  insert: vi.fn(),
  contacts: vi.fn(),
  windows: vi.fn(),
  replaceContacts: vi.fn(),
  replaceWindows: vi.fn(),
  handling: vi.fn(),
  list: vi.fn(),
  view: vi.fn(),
  choices: vi.fn(),
}));

vi.mock("@/lib/adminAuth", () => ({
  requireAdmin: m.requireAdmin,
  supabaseAdmin: {
    from: () => ({ insert: (row: unknown) => ({ select: () => ({ single: () => m.insert(row) }) }) }),
  },
}));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { tag: "admin" } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/engagements", async (original) => ({
  ...(await original<typeof import("@/lib/engagements")>()),
  accountExists: m.account,
  loadEngagement: m.load,
  loadIncludedHostFacts: m.hostFacts,
  updateEngagement: m.update,
  applyScopeChanges: m.scope,
  abortEngagement: m.abort,
  loadContacts: m.contacts,
  loadTestingWindows: m.windows,
  replaceContacts: m.replaceContacts,
  replaceTestingWindows: m.replaceWindows,
  listOwnerEngagements: m.list,
  loadEngagementView: m.view,
}));

vi.mock("@/lib/engagementHandling", async (original) => ({ ...(await original<typeof import("@/lib/engagementHandling")>()), loadHandling: m.handling }));
vi.mock("@/lib/engagementScopeChoices", () => ({ loadScopeChoices: m.choices }));

import createHandler from "@/pages/api/engagements/index";
import patchHandler from "@/pages/api/engagements/[id]/index";
import scopeHandler from "@/pages/api/engagements/[id]/scope";
import abortHandler, { config as abortConfig } from "@/pages/api/engagements/[id]/abort";
import contactsHandler from "@/pages/api/engagements/[id]/contacts";
import windowsHandler from "@/pages/api/engagements/[id]/windows";

const ID = "e1000000-0000-4000-8000-000000000001";
const OWNER = "a1000000-0000-4000-8000-000000000001";
const ADMIN = "a2000000-0000-4000-8000-000000000002";
const START = "2026-11-01T00:00:00.000Z";
const END = "2026-11-30T00:00:00.000Z";

const EXPIRES = "2099-01-01T00:00:00.000Z";

const engagement = (over = {}) => ({
  id: ID,
  owner: OWNER,
  state: "scoped",
  window_start: START,
  window_end: END,
  contract_signed_at: START,
  contract_document_ref: "Contracts/ENG-1.pdf",
  roe_signed_at: START,
  roe_document_ref: "ROE-1 v1",
  expires_at: EXPIRES,
  ...over,
});

const CREATOR = "a3000000-0000-4000-8000-000000000003";
const HANDLING = { created_by: CREATOR, details_changed_by: null, details_editors: [CREATOR], details_version: 4 };
/** An approval names the version the approver was looking at. */
const APPROVE = { to: "authorised", version: 4 };

async function call(handler: typeof createHandler, method: string, body?: unknown, id = ID) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "POST", query: { id }, body: body as Record<string, unknown>, headers: { authorization: "Bearer t" } });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as Record<string, unknown>, allow: res.getHeader("Allow") };
}

const auditActions = () => m.audit.mock.calls.map((c) => (c[1] as { action: string }).action);

beforeEach(() => {
  for (const fn of Object.values(m)) fn.mockReset();
  m.requireAdmin.mockResolvedValue(ADMIN);
  m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
  m.account.mockResolvedValue({ status: "ok", data: true });
  m.load.mockResolvedValue({ status: "ok", data: engagement() });
  m.update.mockImplementation(async (_a, _id, _from, changes) => ({ status: "ok", data: engagement(changes) }));
  m.hostFacts.mockResolvedValue({ status: "ok", data: [{ host: "a.test", domainVerified: true, authorizationLinkedAndCurrent: true, consentCoversTerms: true }] });
  m.scope.mockResolvedValue({ status: "ok", data: { added: [], removed: [], refused: [] } });
  m.insert.mockResolvedValue({ data: { id: ID }, error: null });
  m.handling.mockResolvedValue({ ok: true, data: HANDLING });
  m.abort.mockResolvedValue({ status: "ok", data: { outcome: "aborted", from: "in_window", revokedHosts: ["a.test", "b.test"], simulationsWithdrawn: 1 } });
  m.contacts.mockResolvedValue({ status: "ok", data: [{ id: "c1", kind: "emergency", name: "On call", role: null, email: "oncall@a.test", phone: null }] });
  m.windows.mockResolvedValue({ status: "ok", data: [] });
  m.replaceContacts.mockImplementation(async (_a, _e, _actor, contacts: { kind: string }[]) => ({ status: "ok", data: contacts.map((c, i) => ({ id: `c${i}`, ...c })) }));
  m.replaceWindows.mockImplementation(async (_a, _e, _actor, windows: unknown[]) => ({ status: "ok", data: windows.map((w, i) => ({ id: `w${i}`, ...(w as object) })) }));
});

describe.each([
  ["POST /api/engagements", createHandler, "POST", { owner: OWNER, reference: "ENG-1" }],
  ["PATCH /api/engagements/{id}", patchHandler, "PATCH", APPROVE],
  ["POST /api/engagements/{id}/scope", scopeHandler, "POST", { add: [{ host: "a.test", included: true }] }],
] as const)("%s", (_name, handler, method, body) => {
  it("is 403 for anyone but an admin session, which covers API keys, and changes nothing", async () => {
    m.requireAdmin.mockResolvedValue(null);
    expect((await call(handler, method, body)).status).toBe(403);
    for (const write of [m.insert, m.update, m.scope]) expect(write).not.toHaveBeenCalled();
  });

  it("rejects other methods, with Allow", async () => {
    const { status, allow } = await call(handler, "DELETE");
    expect(status).toBe(405);
    expect(String(allow).split(", ")).toContain(method);
  });
});

describe("POST /api/engagements", () => {
  const body = { owner: OWNER, reference: "ENG-1" };

  it("creates a booked engagement, defaulting to the non-intrusive profile, and audits it", async () => {
    expect((await call(createHandler, "POST", body)).status).toBe(201);
    expect(m.insert).toHaveBeenCalledWith(expect.objectContaining({ owner: OWNER, reference: "ENG-1", scan_profile: "exposure", created_by: ADMIN }));
    expect(m.insert.mock.calls[0][0]).not.toHaveProperty("state");
    expect(auditActions()).toEqual(["engagement.created"]);
  });

  it("refuses an account that doesn't exist, and a window that ends before it starts", async () => {
    m.account.mockResolvedValue({ status: "ok", data: false });
    expect((await call(createHandler, "POST", body)).status).toBe(400);
    m.account.mockResolvedValue({ status: "ok", data: true });
    expect((await call(createHandler, "POST", { ...body, windowStart: END, windowEnd: START })).status).toBe(400);
    expect(m.insert).not.toHaveBeenCalled();
  });

  it("is 409 for a repeated reference and hides database text otherwise", async () => {
    m.insert.mockResolvedValue({ data: null, error: { code: "23505", message: "dup" } });
    expect((await call(createHandler, "POST", body)).status).toBe(409);
    m.insert.mockResolvedValue({ data: null, error: { code: "XX000", message: "secret table detail" } });
    const failed = await call(createHandler, "POST", body);
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret");
    expect(auditActions()).toEqual([]);
  });

  it("is 503 before the migration", async () => {
    m.insert.mockResolvedValue({ data: null, error: { code: "42P01", message: "missing" } });
    expect((await call(createHandler, "POST", body)).status).toBe(503);
  });
});

describe("PATCH /api/engagements/{id}", () => {
  it("moves one state on when the facts hold, and audits from and to", async () => {
    const { status } = await call(patchHandler, "PATCH", APPROVE);
    expect(status).toBe(200);
    expect(m.update).toHaveBeenCalledWith(expect.anything(), ID, "scoped", { state: "authorised", approved_by: ADMIN, approved_at: expect.any(String), approved_version: 4 }, 4);
    expect(m.audit.mock.calls[0][1]).toMatchObject({ action: "engagement.state_changed", metadata: { from: "scoped", to: "authorised" } });
  });

  it("refuses a jump, naming the reason, and writes nothing", async () => {
    const { status, body } = await call(patchHandler, "PATCH", { to: "closed" });
    expect(status).toBe(409);
    expect(body.reason).toBe("transition_not_allowed");
    expect(m.update).not.toHaveBeenCalled();
    expect(auditActions()).toEqual([]);
  });

  it("refuses `authorised` on a missing fact, naming the host", async () => {
    m.hostFacts.mockResolvedValue({ status: "ok", data: [{ host: "a.test", domainVerified: true, authorizationLinkedAndCurrent: false }] });
    const { status, body } = await call(patchHandler, "PATCH", APPROVE);
    expect(status).toBe(409);
    expect(body).toMatchObject({ reason: "authorization_missing", host: "a.test" });
    expect(m.update).not.toHaveBeenCalled();
  });

  it("lists everything in the way, not just the first thing", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ contract_signed_at: null, roe_signed_at: null }) });
    m.hostFacts.mockResolvedValue({ status: "ok", data: [{ host: "a.test", domainVerified: true, authorizationLinkedAndCurrent: false }] });
    const { status, body } = await call(patchHandler, "PATCH", APPROVE);
    expect(status).toBe(409);
    expect(body.reason).toBe("contract_not_signed");
    expect(body.blockers).toEqual([{ reason: "contract_not_signed" }, { reason: "roe_not_signed" }, { reason: "authorization_missing", host: "a.test" }]);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("fails closed when the host facts can't be read", async () => {
    m.hostFacts.mockResolvedValue({ status: "error", error: { message: "down" } });
    expect((await call(patchHandler, "PATCH", APPROVE)).status).toBe(500);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("won't take `aborted`: stopping goes through /abort", async () => {
    expect((await call(patchHandler, "PATCH", { to: "aborted" })).status).toBe(400);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("checks a contract sent in the same request as the move", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ contract_signed_at: null }) });
    expect((await call(patchHandler, "PATCH", APPROVE)).body.reason).toBe("contract_not_signed");
    const contract = { signedAt: START, signedByName: "A Person", signedByRole: "CTO" };
    expect((await call(patchHandler, "PATCH", { ...APPROVE, contract })).status).toBe(200);
    expect(auditActions()).toEqual(["engagement.updated", "engagement.state_changed"]);
  });

  it("freezes the window and contract once authorised", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state: "authorised" }) });
    expect((await call(patchHandler, "PATCH", { windowEnd: END })).status).toBe(409);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("checks a new window against the stored end", async () => {
    expect((await call(patchHandler, "PATCH", { windowStart: "2027-01-01T00:00:00.000Z" })).status).toBe(400);
  });

  it("records the customer, the signed rules of engagement, the contract document and the expiry, auditing field names only", async () => {
    const roe = { documentRef: "ROE-7 v2", documentSha256: "a".repeat(64), signedAt: START, signedByName: "A Person", signedByRole: "CTO" };
    const contract = { signedAt: START, signedByName: "A Person", signedByRole: "CTO", documentRef: "Contracts/ENG-7.pdf" };
    const { status } = await call(patchHandler, "PATCH", { customerName: "Acme Ltd", roe, contract, expiresAt: EXPIRES });
    expect(status).toBe(200);
    expect(m.update.mock.calls[0][3]).toMatchObject({
      customer_name: "Acme Ltd",
      roe_document_ref: "ROE-7 v2",
      roe_document_sha256: "a".repeat(64),
      roe_signed_at: START,
      roe_signed_by_name: "A Person",
      roe_signed_by_role: "CTO",
      contract_document_ref: "Contracts/ENG-7.pdf",
      expires_at: EXPIRES,
    });
    expect(m.audit.mock.calls[0][1]).toMatchObject({ action: "engagement.updated", metadata: { fields: ["expiry", "customer", "contract", "rules_of_engagement"] } });
    expect(JSON.stringify(m.audit.mock.calls)).not.toContain("A Person");
  });

  it("refuses a signed date in the future, and saves one from a clock a little ahead", async () => {
    const at = (ms: number) => new Date(Date.now() + ms).toISOString();
    const contract = (signedAt: string) => ({ contract: { signedAt, signedByName: "A Person", signedByRole: "CTO" } });
    const roe = (signedAt: string) => ({ roe: { signedAt, documentRef: "ROE-7", signedByName: "A Person", signedByRole: "CTO" } });
    for (const body of [contract(at(120_000)), roe(at(120_000))]) {
      const refused = await call(patchHandler, "PATCH", body);
      expect(refused.status).toBe(400);
      expect(refused.body.error).toMatch(/in the future/);
    }
    expect(m.update).not.toHaveBeenCalled();
    expect((await call(patchHandler, "PATCH", contract(at(30_000)))).status).toBe(200);
  });

  it("checks consent against the window being authorised, not the one before it", async () => {
    await call(patchHandler, "PATCH", { ...APPROVE, windowEnd: END });
    expect(m.hostFacts).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ id: ID, window_start: engagement().window_start, window_end: END }), expect.any(Date));
  });

  it("won't authorise without a contract reference, but still opens and edits an engagement stored without one", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ contract_document_ref: null, contract_signed_at: "2099-01-01T00:00:00.000Z" }) });
    m.view.mockResolvedValue({ status: "ok", data: { engagement: { id: ID } } });
    expect((await call(patchHandler, "GET")).status).toBe(200);
    expect((await call(patchHandler, "PATCH", { customerName: "Acme Ltd" })).status).toBe(200);
    m.update.mockClear();
    const { status, body } = await call(patchHandler, "PATCH", APPROVE);
    expect(status).toBe(409);
    expect(body.blockers).toEqual([{ reason: "contract_not_filed" }, { reason: "signed_in_future" }]);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("rejects a malformed document hash and an expiry before the window ends", async () => {
    const roe = { documentRef: "ROE-7", documentSha256: "not-a-hash", signedAt: START, signedByName: "A", signedByRole: "B" };
    expect((await call(patchHandler, "PATCH", { roe })).status).toBe(400);
    expect((await call(patchHandler, "PATCH", { expiresAt: "2026-11-15T00:00:00.000Z" })).status).toBe(400);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("freezes the rules of engagement, customer and expiry once authorised", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state: "in_window" }) });
    expect((await call(patchHandler, "PATCH", { expiresAt: EXPIRES })).status).toBe(409);
    expect((await call(patchHandler, "PATCH", { customerName: "X" })).status).toBe(409);
    expect(m.update).not.toHaveBeenCalled();
  });

  it("refuses `authorised` without signed rules of engagement, an expiry or an emergency contact", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ roe_signed_at: null }) });
    expect((await call(patchHandler, "PATCH", APPROVE)).body.reason).toBe("roe_not_signed");
    m.load.mockResolvedValue({ status: "ok", data: engagement({ expires_at: null }) });
    expect((await call(patchHandler, "PATCH", APPROVE)).body.reason).toBe("expiry_not_set");
    m.load.mockResolvedValue({ status: "ok", data: engagement() });
    m.contacts.mockResolvedValue({ status: "ok", data: [{ id: "c1", kind: "technical", name: "Dev", role: null, email: "d@a.test", phone: null }] });
    expect((await call(patchHandler, "PATCH", APPROVE)).body.reason).toBe("no_emergency_contact");
    expect(m.update).not.toHaveBeenCalled();
  });

  it("fails closed when the contacts can't be read", async () => {
    m.contacts.mockResolvedValue({ status: "error", error: { message: "relation engagement_contacts boom" } });
    const { status, body } = await call(patchHandler, "PATCH", APPROVE);
    expect(status).toBe(500);
    expect(JSON.stringify(body)).not.toContain("engagement_contacts");
  });

  it("won't move the overall window so that a testing window falls outside it", async () => {
    m.windows.mockResolvedValue({ status: "ok", data: [{ id: "w1", starts_at: "2026-11-02T09:00:00.000Z", ends_at: "2026-11-02T17:00:00.000Z" }] });
    const { status, body } = await call(patchHandler, "PATCH", { windowStart: "2026-11-05T00:00:00.000Z" });
    expect(status).toBe(409);
    expect(body.reason).toBe("outside_engagement_window");
    expect(m.update).not.toHaveBeenCalled();
  });

  it("approves only the version the approver was looking at", async () => {
    expect((await call(patchHandler, "PATCH", { to: "authorised" })).status).toBe(400);
    const stale = await call(patchHandler, "PATCH", { to: "authorised", version: 3 });
    expect(stale.status).toBe(409);
    expect(stale.body.error).toMatch(/changed since you opened it/);
    expect(m.update).not.toHaveBeenCalled();
    expect((await call(patchHandler, "PATCH", APPROVE)).status).toBe(200);
  });

  it("reads the version before the details it goes with, so a change in between is caught", async () => {
    await call(patchHandler, "PATCH", APPROVE);
    for (const later of [m.load, m.contacts, m.hostFacts]) expect(m.handling.mock.invocationCallOrder[0]).toBeLessThan(later.mock.invocationCallOrder[0]);
    m.handling.mockClear();
    m.load.mockClear();
    m.view.mockResolvedValue({ status: "ok", data: {} });
    await call(patchHandler, "GET");
    expect(m.handling.mock.invocationCallOrder[0]).toBeLessThan(m.load.mock.invocationCallOrder[0]);
  });

  it("moves the version on with every change to the details, and adds whoever made it", async () => {
    await call(patchHandler, "PATCH", { customerName: "Acme Ltd" });
    expect(m.update).toHaveBeenCalledWith(expect.anything(), ID, "scoped", { customer_name: "Acme Ltd", details_version: 5, details_changed_by: ADMIN, details_editors: [CREATOR, ADMIN] }, 4);
  });

  it("changes nothing when the record of who changed it can't be read", async () => {
    m.handling.mockResolvedValue({ ok: false, error: { message: "details_version boom" } });
    const { status, body } = await call(patchHandler, "PATCH", { customerName: "Acme Ltd" });
    expect(status).toBe(500);
    expect(JSON.stringify(body)).not.toContain("boom");
    m.handling.mockResolvedValue({ ok: false, error: { code: "42703", message: "no column" } });
    expect((await call(patchHandler, "PATCH", APPROVE)).status).toBe(503);
    expect(m.update).not.toHaveBeenCalled();
    // The page still opens, with its stop button, and simply can't approve.
    m.view.mockResolvedValue({ status: "ok", data: { scope: [] } });
    expect(await call(patchHandler, "GET")).toMatchObject({ status: 200, body: { scope: [], detailsVersion: null } });
  });

  it("is 409 when someone else moved it first, without auditing a move that didn't happen", async () => {
    m.update.mockResolvedValue({ status: "ok", data: null });
    expect((await call(patchHandler, "PATCH", APPROVE)).status).toBe(409);
    expect(auditActions()).toEqual([]);
  });

  it("sets closed_at on closing", async () => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state: "reported" }) });
    await call(patchHandler, "PATCH", { to: "closed" });
    expect(m.update.mock.calls[0][3]).toEqual({ state: "closed", closed_at: expect.any(String) });
  });

  it("is 404 for a malformed id or a missing engagement, and 400 for an empty body", async () => {
    expect((await call(patchHandler, "PATCH", APPROVE, "nope")).status).toBe(404);
    m.load.mockResolvedValue({ status: "not_found" });
    expect((await call(patchHandler, "PATCH", APPROVE)).status).toBe(404);
    expect((await call(patchHandler, "PATCH", {})).status).toBe(400);
  });
});

describe("GET /api/engagements/{id}/scope", () => {
  it("lists the engagement's own customer's confirmed sites", async () => {
    m.choices.mockResolvedValue({ status: "ok", data: [{ host: "a.test", name: null }] });
    const { status, body } = await call(scopeHandler, "GET");
    expect(status).toBe(200);
    expect(body).toEqual({ choices: [{ host: "a.test", name: null }] });
    expect(m.choices.mock.calls[0][1]).toBe(OWNER);
  });

  it("is 403 for anyone but an admin, and fails when the list can't be read", async () => {
    m.choices.mockResolvedValue({ status: "error", error: { message: "down" } });
    expect((await call(scopeHandler, "GET")).status).toBe(500);
    m.requireAdmin.mockResolvedValue(null);
    expect((await call(scopeHandler, "GET")).status).toBe(403);
  });
});

describe("POST /api/engagements/{id}/scope", () => {
  it("passes the edit on and returns the per-host outcome", async () => {
    m.scope.mockResolvedValue({ status: "ok", data: { added: [], removed: [], refused: [{ host: "a.test", reason: "domain_not_verified" }] } });
    const { status, body } = await call(scopeHandler, "POST", { add: [{ host: "a.test", included: true }] });
    expect(status).toBe(200);
    expect(body.refused).toEqual([{ host: "a.test", reason: "domain_not_verified" }]);
    expect(m.scope.mock.calls[0][2]).toBe(ADMIN);
  });

  it.each(["authorised", "in_window", "reported", "closed", "aborted"])("is 409 in state %s", async (state) => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state }) });
    expect((await call(scopeHandler, "POST", { remove: ["a.test"] })).status).toBe(409);
    expect(m.scope).not.toHaveBeenCalled();
  });

  it("is 400 for an empty edit or an oversized list", async () => {
    expect((await call(scopeHandler, "POST", {})).status).toBe(400);
    expect((await call(scopeHandler, "POST", { remove: Array(201).fill("a.test") })).status).toBe(400);
  });
});

describe("POST /api/engagements/{id}/abort", () => {
  beforeEach(() => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state: "in_window" }) });
    m.requireAdmin.mockResolvedValue(null);
  });

  it("lets the owner stop it, reporting what was revoked, and audits every revocation", async () => {
    const { status, body } = await call(abortHandler, "POST", { reason: "client asked" });
    expect(status).toBe(200);
    expect(body).toEqual({ state: "aborted", authorisationsRevoked: 2, simulationsWithdrawn: 1 });
    expect(m.abort).toHaveBeenCalledWith({ tag: "admin" }, ID, "client asked");
    expect(auditActions()).toEqual(["offensive_scan.revoked", "offensive_scan.revoked", "engagement.aborted"]);
    expect(m.audit.mock.calls[2][1]).toMatchObject({ actorId: OWNER, metadata: { authorisations_revoked: 2, reason: "client asked" } });
  });

  it("works with no body, and an admin can stop someone else's", async () => {
    m.auth.mockResolvedValue({ ownerId: ADMIN, via: "session" });
    m.requireAdmin.mockResolvedValue(ADMIN);
    expect((await call(abortHandler, "POST")).status).toBe(200);
    expect(m.audit.mock.calls[2][1]).toMatchObject({ actorId: ADMIN });
  });

  it("is 404, not 403, for someone else's engagement", async () => {
    m.auth.mockResolvedValue({ ownerId: "someone-else", via: "session" });
    expect((await call(abortHandler, "POST")).status).toBe(404);
    expect(m.abort).not.toHaveBeenCalled();
  });

  it("refuses an API key and no caller", async () => {
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call(abortHandler, "POST")).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call(abortHandler, "POST")).status).toBe(401);
    expect(m.abort).not.toHaveBeenCalled();
  });

  it("is 409 once closed", async () => {
    m.abort.mockResolvedValue({ status: "ok", data: { outcome: "closed" } });
    expect((await call(abortHandler, "POST")).status).toBe(409);
    expect(auditActions()).toEqual([]);
  });

  it("is safe to repeat: audits late revocations but not a second abort", async () => {
    m.abort.mockResolvedValue({ status: "ok", data: { outcome: "already_aborted", from: "aborted", revokedHosts: ["late.test"], simulationsWithdrawn: 0 } });
    expect((await call(abortHandler, "POST")).status).toBe(200);
    expect(auditActions()).toEqual(["offensive_scan.revoked"]);
  });

  it("reports a failed stop as a failure, so the caller knows to retry", async () => {
    m.abort.mockResolvedValue({ status: "error", error: { message: "secret detail" } });
    const failed = await call(abortHandler, "POST");
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret");
    expect(auditActions()).toEqual([]);
  });

  it.each([
    ["empty", "", null],
    ["only spaces", "  \n ", null],
    ["not text", { a: 1 }, null],
    ["too long", `${"x".repeat(499)}\u{1F6D1} and more`, "x".repeat(499)],
    ["full of characters the database can't store", "slow\u0000 site\ud83d", "slow site"],
    ["longer than any page would send", "y".repeat(300_000), "y".repeat(500)],
  ])("stops whatever the reason: %s", async (_what, reason, stored) => {
    expect((await call(abortHandler, "POST", { reason })).status).toBe(200);
    expect(m.abort).toHaveBeenCalledWith(expect.anything(), ID, stored);
  });

  it.each([["a list", ["x"]], ["plain text", "stop"], ["null", null]])("stops whatever the body: %s", async (_what, body) => {
    expect((await call(abortHandler, "POST", body)).status).toBe(200);
    expect(m.abort).toHaveBeenCalledWith(expect.anything(), ID, null);
  });

  it("reads the body itself, so one that isn't JSON or is far too big can't stop the stop", async () => {
    expect(abortConfig).toEqual({ api: { bodyParser: false } });
    for (const raw of ['{"reason": "cut off', JSON.stringify({ reason: "z".repeat(2_000_000) }), "", '{"reason":"the site is slow"}']) {
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", query: { id: ID } });
      (req as { body?: unknown }).body = undefined;
      const done = abortHandler(req, res);
      setTimeout(() => {
        for (let i = 0; i < raw.length; i += 60_000) req.emit("data", Buffer.from(raw.slice(i, i + 60_000)));
        req.emit("end");
      });
      await done;
      expect(res._getStatusCode()).toBe(200);
    }
    expect(m.abort.mock.calls.map((c) => c[2])).toEqual([null, null, null, "the site is slow"]);
  });

  it("hides a secret in the reason before it is stored or logged", async () => {
    await call(abortHandler, "POST", { reason: `${"a ".repeat(230)}password=Winter2026Winter2026Winter2026` });
    expect(m.abort.mock.calls[0][2]).toContain("[hidden");
    expect(JSON.stringify([m.abort.mock.calls, m.audit.mock.calls])).not.toContain("Winter");
  });

  it.each([
    ["the read fails", () => m.load.mockResolvedValueOnce({ status: "error", error: { message: "blip" } })],
    ["the read throws", () => m.load.mockRejectedValueOnce(new Error("blip"))],
    ["the stop fails", () => m.abort.mockResolvedValueOnce({ status: "error", error: { message: "blip" } })],
    ["the stop throws", () => m.abort.mockRejectedValueOnce(new Error("blip"))],
  ])("tries once more when %s", async (_what, fail) => {
    fail();
    const { status } = await call(abortHandler, "POST", { reason: "slow" });
    expect(status).toBe(200);
    expect(m.abort).toHaveBeenLastCalledWith(expect.anything(), ID, "slow");
    expect(auditActions()).toContain("engagement.aborted");
  });

  it("drops the reason the second time if the database refused the first", async () => {
    m.abort.mockResolvedValueOnce({ status: "error", error: { code: "22P05", message: "bad text" } });
    expect((await call(abortHandler, "POST", { reason: "odd" })).status).toBe(200);
    expect(m.abort).toHaveBeenLastCalledWith(expect.anything(), ID, null);
  });

  it("still records the stop when the first try worked but its answer was lost", async () => {
    m.abort.mockResolvedValueOnce({ status: "error", error: { message: "fetch failed" } }).mockResolvedValueOnce({ status: "ok", data: { outcome: "already_aborted", from: "aborted", revokedHosts: [], simulationsWithdrawn: 0 } });
    expect((await call(abortHandler, "POST")).status).toBe(200);
    expect(m.audit.mock.calls.at(-1)![1]).toMatchObject({ action: "engagement.aborted", metadata: { from: "in_window" } });
  });

  it("tries no more than twice", async () => {
    m.load.mockResolvedValue({ status: "error", error: { message: "down" } });
    expect((await call(abortHandler, "POST")).status).toBe(500);
    expect(m.load).toHaveBeenCalledTimes(2);
    m.load.mockClear().mockResolvedValue({ status: "not_found" });
    expect((await call(abortHandler, "POST")).status).toBe(404);
    expect(m.load).toHaveBeenCalledTimes(1);
  });

  it("has no plan gate: a lapsed account can still stop", async () => {
    // planAccess isn't even loaded by this route; the stop must not depend on it.
    const source = (await import("node:fs")).readFileSync("src/pages/api/engagements/[id]/abort.ts", "utf8");
    expect(source).not.toMatch(/planGate|checkRateLimit/);
  });
});

describe.each([
  ["PUT /api/engagements/{id}/contacts", contactsHandler, { contacts: [{ kind: "emergency", name: "On call", email: "oncall@a.test" }] }],
  ["PUT /api/engagements/{id}/windows", windowsHandler, { windows: [{ startsAt: "2026-11-02T09:00:00.000Z", endsAt: "2026-11-02T17:00:00.000Z" }] }],
] as const)("%s", (_name, handler, body) => {
  it("is 403 for anyone but an admin session, and changes nothing", async () => {
    m.requireAdmin.mockResolvedValue(null);
    expect((await call(handler, "PUT", body)).status).toBe(403);
    expect(m.replaceContacts).not.toHaveBeenCalled();
    expect(m.replaceWindows).not.toHaveBeenCalled();
  });

  it("rejects other methods, with Allow", async () => {
    const { status, allow } = await call(handler, "POST", body);
    expect(status).toBe(405);
    expect(allow).toBe("PUT");
  });

  it.each(["authorised", "in_window", "reported", "closed", "aborted"])("is 409 in state %s", async (state) => {
    m.load.mockResolvedValue({ status: "ok", data: engagement({ state }) });
    expect((await call(handler, "PUT", body)).status).toBe(409);
    expect(m.replaceContacts).not.toHaveBeenCalled();
    expect(m.replaceWindows).not.toHaveBeenCalled();
  });

  it("is 409 when the engagement moved on while it was being saved, without auditing a change", async () => {
    m.replaceContacts.mockResolvedValue({ status: "conflict" });
    m.replaceWindows.mockResolvedValue({ status: "conflict" });
    const { status, body: said } = await call(handler, "PUT", body);
    expect(status).toBe(409);
    expect(said.error).toMatch(/changed while/);
    expect(auditActions()).toEqual([]);
  });

  it("is 404 for a malformed id or a missing engagement", async () => {
    expect((await call(handler, "PUT", body, "nope")).status).toBe(404);
    m.load.mockResolvedValue({ status: "not_found" });
    expect((await call(handler, "PUT", body)).status).toBe(404);
  });
});

describe("PUT /api/engagements/{id}/contacts", () => {
  it("replaces the list and audits counts per kind, never names or details", async () => {
    const contacts = [
      { kind: "authoriser", name: "A Person", role: "CTO", email: "cto@a.test" },
      { kind: "emergency", name: "On call", phone: "+44 1851 000000" },
      { kind: "emergency", name: "Backup", email: "backup@a.test" },
    ];
    const { status, body } = await call(contactsHandler, "PUT", { contacts });
    expect(status).toBe(200);
    expect((body.contacts as unknown[]).length).toBe(3);
    expect(m.replaceContacts).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ id: ID, owner: OWNER }), ADMIN, contacts);
    expect(m.audit.mock.calls[0][1]).toMatchObject({ action: "engagement.contacts_updated", metadata: { authoriser: 1, technical: 0, emergency: 2 } });
    const audited = JSON.stringify(m.audit.mock.calls);
    for (const secret of ["A Person", "cto@a.test", "1851"]) expect(audited).not.toContain(secret);
  });

  it("needs an email or a phone on every contact, and a known kind", async () => {
    expect((await call(contactsHandler, "PUT", { contacts: [{ kind: "emergency", name: "Nobody" }] })).status).toBe(400);
    expect((await call(contactsHandler, "PUT", { contacts: [{ kind: "boss", name: "X", email: "x@a.test" }] })).status).toBe(400);
    expect((await call(contactsHandler, "PUT", { contacts: [{ kind: "technical", name: "X", phone: "call me" }] })).status).toBe(400);
    expect(m.replaceContacts).not.toHaveBeenCalled();
  });

  it("hides database text on a failed write", async () => {
    m.replaceContacts.mockResolvedValue({ status: "error", error: { message: "engagement_contacts_reachable_check" } });
    const { status, body } = await call(contactsHandler, "PUT", { contacts: [] });
    expect(status).toBe(500);
    expect(JSON.stringify(body)).not.toContain("engagement_contacts");
  });
});

describe("PUT /api/engagements/{id}/windows", () => {
  it("replaces the list and audits the count", async () => {
    const windows = [
      { startsAt: "2026-11-02T09:00:00.000Z", endsAt: "2026-11-02T17:00:00.000Z" },
      { startsAt: "2026-11-03T09:00:00.000Z", endsAt: "2026-11-03T17:00:00.000Z" },
    ];
    expect((await call(windowsHandler, "PUT", { windows })).status).toBe(200);
    expect(m.replaceWindows).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ id: ID }), ADMIN, windows);
    expect(m.audit.mock.calls[0][1]).toMatchObject({ action: "engagement.windows_updated", metadata: { count: 2 } });
  });

  it("refuses a slot outside the overall window, one that ends before it starts, and any slot with no overall window", async () => {
    const outside = await call(windowsHandler, "PUT", { windows: [{ startsAt: "2026-12-02T09:00:00.000Z", endsAt: "2026-12-02T17:00:00.000Z" }] });
    expect(outside).toMatchObject({ status: 400, body: { reason: "outside_engagement_window", index: 0 } });
    const backwards = await call(windowsHandler, "PUT", { windows: [{ startsAt: "2026-11-02T17:00:00.000Z", endsAt: "2026-11-02T09:00:00.000Z" }] });
    expect(backwards.body.reason).toBe("end_before_start");
    m.load.mockResolvedValue({ status: "ok", data: engagement({ window_start: null }) });
    const unset = await call(windowsHandler, "PUT", { windows: [{ startsAt: "2026-11-02T09:00:00.000Z", endsAt: "2026-11-02T17:00:00.000Z" }] });
    expect(unset.body.reason).toBe("window_not_set");
    expect(m.replaceWindows).not.toHaveBeenCalled();
  });

  it("lets an empty list clear the slots, leaving the overall window as the only limit", async () => {
    expect((await call(windowsHandler, "PUT", { windows: [] })).status).toBe(200);
    expect(m.replaceWindows.mock.calls[0][3]).toEqual([]);
  });
});

describe("GET /api/engagements", () => {
  it("lists the caller's own engagements, uncached", async () => {
    m.list.mockResolvedValue({ status: "ok", data: [{ id: ID, reference: "ENG-1", state: "in_window" }] });
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", headers: { authorization: "Bearer t" } });
    await createHandler(req, res);
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ engagements: [{ id: ID, reference: "ENG-1", state: "in_window" }] });
    expect(m.list).toHaveBeenCalledWith(expect.anything(), OWNER);
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
  });

  it("refuses an API key and no caller, and hides a failed read", async () => {
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "api_key" });
    expect((await call(createHandler, "GET")).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call(createHandler, "GET")).status).toBe(401);
    expect(m.list).not.toHaveBeenCalled();
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    m.list.mockResolvedValue({ status: "error", error: { message: "relation engagements" } });
    const failed = await call(createHandler, "GET");
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("relation");
  });
});

describe("GET /api/engagements/{id}", () => {
  const shown = { engagement: { id: ID }, scope: [], contacts: [], testingWindows: [] };
  beforeEach(() => {
    m.view.mockResolvedValue({ status: "ok", data: shown });
  });

  it("shows the owner their engagement", async () => {
    const { status, body } = await call(patchHandler, "GET");
    expect(status).toBe(200);
    expect(body).toEqual({ ...shown, detailsVersion: 4 });
    expect(m.requireAdmin).not.toHaveBeenCalled();
  });

  it("shows an admin someone else's, on the record, and is 404 (not 403) for anyone else", async () => {
    expect((await call(patchHandler, "GET")).status).toBe(200);
    expect(auditActions()).toEqual([]);
    m.auth.mockResolvedValue({ ownerId: "someone-else", via: "session" });
    expect((await call(patchHandler, "GET")).status).toBe(200);
    expect(m.audit.mock.calls[0][1]).toMatchObject({ actorId: "someone-else", ownerId: null, action: "engagement_evidence.viewed", resourceId: ID, metadata: { what: "engagements/[id]" } });
    m.audit.mockClear();
    m.requireAdmin.mockResolvedValue(null);
    expect((await call(patchHandler, "GET")).status).toBe(404);
    expect(auditActions()).toEqual([]);
  });

  it("refuses an API key, and is 404 for a malformed or missing id", async () => {
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "api_key" });
    expect((await call(patchHandler, "GET")).status).toBe(403);
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call(patchHandler, "GET", undefined, "nope")).status).toBe(404);
    m.load.mockResolvedValue({ status: "not_found" });
    expect((await call(patchHandler, "GET")).status).toBe(404);
    expect(m.view).not.toHaveBeenCalled();
  });

  it("fails rather than showing a partial view", async () => {
    m.view.mockResolvedValue({ status: "error", error: { message: "offensive_scan_authorizations boom" } });
    const { status, body } = await call(patchHandler, "GET");
    expect(status).toBe(500);
    expect(JSON.stringify(body)).not.toContain("offensive_scan");
  });
});

describe("route error paths", () => {
  it("abort rejects other methods, with Allow", async () => {
    const { status, allow } = await call(abortHandler, "GET");
    expect(status).toBe(405);
    expect(allow).toBe("POST");
  });

  it("scope: 404 for a malformed or missing id, and a failed edit hides database text", async () => {
    const body = { add: [{ host: "a.test", included: true }] };
    expect((await call(scopeHandler, "POST", body, "nope")).status).toBe(404);
    m.load.mockResolvedValueOnce({ status: "not_found" });
    expect((await call(scopeHandler, "POST", body)).status).toBe(404);
    m.scope.mockResolvedValueOnce({ status: "error", error: { message: "engagement_scope_hosts boom" } });
    const failed = await call(scopeHandler, "POST", body);
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("engagement_scope_hosts");
  });

  it("windows: 400 for a malformed body, and a failed write hides database text", async () => {
    expect((await call(windowsHandler, "PUT", { windows: [{ startsAt: "soon" }] })).status).toBe(400);
    m.replaceWindows.mockResolvedValueOnce({ status: "error", error: { message: "engagement_testing_windows boom" } });
    const failed = await call(windowsHandler, "PUT", { windows: [] });
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("engagement_testing_windows");
  });

  it("create: refuses an expiry before the window ends, and fails closed when the account lookup fails", async () => {
    const base = { owner: OWNER, reference: "ENG-9" };
    expect((await call(createHandler, "POST", { ...base, windowStart: START, windowEnd: END, expiresAt: START })).status).toBe(400);
    m.account.mockResolvedValueOnce({ status: "error", error: { message: "users boom" } });
    const failed = await call(createHandler, "POST", base);
    expect(failed.status).toBe(500);
    expect(m.insert).not.toHaveBeenCalled();
  });

  it("patch: fails closed when the testing windows can't be read, and on a failed write", async () => {
    m.windows.mockResolvedValueOnce({ status: "error", error: { message: "boom" } });
    expect((await call(patchHandler, "PATCH", { windowEnd: END })).status).toBe(500);
    expect(m.update).not.toHaveBeenCalled();
    m.update.mockResolvedValueOnce({ status: "error", error: { message: "engagements boom" } });
    const failed = await call(patchHandler, "PATCH", { customerName: "Acme" });
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("engagements boom");
  });
});
