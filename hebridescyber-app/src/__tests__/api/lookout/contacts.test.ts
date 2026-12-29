// /api/lookout/contacts and /[id]: whose contacts, what is stored, and what the audit log is told.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import type { LookoutContact } from "@/lib/lookoutContacts";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock, limitMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import listHandler from "@/pages/api/lookout/contacts";
import oneHandler from "@/pages/api/lookout/contacts/[id]";

const ME = "11111111-1111-4111-8111-111111111111";
const MINE = "22222222-2222-4222-8222-222222222222";
const THEIRS = "55555555-5555-4555-8555-555555555555";
const body = { name: "Mairi Macleod", role: "Office manager", email: "mairi@firm.test", phone: "01851 700000", gets_reports: true, urgent_order: 2 };

const rows = () => holder.db!.rows("lookout_contacts");
const audits = () => holder.db!.rows("audit_logs");
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as { contact: LookoutContact; contacts: LookoutContact[]; error: string };
async function call(handler: NextApiHandler, method: RequestMethod, opts: { body?: unknown; id?: string } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as Record<string, unknown>, query: opts.id ? { id: opts.id } : {} });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  holder.db = memoryDb({
    users: [],
    audit_logs: [],
    lookout_contacts: [
      { id: THEIRS, owner: "other", ...body, name: "Not yours" },
      { id: MINE, owner: ME, ...body, name: "Ann", urgent_order: null },
    ],
  });
  authMock.mockResolvedValue({ ownerId: ME, via: "session" });
  limitMock.mockResolvedValue({ allowed: true });
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("/api/lookout/contacts", () => {
  it("adds a contact, and lists only the caller's own with the call list first", async () => {
    const res = await call(listHandler, "POST", { body: { ...body, owner: "other", id: THEIRS } });
    expect(res._getStatusCode()).toBe(201);
    expect(json(res).contact).toEqual({ id: expect.any(String), ...body });
    expect(rows().filter((r) => r.owner === ME)).toHaveLength(2);
    expect(json(await call(listHandler, "GET")).contacts.map((c) => c.name)).toEqual(["Mairi Macleod", "Ann"]);
  });

  it("refuses bad details, an eleventh contact, a place that's taken, and too many changes", async () => {
    expect((await call(listHandler, "POST", { body: { ...body, email: "nope" } }))._getStatusCode()).toBe(400);
    expect((await call(listHandler, "POST", {}))._getStatusCode()).toBe(400);
    holder.db!.fail({ table: "lookout_contacts", op: "insert", message: "duplicate key", code: "23505", once: true });
    expect((await call(listHandler, "POST", { body }))._getStatusCode()).toBe(409);
    for (let i = 0; i < 9; i++) rows().push({ id: `more-${i}`, owner: ME, name: `C${i}` });
    const full = await call(listHandler, "POST", { body });
    expect([full._getStatusCode(), json(full).error]).toEqual([400, expect.stringContaining("up to 10")]);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    const limited = await call(listHandler, "POST", { body });
    expect([limited._getStatusCode(), limited._getHeaders()["retry-after"]]).toEqual([429, "9"]);
  });
});

describe("/api/lookout/contacts/[id]", () => {
  it("replaces a contact, and removes one", async () => {
    const res = await call(oneHandler, "PUT", { id: MINE, body: { name: "Ann", phone: "01851 700001", urgent_order: 1 } });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).contact).toEqual({ id: MINE, name: "Ann", role: "", email: null, phone: "01851 700001", gets_reports: false, urgent_order: 1 });
    expect((await call(oneHandler, "DELETE", { id: MINE }))._getStatusCode()).toBe(204);
    expect(rows().map((r) => r.id)).toEqual([THEIRS]);
  });

  it("can't find, change or remove another account's", async () => {
    for (const id of [THEIRS, "33333333-3333-4333-8333-333333333333", "not-an-id"]) {
      expect((await call(oneHandler, "PUT", { id, body }))._getStatusCode()).toBe(404);
      expect((await call(oneHandler, "DELETE", { id }))._getStatusCode()).toBe(404);
    }
    expect(rows().find((r) => r.id === THEIRS)).toMatchObject({ name: "Not yours", owner: "other" });
    expect(audits()).toEqual([]);
  });

  it("says when the place is taken, and limits changes and removals", async () => {
    holder.db!.fail({ table: "lookout_contacts", op: "update", message: "duplicate key", code: "23505", once: true });
    expect((await call(oneHandler, "PUT", { id: MINE, body }))._getStatusCode()).toBe(409);
    expect((await call(oneHandler, "PUT", { id: MINE, body: {} }))._getStatusCode()).toBe(400);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(oneHandler, "PUT", { id: MINE, body }))._getStatusCode()).toBe(429);
    expect((await call(oneHandler, "DELETE", { id: MINE }))._getStatusCode()).toBe(429);
    expect(rows()).toHaveLength(2);
  });
});

describe("both routes", () => {
  it("need a logged-in session, not an API key", async () => {
    for (const [caller, status] of [[null, 401], [{ ownerId: ME, via: "api_key" }, 403]] as const) {
      authMock.mockResolvedValue(caller);
      expect((await call(listHandler, "GET"))._getStatusCode()).toBe(status);
      expect((await call(listHandler, "POST", { body }))._getStatusCode()).toBe(status);
      expect((await call(oneHandler, "DELETE", { id: MINE }))._getStatusCode()).toBe(status);
    }
    expect((await call(listHandler, "PATCH"))._getStatusCode()).toBe(405);
    expect((await call(oneHandler, "GET", { id: MINE }))._getStatusCode()).toBe(405);
  });

  it("put no name, email address or phone number in the audit log", async () => {
    await call(listHandler, "POST", { body });
    await call(oneHandler, "PUT", { id: MINE, body: { ...body, urgent_order: 3 } });
    await call(oneHandler, "DELETE", { id: MINE });
    expect(audits().map((a) => a.action)).toEqual(["lookout_contact.created", "lookout_contact.updated", "lookout_contact.deleted"]);
    expect(audits()[1].metadata).toEqual({ fields: ["name", "urgent_order"], gets_reports: true, urgent_order: 3 });
    expect(JSON.stringify(audits())).not.toMatch(/Mairi|firm\.test|01851|Ann/);
  });

  it("answer 500 without the database's words when it fails", async () => {
    for (const [handler, method, op, id] of [[listHandler, "GET", "select"], [listHandler, "POST", "select"], [listHandler, "POST", "insert"], [oneHandler, "PUT", "select", MINE], [oneHandler, "PUT", "update", MINE], [oneHandler, "DELETE", "delete", MINE]] as Array<[NextApiHandler, RequestMethod, string, string?]>) {
      holder.db!.fail({ table: "lookout_contacts", op, message: "secret column", once: true });
      const res = await call(handler, method, { id, body: method === "GET" ? undefined : body });
      expect([method, op, res._getStatusCode()]).toEqual([method, op, 500]);
      expect(json(res).error).not.toContain("secret column");
    }
  });
});
