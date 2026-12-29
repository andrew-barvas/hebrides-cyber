// @vitest-environment node
// Passwords, keys and evidence dates: the customer and admin routes together,
// against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { addEngagementFunctions } from "@/__tests__/helpers/engagementFunctions";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => {
  const db: { current: null | { from: (t: string) => unknown; rpc: (name: string, args: Record<string, unknown>) => unknown } } = { current: null };
  return { auth: vi.fn(), requireAdmin: vi.fn(), db, client: { from: (t: string) => db.current!.from(t), rpc: (name: string, args: Record<string, unknown>) => db.current!.rpc(name, args) } };
});
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: h.client }));

import customer from "@/pages/api/engagements/[id]/handling";
import admin from "@/pages/api/admin/engagement-handling";
import patch from "@/pages/api/engagements/[id]/index";
import { updateEngagement } from "@/lib/engagements";
import contacts from "@/pages/api/engagements/[id]/contacts";
import scope from "@/pages/api/engagements/[id]/scope";
import windows from "@/pages/api/engagements/[id]/windows";

const EID = "e1000000-0000-4000-8000-000000000001";
const NONE = "e9000000-0000-4000-8000-000000000009";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  vi.stubEnv("EXPLOIT_SECOND_APPROVER", "");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  h.requireAdmin.mockReset().mockResolvedValue(null);
  db = fakeDb({
    users: [{ id: ADMIN, email: "first@example.test" }, { id: "admin-2", email: "second@example.test" }],
    engagements: [{ id: EID, owner: "o1", reference: "ENG-1", state: "in_window", expires_at: "2099-01-01T00:00:00Z", closed_at: null, aborted_at: null, evidence_retention_days: 365, evidence_deleted_at: null, created_by: ADMIN, details_changed_by: null, details_editors: [ADMIN], details_version: 0, approved_by: "admin-2", approved_at: "2026-12-01T00:00:00Z" }],
    engagement_scope_hosts: [{ engagement_id: EID, host: "a.example", included: true, removed_at: null }],
    engagement_secrets: [],
    audit_logs: [],
  });
  addEngagementFunctions(db.functions, (t) => (db.tables[t] ??= []));
  h.db.current = db;
});

async function call(handler: NextApiHandler, method: "GET" | "POST" | "PUT" | "PATCH", body?: object, query: Record<string, string> = { id: EID }) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}"), raw: String(res._getData()) };
}
async function asAdmin(method: "GET" | "POST", body: object = {}) {
  h.requireAdmin.mockResolvedValueOnce(ADMIN);
  return method === "GET" ? call(admin, "GET", undefined, { engagementId: EID }) : call(admin, "POST", { engagementId: EID, ...body });
}
const ADD = { action: "add", host: "A.example", label: "Standard user", username: "tester", secret: "Winter2026!" };
const actions = () => db.tables.audit_logs.map((a) => a.action);

describe("handing over a sign-in", () => {
  it("is never shown back to the customer, but our team can open it, on the record", async () => {
    const { status, json } = await call(customer, "POST", ADD);
    expect(status).toBe(201);
    const list = await call(customer, "GET");
    expect(list.json).toMatchObject({ canAdd: true, hosts: ["a.example"], secrets: [{ label: "Standard user", host: "a.example" }], approval: { secondPerson: true } });
    expect(list.raw).not.toMatch(/Winter|tester|enc:v1/);
    expect((await call(customer, "POST", { action: "open", secretId: json.id })).status).toBe(404);
    expect((await asAdmin("POST", { action: "open", secretId: json.id })).json).toEqual({ username: "tester", secret: "Winter2026!" });
    expect(actions()).toEqual(["engagement_secret.added", "engagement_secret.opened"]);
    expect(JSON.stringify(db.tables.audit_logs)).not.toMatch(/Winter|tester|Standard user/);
  });

  it("isn't opened, by either side, when the opening can't be recorded first", async () => {
    const ours = (await call(customer, "POST", ADD)).json.id;
    const found = (await asAdmin("POST", ADD)).json.id;
    db.failing.audit_logs = { message: "log detail" };
    for (const r of [await asAdmin("POST", { action: "open", secretId: ours }), await call(customer, "POST", { action: "open", secretId: found })]) {
      expect(r.status).toBe(500);
      expect(r.json.error).toMatch(/couldn't be recorded, so it wasn't opened/);
      expect(r.raw).not.toMatch(/Winter|tester|log detail/);
    }
  });

  it("records nothing for one that isn't there, and records an opening that then fails", async () => {
    expect((await asAdmin("POST", { action: "open", secretId: NONE })).status).toBe(404);
    expect(actions()).toEqual([]);
    const { json } = await call(customer, "POST", ADD);
    vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 8).toString("base64"));
    expect((await asAdmin("POST", { action: "open", secretId: json.id })).status).toBe(500);
    expect(actions()).toEqual(["engagement_secret.added", "engagement_secret.opened"]);
  });

  it.each([
    ["a system out of scope", { host: "b.example" }, 400],
    ["the password in the description", { label: "password is Winter2026!" }, 400],
    ["no password", { secret: "" }, 400],
  ])("refuses %s", async (_what, over, status) => {
    expect((await call(customer, "POST", { ...ADD, ...over })).status).toBe(status);
    expect(db.tables.engagement_secrets).toHaveLength(0);
  });

  it("stores nothing without an encryption key", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", "");
    expect((await call(customer, "POST", ADD)).status).toBe(503);
    expect((await asAdmin("POST", ADD)).status).toBe(503);
    expect(db.tables.engagement_secrets).toHaveLength(0);
  });

  it("can be erased once, and holds only so many", async () => {
    const { json } = await call(customer, "POST", ADD);
    expect((await call(customer, "POST", { action: "erase", secretId: json.id })).status).toBe(200);
    expect((await call(customer, "POST", { action: "erase", secretId: json.id })).status).toBe(409);
    expect((await asAdmin("POST", { action: "open", secretId: json.id })).status).toBe(404);
    db.tables.engagement_secrets = Array.from({ length: 50 }, (_, i) => ({ id: String(i), engagement_id: EID, erased_at: null }));
    expect((await call(customer, "POST", ADD)).status).toBe(409);
    expect((await asAdmin("POST", ADD)).status).toBe(409);
  });

  it("is over once the engagement has ended, even before the values are erased", async () => {
    const { json } = await call(customer, "POST", ADD);
    db.tables.engagements[0].expires_at = "2026-01-01T00:00:00Z";
    expect((await call(customer, "POST", ADD)).status).toBe(409);
    expect((await asAdmin("POST", { action: "open", secretId: json.id })).status).toBe(409);
    expect((await call(customer, "GET")).json).toMatchObject({ canAdd: false, evidence: { deleteOn: "2027-01-01T00:00:00.000Z" } });
  });

  it("is the owner's, from their own session; an admin's look is recorded", async () => {
    h.auth.mockResolvedValue({ ownerId: ADMIN, via: "session" });
    expect((await call(customer, "GET")).status).toBe(404);
    h.requireAdmin.mockResolvedValue(ADMIN);
    expect((await call(customer, "GET")).status).toBe(200);
    expect(actions()).toEqual(["engagement_evidence.viewed"]);
    expect((await call(customer, "POST", ADD)).status).toBe(403);
    expect((await call(customer, "PUT")).status).toBe(405);
  });

  it.each(["engagement_secrets", "engagement_scope_hosts"])("gives away nothing when %s fails", async (table) => {
    db.failing[table] = { message: "secret detail" };
    const r = await call(customer, "GET");
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
    expect((await call(customer, "POST", ADD)).status).toBe(500);
    expect((await asAdmin("POST", ADD)).status).toBe(500);
  });
});

describe("the admin side", () => {
  it("saves a found secret the customer can open", async () => {
    const { json } = await asAdmin("POST", ADD);
    expect((await call(customer, "POST", { action: "open", secretId: json.id })).json.secret).toBe("Winter2026!");
  });

  it("shows who set it up and who approved it, and sets the evidence date", async () => {
    expect((await asAdmin("GET")).json.approval).toMatchObject({ createdBy: "first@example.test", approvedBy: "second@example.test", yours: true, changedBy: [], required: false });
    db.tables.engagements[0].details_editors = [ADMIN, "admin-2"];
    expect((await asAdmin("GET")).json.approval).toMatchObject({ changedBy: ["second@example.test"], yours: true });
    // The customer is told whether it really was a second person.
    expect((await call(customer, "GET")).json.approval).toMatchObject({ secondPerson: false });
    expect((await asAdmin("POST", { action: "retention", days: 10 })).status).toBe(400);
    expect((await asAdmin("POST", { action: "retention", days: 90 })).status).toBe(200);
    expect((await asAdmin("GET")).json.evidence.days).toBe(90);
  });

  it("is for admins, and answers bad requests", async () => {
    expect((await call(admin, "GET", undefined, { engagementId: EID })).status).toBe(403);
    h.requireAdmin.mockResolvedValue(ADMIN);
    expect((await call(admin, "PUT")).status).toBe(405);
    expect((await call(admin, "GET", undefined, { engagementId: "x" })).status).toBe(400);
    expect((await call(admin, "GET", undefined, { engagementId: NONE })).status).toBe(404);
    expect((await asAdmin("POST", { ...ADD, host: "b.example" })).status).toBe(400);
    expect((await asAdmin("POST", { ...ADD, label: "password=hunter22" })).status).toBe(400);
    expect((await asAdmin("POST", { action: "erase", secretId: NONE })).status).toBe(409);
  });
});

describe("authorising with two people required", () => {
  beforeEach(() => {
    vi.stubEnv("EXPLOIT_SECOND_APPROVER", "true");
    Object.assign(db.tables.engagements[0], { state: "scoped", approved_by: null, approved_at: null });
  });

  it.each([
    ["the details", () => call(patch, "PATCH", { customerName: "Acme Ltd" })],
    ["the contacts", () => call(contacts, "PUT", { contacts: [{ kind: "emergency", name: "On call", email: "oncall@a.example" }] })],
    ["the testing windows", () => call(windows, "PUT", { windows: [] })],
    ["the scope", () => call(scope, "POST", { remove: ["a.example"] })],
  ])("refuses everyone who changed %s, not only the last", async (_what, change) => {
    const approve = async (who: string, more: object = {}) => {
      h.requireAdmin.mockResolvedValue(who);
      return (await call(patch, "PATCH", { to: "authorised", version: db.tables.engagements[0].details_version, ...more })).json.reason;
    };
    h.requireAdmin.mockResolvedValue("admin-2");
    expect((await change()).status).toBe(200);
    h.requireAdmin.mockResolvedValue("admin-3");
    expect((await change()).status).toBe(200);
    expect(db.tables.engagements[0]).toMatchObject({ details_changed_by: "admin-3", details_version: 2 });
    for (const who of [ADMIN, "admin-2", "admin-3"]) expect(await approve(who), who).toBe("second_approver_needed");
    expect(await approve("admin-4")).not.toBe("second_approver_needed");
    // Changing a detail and authorising in one request is still one person.
    expect(await approve("admin-4", { customerName: "Other Ltd" })).toBe("second_approver_needed");
  });

  it("refuses an approval of details that changed while it was being made", async () => {
    const approve = (version: number) => updateEngagement(h.client as never, EID, "scoped", { state: "authorised" }, version);
    db.tables.engagements[0].details_version = 2;
    expect(await approve(1)).toEqual({ status: "ok", data: null });
    expect(db.tables.engagements[0].state).toBe("scoped");
    expect(await approve(2)).toMatchObject({ data: { state: "authorised" } });
  });

  it.each([
    ["the contacts", () => call(contacts, "PUT", { contacts: [{ kind: "emergency", name: "On call", email: "oncall@a.example" }] })],
    ["the testing windows", () => call(windows, "PUT", { windows: [] })],
    ["the scope", () => call(scope, "POST", { remove: ["a.example"] })],
  ])("changes nothing when it is authorised just before %s are saved", async (_what, change) => {
    h.requireAdmin.mockResolvedValue("admin-2");
    const rpc = db.rpc;
    db.rpc = (name, args) => {
      db.tables.engagements[0].state = "authorised";
      return rpc(name, args);
    };
    const before = JSON.stringify(db.tables.engagement_scope_hosts);
    expect((await change()).status).toBe(409);
    expect(JSON.stringify(db.tables.engagement_scope_hosts)).toBe(before);
    expect(db.tables.engagement_contacts ?? []).toEqual([]);
    expect(actions()).toEqual([]);
  });

  it("refuses whoever set it up, and gets past that for someone else", async () => {
    h.requireAdmin.mockResolvedValue(ADMIN);
    expect((await call(patch, "PATCH", { to: "authorised", version: 0 })).json.reason).toBe("second_approver_needed");
    h.requireAdmin.mockResolvedValue("admin-2");
    expect((await call(patch, "PATCH", { to: "authorised", version: 0 })).json.reason).toBe("contract_not_signed");
  });
});

describe("closing", () => {
  it("erases every secret at once", async () => {
    await call(customer, "POST", ADD);
    db.tables.engagements[0].state = "reported";
    h.requireAdmin.mockResolvedValue(ADMIN);
    expect((await call(patch, "PATCH", { to: "closed" })).status).toBe(200);
    expect(db.tables.engagement_secrets[0]).toMatchObject({ secret_sealed: null, username_sealed: null, erased_at: expect.any(String) });
  });
});
