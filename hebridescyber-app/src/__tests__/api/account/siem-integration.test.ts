// Connections to a customer's own monitoring system: whose, on which plan, what
// is stored, and what turning the activity log on and off does to its place.
import type { NextApiRequest, NextApiResponse } from "next";
import { createMocks } from "node-mocks-http";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { decryptSecret } from "@/lib/credentialEncryption";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, validateMock, auditMock, holder } = vi.hoisted(() => ({ authMock: vi.fn(), validateMock: vi.fn(), auditMock: vi.fn(), holder: { client: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { from: (t: string) => (holder.client as { from: (t: string) => unknown }).from(t) } }));
vi.mock("@/lib/siemIntegration", async (orig) => ({ ...(await orig<object>()), validateSiemWebhook: validateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));

import handler from "@/pages/api/account/siem-integration";

const ID = "7d0c5d0e-1b7e-4a3c-9d57-0f6f3f5a1c11";
const THEIRS = "7d0c5d0e-1b7e-4a3c-9d57-0f6f3f5a1c22";
const FROM = "2026-12-01T00:00:00.000Z";
const HOOK = "https://siem.example.com/hook";
let db: MemoryDb;

const row = (over: Record<string, unknown> = {}) => ({ id: ID, owner: "owner-1", name: "SOC", type: "webhook", endpoint: HOOK, auth_header: "enc:v1:a:b:c", format: "json", event_types: ["scan.completed"], enabled: true, last_sent: null, last_error: null, failing_since: null, activity_from: null, activity_cursor: null, created_at: FROM, ...over });
function seed(rows: Array<Record<string, unknown>>, plan = "agency") {
  db = memoryDb({ siem_integrations: rows, subscriptions: [{ owner: "owner-1", plan, status: "active" }], users: [{ id: "owner-1", is_admin: false }] });
  holder.client = db.client;
}
async function call(method: string, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "GET", body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res.statusCode, json: (res as unknown as { _getJSONData(): { integrations: Array<{ id: string }> } })._getJSONData() };
}
const rows = () => db.rows("siem_integrations");
const add = (over: Record<string, unknown> = {}) => call("POST", { type: "webhook", name: "SOC 2", endpoint: HOOK, ...over });

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
  validateMock.mockReset().mockResolvedValue({ ok: true });
  auditMock.mockReset();
  seed([row(), row({ id: THEIRS, owner: "owner-2" })]);
});

describe("/api/account/siem-integration", () => {
  it("needs someone signed in, and a method it knows", async () => {
    expect((await call("PUT")).status).toBe(405);
    authMock.mockResolvedValue(null);
    expect((await call("GET")).status).toBe(401);
  });

  it("can be read but not changed with an API key", async () => {
    authMock.mockResolvedValue({ ownerId: "owner-1", via: "key", scopes: [] });
    expect((await call("GET")).status).toBe(200);
    for (const [method, body] of [["POST", { type: "webhook", endpoint: HOOK }], ["PATCH", { id: ID, enabled: false }], ["DELETE", { id: ID }]] as const) expect((await call(method, body)).status).toBe(403);
    expect(rows()).toHaveLength(2);
    expect(rows()[0].enabled).toBe(true);
  });

  it("lists only the caller's, without the sign-in header or the place in the log", async () => {
    const { json } = await call("GET");
    expect(json.integrations.map((i: { id: string }) => i.id)).toEqual([ID]);
    expect(json.integrations[0]).not.toHaveProperty("auth_header");
    expect(json.integrations[0]).not.toHaveProperty("activity_cursor");
  });

  it("counts what waits for each, and says it can't tell rather than none", async () => {
    const now = new Date().toISOString();
    db = memoryDb({ siem_integrations: [row()], siem_waiting: [{ integration_id: ID, created_at: now }, { integration_id: ID, created_at: FROM.replace("2026", "2025") }, { integration_id: THEIRS, created_at: now }] });
    holder.client = db.client;
    expect((await call("GET")).json.integrations[0]).toMatchObject({ waiting: 1 });
    db.fail({ table: "siem_waiting", op: "select", message: "down" });
    const r = await call("GET");
    expect(r.status).toBe(200);
    expect(r.json.integrations[0]).toMatchObject({ waiting: null });
  });

  it("says so before the migration, and hides any other database error", async () => {
    db.fail({ table: "siem_integrations", op: "select", code: "42703", message: "column does not exist", once: true });
    expect((await call("GET")).status).toBe(503);
    db.fail({ table: "siem_integrations", op: "select", message: "relation secret_name" });
    const r = await call("GET");
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.json)).not.toContain("secret_name");
  });

  describe("adding one", () => {
    it("tests it, seals the header, and starts the activity log only when asked", async () => {
      const r = await add({ authHeader: "Bearer abc" });
      expect(r.status).toBe(201);
      expect(JSON.stringify(r.json)).not.toMatch(/abc|enc:v1/);
      expect(validateMock).toHaveBeenCalledWith(HOOK, "Bearer abc", "json");
      const saved = rows().find((x) => x.name === "SOC 2")!;
      expect(saved).toMatchObject({ owner: "owner-1", event_types: ["scan.completed"], activity_from: null });
      expect(saved.auth_header).toMatch(/^enc:v1:/);
      expect(decryptSecret(saved.auth_header as string)).toBe("Bearer abc");
      expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "siem_integration.created", metadata: { type: "webhook", endpoint: HOOK, activity: false } }));

      await add({ name: "SOC 3", eventTypes: [], activity: true });
      expect(rows().find((x) => x.name === "SOC 3")!.activity_from).toEqual(expect.any(String));
    });

    it.each([
      ["an unknown type", { type: "carrier-pigeon" }, 400],
      ["an empty address", { endpoint: "" }, 400],
      ["syslog, which nothing can deliver", { type: "syslog", endpoint: "syslog.example.com:514" }, 400],
      ["an event that is never sent", { eventTypes: ["finding.new"] }, 400],
      ["nothing to send", { eventTypes: [] }, 400],
      ["a name already used", { name: "SOC" }, 409],
    ])("refuses %s", async (_, over, status) => {
      expect((await add(over)).status).toBe(status);
      expect(rows()).toHaveLength(2);
      expect(auditMock).not.toHaveBeenCalled();
    });

    it("stores nothing its test event can't reach", async () => {
      validateMock.mockResolvedValue({ ok: false, error: "private address" });
      expect((await add()).status).toBe(400);
      expect(rows()).toHaveLength(2);
    });

    it("needs the Agency plan, and never takes an unread plan for no plan", async () => {
      seed([], "pro");
      expect((await add()).status).toBe(403);
      seed([]);
      db.fail({ table: "subscriptions", op: "select", message: "down" });
      expect((await add()).status).toBe(500);
      expect(rows()).toHaveLength(0);
    });

    it("won't keep a header it can't encrypt, or a sixth connection", async () => {
      vi.stubEnv("CREDENTIALS_ENC_KEY", "");
      expect((await add({ authHeader: "Bearer abc" })).status).toBe(503);
      seed(Array.from({ length: 5 }, (_, i) => row({ id: `id-${i}`, name: `n${i}` })));
      expect((await add()).status).toBe(409);
    });
  });

  describe("changing one", () => {
    it("changes only what was sent, and records it", async () => {
      expect((await call("PATCH", { id: ID, enabled: false })).status).toBe(200);
      expect(rows()[0]).toMatchObject({ enabled: false, name: "SOC", auth_header: "enc:v1:a:b:c", event_types: ["scan.completed"] });
      expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "siem_integration.updated", metadata: { enabled: false } }));
    });

    it("can't reach another account's, or a bad id", async () => {
      expect((await call("PATCH", { id: THEIRS, enabled: false })).status).toBe(404);
      expect(rows()[1].enabled).toBe(true);
      expect((await call("PATCH", { id: "nope", enabled: false })).status).toBe(400);
    });

    it("starts the activity log afresh when turned on, and keeps its place when it already is", async () => {
      seed([row({ activity_cursor: "old", failing_since: FROM })]);
      await call("PATCH", { id: ID, activity: true });
      expect(rows()[0]).toMatchObject({ activity_cursor: null, failing_since: null, activity_from: expect.any(String) });
      seed([row({ activity_from: FROM, activity_cursor: "here" })]);
      await call("PATCH", { id: ID, activity: true });
      expect(rows()[0]).toMatchObject({ activity_from: FROM, activity_cursor: "here" });
      await call("PATCH", { id: ID, activity: false });
      expect(rows()[0]).toMatchObject({ activity_from: null, activity_cursor: null });
    });

    it("turns the activity log on only on the Agency plan, but always lets it be turned off", async () => {
      seed([row()], "pro");
      expect((await call("PATCH", { id: ID, activity: true })).status).toBe(403);
      seed([row({ activity_from: FROM })], "pro");
      expect((await call("PATCH", { id: ID, activity: false })).status).toBe(200);
    });

    it("sends a test to the saved address with the saved header, and records how it went", async () => {
      seed([row({ last_error: "HTTP 503", failing_since: FROM })]);
      expect((await call("PATCH", { id: ID, test: true, enabled: false })).status).toBe(200);
      expect(validateMock).toHaveBeenCalledWith(HOOK, "enc:v1:a:b:c", "json");
      expect(rows()[0]).toMatchObject({ enabled: true, last_error: null, failing_since: null, last_sent: expect.any(String) });
      validateMock.mockResolvedValue({ ok: false, error: "HTTP 401" });
      const r = await call("PATCH", { id: ID, test: true });
      expect(r.status).toBe(400);
      expect(JSON.stringify(r.json)).toContain("HTTP 401");
      expect(rows()[0]).toMatchObject({ last_error: "HTTP 401", failing_since: expect.any(String) });
    });

    it("tests only the caller's own, and only on the Agency plan", async () => {
      expect((await call("PATCH", { id: THEIRS, test: true })).status).toBe(404);
      seed([row()], "pro");
      expect((await call("PATCH", { id: ID, test: true })).status).toBe(403);
      expect(validateMock).not.toHaveBeenCalled();
    });

    it("stops after too many test events in an hour", async () => {
      authMock.mockResolvedValue({ ownerId: "owner-busy", via: "session" });
      db = memoryDb({ siem_integrations: [row({ owner: "owner-busy" })], subscriptions: [{ owner: "owner-busy", plan: "agency", status: "active" }], users: [{ id: "owner-busy", is_admin: false }] });
      holder.client = db.client;
      for (let i = 0; i < 60; i++) await call("PATCH", { id: ID, test: true });
      expect((await call("PATCH", { id: ID, test: true })).status).toBe(429);
      expect(validateMock).toHaveBeenCalledTimes(60);
    });

    it("never sends a saved header to a new address", async () => {
      seed([row({ last_error: "HTTP 503", failing_since: FROM })]);
      expect((await call("PATCH", { id: ID, endpoint: "https://other.example.com" })).status).toBe(400);
      expect(validateMock).not.toHaveBeenCalled();
      expect((await call("PATCH", { id: ID, endpoint: "https://other.example.com", authHeader: "Bearer new" })).status).toBe(200);
      expect(validateMock).toHaveBeenCalledWith("https://other.example.com", "Bearer new", "json");
      expect(decryptSecret(rows()[0].auth_header as string)).toBe("Bearer new");
      expect(rows()[0]).toMatchObject({ last_error: null, failing_since: null });
    });
  });

  it("removes only the caller's, and records nothing when that fails", async () => {
    await call("DELETE", { id: THEIRS });
    expect(rows()).toHaveLength(2);
    auditMock.mockReset();
    db.fail({ table: "siem_integrations", op: "delete", message: "boom", once: true });
    expect((await call("DELETE", { id: ID })).status).toBe(500);
    expect(auditMock).not.toHaveBeenCalled();
    expect((await call("DELETE", { id: ID })).status).toBe(200);
    expect(rows().map((r) => r.id)).toEqual([THEIRS]);
  });
});
