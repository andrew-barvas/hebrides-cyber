// @vitest-environment node
// /api/account/push: the devices a person gets urgent alerts on.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: { current: null as unknown }, send: vi.fn(), keys: vi.fn(), limit: vi.fn(), sessions: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (t: string) => (m.db.current as MemoryDb["client"]).from(t), rpc: (_fn: string, a: { p_user: string }) => m.sessions(a.p_user) },
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit }));
vi.mock("@/lib/webPush", async (orig) => ({ isPushAddress: (await orig<typeof import("@/lib/webPush")>()).isPushAddress, sendPush: m.send, pushKeys: m.keys }));
import handler from "@/pages/api/account/push";

const ME = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER = "aaaaaaaa-0000-4000-8000-000000000002";
const HERE = "11111111-0000-4000-8000-000000000001";
const THERE = "11111111-0000-4000-8000-000000000002";
const PHONE = "22222222-0000-4000-8000-000000000001";
const THEIRS = "22222222-0000-4000-8000-000000000002";
const KEYS = { p256dh: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]).toString("base64url"), auth: Buffer.alloc(16, 1).toString("base64url") };
const NEW = { endpoint: "https://fcm.googleapis.com/fcm/send/new", ...KEYS };
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
let db: MemoryDb;

async function call(method: RequestMethod, body: object = {}, claims: object = { session_id: HERE }) {
  const token = `h.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.s`;
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, headers: { authorization: `Bearer ${token}`, "user-agent": CHROME } });
  await handler(req, res);
  return { status: res._getStatusCode(), text: String(res._getData()), body: res._getJSONData() as Record<string, unknown> };
}
const mine = () => db.rows("push_devices").filter((d) => d.owner === ME);

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: ME, via: "session" });
  m.send.mockReset().mockResolvedValue("sent");
  m.keys.mockReset().mockReturnValue({ publicKey: "PUB", privateKey: "PRIV" });
  m.limit.mockReset().mockResolvedValue({ allowed: true });
  m.sessions.mockReset().mockImplementation(async (user: string) => ({ data: user === ME ? [{ id: HERE }, { id: THERE }] : [], error: null }));
  db = memoryDb({
    push_devices: [
      { id: PHONE, owner: ME, session_id: THERE, endpoint: "https://fcm.googleapis.com/fcm/send/phone", ...KEYS, device: "Chrome on Android", created_at: "2026-12-01T00:00:00Z" },
      { id: THEIRS, owner: OTHER, session_id: "33333333-0000-4000-8000-000000000001", endpoint: "https://fcm.googleapis.com/fcm/send/theirs", ...KEYS, device: "Safari on Mac", created_at: "2026-12-01T00:00:00Z" },
    ],
    subscriptions: [{ id: "x", owner: ME, plan: "basic", status: "active" }],
    audit_logs: [],
  });
  m.db.current = db.client;
});

describe("/api/account/push", () => {
  it("lists the person's own devices, without the address or keys that reach them", async () => {
    const { status, body, text } = await call("GET");
    expect(status).toBe(200);
    expect(body).toEqual({ available: true, public_key: "PUB", devices: [{ id: PHONE, device: "Chrome on Android", added: "2026-12-01T00:00:00Z", current: false }] });
    expect(text).not.toMatch(/fcm|PRIV|p256dh/);
  });

  it("says it isn't available, and does nothing, without our keys", async () => {
    m.keys.mockReturnValue(null);
    expect((await call("GET")).body).toEqual({ available: false, devices: [] });
    expect((await call("PUT", NEW)).status).toBe(503);
    expect(mine()).toHaveLength(1);
  });

  it("switches this browser on, once however often it asks", async () => {
    expect((await call("PUT", NEW)).status).toBe(200);
    expect((await call("PUT", { ...NEW, endpoint: `${NEW.endpoint}er` })).status).toBe(200);
    expect(mine().filter((d) => d.session_id === HERE)).toEqual([expect.objectContaining({ endpoint: `${NEW.endpoint}er`, device: "Chrome on Windows" })]);
    expect((await call("GET")).body.devices).toContainEqual(expect.objectContaining({ device: "Chrome on Windows", current: true }));
    expect(db.rows("audit_logs")[0]).toMatchObject({ action: "push.enabled", owner: ME });
    expect(JSON.stringify(db.rows("audit_logs"))).not.toContain("fcm");
  });

  it("moves a shared browser to whoever is signed in now", async () => {
    expect((await call("PUT", { ...NEW, endpoint: "https://fcm.googleapis.com/fcm/send/theirs" })).status).toBe(200);
    expect(db.rows("push_devices").filter((d) => d.owner === OTHER)).toEqual([]);
  });

  it.each([
    ["somewhere that isn't a push service", { ...NEW, endpoint: "https://169.254.169.254/latest" }],
    ["a key of the wrong size", { ...NEW, p256dh: "AAAA" }],
    ["no secret", { endpoint: NEW.endpoint, p256dh: NEW.p256dh }],
  ])("refuses %s", async (_what, body) => {
    expect((await call("PUT", body)).status).toBe(400);
    expect(mine()).toHaveLength(1);
  });

  it("needs a paid plan, a real sign-in, and room for one more", async () => {
    db.rows("subscriptions")[0].status = "canceled";
    expect((await call("PUT", NEW)).status).toBe(403);
    db.rows("subscriptions")[0].status = "active";
    expect((await call("PUT", NEW, {})).status).toBe(400);
    for (let i = 1; i < 10; i++) db.rows("push_devices").push({ ...mine()[0], id: `d${i}`, endpoint: `https://fcm.googleapis.com/${i}` });
    expect((await call("PUT", NEW)).status).toBe(409);
    m.auth.mockResolvedValue({ ownerId: ME, via: "api_key" });
    expect((await call("GET")).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call("GET")).status).toBe(401);
  });

  it("sends a test to one of their own, and to nobody else's", async () => {
    expect(await call("POST", { id: PHONE })).toMatchObject({ status: 200 });
    expect(m.send).toHaveBeenCalledWith(expect.objectContaining({ id: PHONE }), { url: "/dashboard/alerts" });
    expect((await call("POST", { id: THEIRS })).status).toBe(404);
    expect(m.send).toHaveBeenCalledTimes(1);
  });

  it("says when a test didn't get there, and forgets a device that has gone", async () => {
    m.send.mockResolvedValue("failed");
    expect((await call("POST", { id: PHONE })).status).toBe(502);
    expect(mine()).toHaveLength(1);
    m.send.mockResolvedValue("gone");
    expect((await call("POST", { id: PHONE })).status).toBe(410);
    expect(mine()).toHaveLength(0);
  });

  it("switches off one of their own, on any plan, and nobody else's", async () => {
    db.rows("subscriptions")[0].status = "canceled";
    expect((await call("DELETE", { id: THEIRS })).status).toBe(404);
    expect((await call("DELETE", { id: PHONE })).status).toBe(200);
    expect(db.rows("push_devices").map((d) => d.id)).toEqual([THEIRS]);
  });

  it("leaves out and forgets a device that has signed out", async () => {
    m.sessions.mockResolvedValue({ data: [{ id: HERE }], error: null });
    expect((await call("GET")).body.devices).toEqual([]);
    expect(mine()).toHaveLength(0);
  });
});
