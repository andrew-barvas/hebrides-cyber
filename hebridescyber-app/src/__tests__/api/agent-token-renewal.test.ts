// A device's token over its life, through the real route and an in-memory
// database: renewed at each report, never lost with an answer, refused after
// 30 silent days, and a copy of an old one noticed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { hashDeviceToken, issueNextToken, mintDeviceToken } from "@/lib/deviceAgent/tokens";
import { windowsInventory } from "@/lib/deviceAgent/testFixtures";

const m = vi.hoisted(() => ({ db: null as unknown as ReturnType<typeof fakeDb>, limit: vi.fn(), email: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: { from: (t: string) => m.db.from(t), rpc: (n: string, a: Record<string, unknown>) => m.db.rpc(n, a) } }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit, getClientIp: () => "203.0.113.9" }));
vi.mock("@/lib/deviceAgent/access", () => ({ deviceAgentGate: async () => "ok" }));
vi.mock("@/lib/assetRegister/store", () => ({ syncDevice: vi.fn() }));
vi.mock("@/lib/email", async (o) => ({ ...(await o<typeof import("@/lib/email")>()), sendEmail: m.email }));

import handler, { DEVICE_POLICY } from "@/pages/api/agent/inventory";

const DAY = 24 * 60 * 60 * 1000;
const START = Date.parse("2027-01-10T09:00:00.000Z");
const first = mintDeviceToken();
const device = () => m.db.tables.agent_devices[0];
const at = (ms: number) => vi.setSystemTime(new Date(START + ms));

async function report(token: string, renews = true) {
  const headers: Record<string, string> = { "content-type": "application/json", authorization: `Bearer ${token}`, ...(renews ? { "agent-token-renewal": "1" } : {}) };
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", headers, body: windowsInventory() as unknown as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), next: (res._getJSONData() as { new_token?: string }).new_token, cache: res.getHeader("Cache-Control") };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  at(0);
  m.limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.email.mockReset().mockResolvedValue({ ok: true });
  m.db = fakeDb({
    agent_devices: [{ id: "dev-1", owner: "o1", name: "Reception PC", token_hash: first.token_hash, token_prefix: first.token_prefix, token_issued_at: new Date(START).toISOString(), token_expires_at: new Date(START + 30 * DAY).toISOString(), revoked_at: null, pending_first_seen: {} }],
    agent_retired_tokens: [],
    users: [{ id: "o1", email: "owner@example.test" }],
  });
  // As migration 127's function does; the real one is tested in tests/db.
  m.db.functions.promote_agent_token = ({ p_device, p_next_hash }) => {
    const d = m.db.tables.agent_devices.find((r) => r.id === p_device && r.next_token_hash === p_next_hash && !r.revoked_at);
    if (!d) return false;
    m.db.tables.agent_retired_tokens.push({ token_hash: d.token_hash, device_id: d.id, retired_at: new Date().toISOString() });
    Object.assign(d, { token_hash: d.next_token_hash, token_prefix: d.next_token_prefix, token_issued_at: d.next_token_issued_at, next_token_hash: null, next_token_prefix: null, next_token_issued_at: null });
    return true;
  };
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("a device's token", () => {
  it("is replaced at each report, with only hashes stored", async () => {
    let token = first.plaintext;
    for (let day = 0; day < 40; day++) {
      at(day * DAY);
      const r = await report(token);
      expect(r).toMatchObject({ status: 200, cache: "no-store" });
      expect(r.next).toBeDefined();
      token = r.next!;
    }
    expect(device().token_hash).not.toBe(first.token_hash);
    expect(device().next_token_hash).toBe(hashDeviceToken(token));
    expect(JSON.stringify(m.db.tables)).not.toContain(token);
    expect(Date.parse(String(device().token_issued_at))).toBe(START + 38 * DAY);
  });

  it("survives a lost answer: the old token works until the new one is used", async () => {
    const lost = (await report(first.plaintext)).next!;
    const again = await report(first.plaintext);
    expect(again.status).toBe(200);
    expect(again.next).not.toBe(lost);
    expect((await report(lost)).status).toBe(401);
    expect((await report(again.next!)).status).toBe(200);
    expect(m.email).not.toHaveBeenCalled();
  });

  it("stays as it is for an agent that can't keep a new one", async () => {
    for (let day = 0; day < 60; day += 5) {
      at(day * DAY);
      expect(await report(first.plaintext, false)).toMatchObject({ status: 200, next: undefined });
    }
    expect(device().token_hash).toBe(first.token_hash);
  });

  it("lapses after 30 days without a report, counted by our clock", async () => {
    const { next } = await report(first.plaintext);
    at(30 * DAY - 1000);
    expect((await report(next!)).status).toBe(200);
    at(60 * DAY - 1000);
    expect((await report(next!)).status).toBe(401);
    expect(m.email).not.toHaveBeenCalled();
  });

  it("still works for an hour after it was replaced, but earns no new one", async () => {
    const { next } = await report(first.plaintext);
    await report(next!);
    at(59 * 60 * 1000);
    expect(await report(first.plaintext)).toMatchObject({ status: 200, next: undefined });
    expect(m.email).not.toHaveBeenCalled();
  });

  it("warns the owner once a day when a replaced one comes back, and refuses it", async () => {
    const { next } = await report(first.plaintext);
    await report(next!);
    at(DAY);
    for (let i = 0; i < 3; i++) expect((await report(first.plaintext)).status).toBe(401);
    expect(m.email).toHaveBeenCalledTimes(1);
    expect(m.email.mock.calls[0][0]).toMatchObject({ to: "owner@example.test", subject: "An old device token was used" });
    expect(m.db.tables.audit_logs).toHaveLength(1);
    expect(m.db.tables.audit_logs[0]).toMatchObject({ action: "agent_device.token_reused", resource_id: "dev-1" });
    at(2 * DAY + 1000);
    await report(first.plaintext);
    expect(m.email).toHaveBeenCalledTimes(2);
  });

  it("notices when a copy was used first: the real device's token is then the replaced one", async () => {
    const thief = (await report(first.plaintext)).next!;
    await report(thief);
    at(DAY);
    expect((await report(first.plaintext)).status).toBe(401);
    expect(m.email).toHaveBeenCalledTimes(1);
  });

  it("no warning for a revoked device, whichever token is used", async () => {
    const { next } = await report(first.plaintext);
    await report(next!);
    device().revoked_at = "2027-01-10T10:00:00.000Z";
    at(DAY);
    for (const t of [first.plaintext, next!]) expect((await report(t)).status).toBe(401);
    expect(m.email).not.toHaveBeenCalled();
  });

  it("keeps the report when renewal fails, and never answers 401 for a database error", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const { next } = await report(first.plaintext);
    m.db.failing.promote_agent_token = { message: "down" };
    expect((await report(next!)).status).toBe(500);
    delete m.db.failing.promote_agent_token;
    m.db.failing.agent_retired_tokens = { message: "down" };
    expect((await report(mintDeviceToken().plaintext)).status).toBe(500);
    error.mockRestore();
  });

  it("limits the device, not only each token", async () => {
    m.limit.mockImplementation(async (_key: string, name: string) => ({ allowed: name !== "agent-inventory-device", retryAfterSeconds: 60 }));
    expect((await report(first.plaintext)).status).toBe(429);
    expect(m.limit).toHaveBeenLastCalledWith("dev-1", "agent-inventory-device", DEVICE_POLICY);
  });

  it("issues nothing to a token that stopped being the device's own meanwhile", async () => {
    device().token_hash = "0".repeat(64);
    expect(await issueNextToken(m.db as never, "dev-1", first.plaintext, new Date())).toBeNull();
  });
});
