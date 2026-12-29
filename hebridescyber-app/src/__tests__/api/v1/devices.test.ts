// GET /api/v1/devices: read-only patch status, over an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { deviceListSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rate: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));

import handler from "@/pages/api/v1/devices";

const ME = "11111111-1111-4111-8111-111111111111";
const key = mintApiKey();
const at = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
const item = (title: string) => ({ kind: "cve", key: title, title, subject: "openssl", severity: "high", since: "2026-12-01", sinceBasis: "cve_published", dueBy: "2026-12-15", overdue: true, detail: null });
const device = (id: string, over = {}) => ({
  id, owner: ME, name: id, token_hash: "never-shown", token_prefix: "hcd_abc", created_at: at(-30), revoked_at: null, last_seen_at: at(0), token_expires_at: at(300),
  hostname: `${id}.local`, os_family: "linux", os_name: "Ubuntu", os_version: "24.04", agent_version: "1.0.0", patch_status: "fails",
  evaluation: { status: "fails", summary: "2 updates are overdue.", overdue: [item("CVE-1"), item("CVE-2")], dueSoon: [item("CVE-3")], gaps: ["No CVE check yet"], evaluatedAt: at(0), pendingFirstSeen: {}, counts: { software: 10, pendingUpdates: 3, securityUpdates: 2, cves: 1 } },
  ...over,
});

function seed(devices: Array<Record<string, unknown>>, plan = "pro") {
  m.db = memoryDb({
    api_keys: [{ id: "k1", owner: ME, key_hash: key.key_hash, revoked_at: null, scopes: ["devices:read"] }],
    subscriptions: [{ id: "sub", owner: ME, plan, status: "active" }],
    users: [{ id: ME, is_admin: false }],
    agent_devices: devices,
  });
}
async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, headers: { authorization: `Bearer ${key.plaintext}` } });
  await handler(req, res);
  return res;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

beforeEach(() => {
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/v1/devices", () => {
  it("lists each device with its patch status and what is overdue", async () => {
    seed([device("a"), device("b", { owner: "someone-else" }), device("c", { revoked_at: at(-1) })]);
    const res = await call();
    expect(res.statusCode).toBe(200);
    expectContract(deviceListSchema, json(res));
    expect(json(res).count).toBe(1);
    expect(json(res).devices[0]).toMatchObject({ id: "a", hostname: "a.local", os: { family: "linux", name: "Ubuntu", version: "24.04" }, status: "fails", overdue_count: 2, due_soon_count: 1, gaps: ["No CVE check yet"] });
    expect(json(res).devices[0].overdue[0]).toEqual({ kind: "cve", title: "CVE-1", subject: "openssl", severity: "high", due_by: "2026-12-15" });
    expect(res._getData()).not.toMatch(/token|never-shown|hcd_abc/);
  });

  it("gives the protections of a device that sent them, and null for one that didn't", async () => {
    const posture = { items: [{ id: "firewall", state: "problem", detail: "ufw is off" }, { id: "antivirus", state: "unknown", detail: null }], administrators: 2, started_at: at(-3), restart_needed: false, disks: [{ name: "/", total_mb: 40000, used_percent: 61 }], open_ports: [{ protocol: "tcp", port: 22, program: "sshd" }] };
    seed([device("a", { posture }), device("b")]);
    const res = await call();
    expectContract(deviceListSchema, json(res));
    const [a, b] = json(res).devices;
    expect(a.protection).toMatchObject({ problem_count: 1, administrators: 2, items: [{ id: "firewall", label: "Firewall", state: "problem" }, { id: "antivirus", state: "unknown", fix: null }] });
    expect(b.protection).toBeNull();
  });

  it("never calls a device that has gone quiet, or never reported, up to date", async () => {
    seed([device("quiet", { last_seen_at: at(-60), patch_status: "passes" }), device("new", { last_seen_at: null, evaluation: null, patch_status: "unknown" }), device("lapsed", { token_expires_at: at(-1), patch_status: "passes" })]);
    const res = await call();
    expectContract(deviceListSchema, json(res));
    const by = Object.fromEntries(json(res).devices.map((d: { id: string }) => [d.id, d]));
    expect([by.quiet.status, by.new.status, by.lapsed.status]).toEqual(["stale", "never_reported", "token_expired"]);
    expect([by.new.overdue_count, by.new.due_soon_count, by.new.evaluated_at]).toEqual([null, null, null]);
  });

  it("needs a Pro plan, and is an error when the plan or the devices can't be read", async () => {
    seed([device("a")], "basic");
    const denied = await call();
    expect([denied.statusCode, json(denied).code]).toEqual([403, "plan_required"]);
    for (const table of ["subscriptions", "agent_devices"]) {
      seed([device("a")]);
      m.db!.fail({ table, op: "select", message: "down" });
      expect((await call()).statusCode, table).toBe(500);
    }
  });

  it("only reads", async () => {
    seed([]);
    expect((await call("POST")).statusCode).toBe(405);
    expect((await call("DELETE")).statusCode).toBe(405);
  });
});
