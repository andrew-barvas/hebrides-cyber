// The engagement scope and events, before Exploit is launched: chosen only by an
// account that has an engagement, and never named to anyone else.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null } }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: async () => ({ ownerId: "11111111-1111-4111-8111-111111111111", via: "session" }),
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/ownership", () => ({ validateNoSsrf: vi.fn(async () => {}) }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import keys from "@/pages/api/keys";
import webhooks from "@/pages/api/webhooks";

const ME = "11111111-1111-4111-8111-111111111111";
const HOOK = "aaaaaaaa-1111-4111-8111-111111111111";
const seed = (engagementOwner: string) => {
  holder.db = memoryDb({
    engagements: [{ id: "e1", owner: engagementOwner }],
    api_keys: [{ id: "k1", owner: ME, name: "CI", key_hash: "h", key_prefix: "p", revoked_at: null, created_at: "2026-12-01T00:00:00Z", scopes: ["scans:read"] }],
    webhooks: [{ id: HOOK, owner: ME, url: "https://hooks.example.test/a", events: ["scan.completed"], failure_count: 0, created_at: "2026-12-01T00:00:00Z" }],
    subscriptions: [{ id: "s", owner: ME, plan: "pro", status: "active" }], users: [{ id: ME, is_admin: false }], audit_logs: [],
  });
};
async function call(handler: NextApiHandler, method: RequestMethod, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), text: String(res._getData()), json: res._getJSONData() as Record<string, unknown> };
}

const CHOICES = [
  ["a new key", keys, "POST", { name: "SIEM" }, "scopes", "engagements:read"],
  ["an existing key", keys, "PATCH", { id: "k1" }, "scopes", "engagements:read"],
  ["a new webhook", webhooks, "POST", { url: "https://hooks.example.test/b" }, "events", "engagement.report_published"],
  ["an existing webhook", webhooks, "PATCH", { id: HOOK }, "events", "engagement.finding_confirmed"],
] as const;

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe.each(CHOICES)("%s", (_what, handler, method, body, field, word) => {
  it("can choose it when the account has an engagement", async () => {
    seed(ME);
    const r = await call(handler, method, { ...body, [field]: [word] });
    expect(r.status).toBeLessThan(300);
    expect(r.json[field]).toEqual([word]);
  });

  it("is refused in the words used for one that doesn't exist, when it has none", async () => {
    seed("someone-else");
    const before = JSON.stringify([holder.db!.rows("api_keys"), holder.db!.rows("webhooks")]);
    const refused = await call(handler, method, { ...body, [field]: [word] });
    const unknown = await call(handler, method, { ...body, [field]: ["no.such:thing"] });
    expect(refused.status).toBe(400);
    expect([refused.status, refused.text]).toEqual([unknown.status, unknown.text]);
    expect(refused.text).not.toMatch(/engagement/);
    expect(JSON.stringify([holder.db!.rows("api_keys"), holder.db!.rows("webhooks")])).toBe(before);
  });

  it("isn't decided by a failed read", async () => {
    seed(ME);
    holder.db!.fail({ table: "engagements", op: "select", message: "secret column" });
    const r = await call(handler, method, { ...body, [field]: [word] });
    expect(r.status).toBe(500);
    expect(r.text).not.toContain("secret column");
  });
});

describe.each([["keys", keys], ["webhooks", webhooks]] as const)("GET %s", (_n, handler) => {
  it("tells the screen to offer them only to an account with an engagement", async () => {
    seed(ME);
    expect((await call(handler, "GET")).json.engagement_options).toBe(true);
    seed("someone-else");
    expect((await call(handler, "GET")).text).not.toMatch(/engagement/);
  });

  it("still lists when that can't be read, without them", async () => {
    seed(ME);
    holder.db!.fail({ table: "engagements", op: "select", message: "down" });
    const r = await call(handler, "GET");
    expect([r.status, r.json.engagement_options]).toEqual([200, undefined]);
    expect(console.error).toHaveBeenCalled();
  });
});
