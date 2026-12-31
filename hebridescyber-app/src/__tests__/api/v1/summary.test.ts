// GET /api/v1/summary: the real key and scope check over an in-memory
// database, with only the figures themselves made up.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { errorSchema, summarySchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import type { Pulse } from "@/lib/pulse";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rate: vi.fn(), load: vi.fn(), trend: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));
vi.mock("@/lib/pulse", () => ({ loadPulse: m.load }));
vi.mock("@/lib/pulseHistory", () => ({ loadPulseTrend: m.trend }));

import handler from "@/pages/api/v1/summary";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const ME = "11111111-1111-4111-8111-111111111111";
const good = mintApiKey();
const old = mintApiKey();
const none = { cases: 0, medianDays: null };
const pulse: Pulse = {
  generatedAt: "2026-12-26T18:00:00.000Z",
  sites: { monitored: 3, checkedRecently: 2, notChecked: 1, foundNotMonitored: 4 },
  findings: { open: 9, critical: 1, high: 2, info: 3, knownExploited: 1, overdue: null, inProgress: 2, accepted: 1, setAside: 0, complete: true },
  certificates: { expired: 0, expiringSoon: 1, unknown: 1 },
  uptime: { down: 0, monitored: 2, notKnown: 1 },
  threats: null,
  tests: { active: 1 },
  change: { since: "2026-12-19T18:00:00.000Z", found: 2, fixed: 1, events: [{ kind: "found", host: "secret.example.com", title: "A named finding" }] as never },
  cameBack: { count: 1, items: [{ host: "secret.example.com", title: "A named finding" }] as never },
  timeToFix: { days: 90, cases: 4, medianDays: 6.5, bySeverity: { critical: none, high: none, medium: none, low: none } },
  assets: { known: 5, byKind: [{ kind: "web_host", known: 3, seenRecently: 2 }, { kind: "kit_item", known: 2, seenRecently: null }] },
  attention: [{ key: "critical", count: 1, text: "critical finding is open", href: "/dashboard/findings" }],
  couldNotCheck: ["threats", "cameBack", "timeToFix"],
};

async function call(key: string | null, method: RequestMethod = "GET", query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, headers: key ? { authorization: `Bearer ${key}` } : {} });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  const row = (id: string, key_hash: string, scopes: string[]) => ({ id, owner: ME, key_hash, revoked_at: null, scopes });
  m.db = memoryDb({ api_keys: [row("k1", good.key_hash, ["summary:read"]), row("k2", old.key_hash, ["scans:read", "scans:write", "findings:read", "threats:read"])] });
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.load.mockReset().mockResolvedValue(pulse);
  m.trend.mockReset().mockResolvedValue({ since: "2026-11-29", open: 18, critical: 3 });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/v1/summary", () => {
  it("gives a key with the scope its own account's counts, as the contract describes them", async () => {
    const res = await call(good.plaintext, "GET", { account: "22222222-2222-4222-8222-222222222222", owner: "someone" });
    expect(res._getStatusCode()).toBe(200);
    expect(m.load).toHaveBeenCalledWith(expect.anything(), ME);
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    const body = json(res);
    expectContract(summarySchema, body);
    expect(body).toMatchObject({
      sites: { monitored: 3, checked_recently: 2, not_checked: 1, found_not_monitored: 4 },
      findings: { open: 9, known_exploited: 1, overdue: null, set_aside: 0 },
      certificates: { not_known: 1 },
      time_to_fix: { days: 90, cases: 4, median_days: 6.5 },
      assets: { known: 5, by_kind: [{ kind: "web_host", known: 3, seen_recently: 2 }, { kind: "kit_item", known: 2, seen_recently: null }] },
      trend: { since: "2026-11-29", open: 18, critical: 3 },
      threats: null,
      could_not_check: ["threats", "time_to_fix"],
    });
  });

  it("names no site or finding, and links nowhere", async () => {
    const sent = JSON.stringify(json(await call(good.plaintext)));
    expect(sent).not.toContain("secret.example.com");
    expect(sent).not.toContain("A named finding");
    expect(sent).not.toContain("/dashboard");
  });

  it("refuses a key made before the scope existed, and no key at all", async () => {
    const res = await call(old.plaintext);
    expect(res._getStatusCode()).toBe(403);
    expect(json(res).code).toBe("insufficient_scope");
    expectContract(errorSchema, json(res));
    expect((await call(null))._getStatusCode()).toBe(401);
    expect((await call("hc_live_wrong"))._getStatusCode()).toBe(401);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("says a trend that couldn't be read is unknown, not absent", async () => {
    m.trend.mockRejectedValue(new Error("down"));
    const body = json(await call(good.plaintext));
    expect(body.trend).toBeNull();
    expect(body.could_not_check).toEqual(["threats", "time_to_fix", "trend"]);
    m.trend.mockResolvedValue(null);
    expect(json(await call(good.plaintext)).could_not_check).not.toContain("trend");
  });

  it("says deadlines it couldn't read are unknown, not missing from the plan", async () => {
    m.load.mockResolvedValue({ ...pulse, couldNotCheck: ["deadlines"] });
    const body = json(await call(good.plaintext));
    expectContract(summarySchema, body);
    expect(body).toMatchObject({ findings: { overdue: null }, could_not_check: ["deadlines"] });
  });

  it("keeps to GET and to its limit, and fails without a reason in the answer", async () => {
    expect((await call(good.plaintext, "POST"))._getStatusCode()).toBe(405);
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 30 });
    const limited = await call(good.plaintext);
    expect(limited._getStatusCode()).toBe(429);
    expect(limited.getHeader("Retry-After")).toBe("30");
    m.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    m.load.mockRejectedValue(new Error("relation secret_table"));
    const failed = await call(good.plaintext);
    expect(failed._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(failed))).not.toContain("secret_table");
  });
});
