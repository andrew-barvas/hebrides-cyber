// /api/v1/software-lists: a build sends its own parts list. The real key check,
// gates, parser and alert over an in-memory database; only OSV.dev, CISA's list
// and the sending of the alert are stand-ins.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { errorSchema, softwareListSavedSchema, softwareListsSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { DEFAULT_KEY_SCOPES } from "@/lib/apiScopes";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rate: vi.fn(), batch: vi.fn(), kev: vi.fn(), deliver: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));
vi.mock("@/lib/accountUsage", () => ({ recordUsage: async () => {} }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
vi.mock("@/lib/attackSurfaceMonitor", async (orig) => ({ ...(await orig<object>()), deliverNotice: m.deliver }));
vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<object>()), loadKev: m.kev }));
vi.mock("@/lib/scanners/osv", async (orig) => ({
  ...(await orig<object>()),
  queryOsvBatch: m.batch,
  fetchOsvVulnDetails: async (ids: string[]) => ({ details: new Map(ids.filter((id) => DETAILS[id]).map((id) => [id, { id, summary: `${id} flaw`, affected: [], ...DETAILS[id] }])), failed: [] }),
}));

import handler, { config } from "@/pages/api/v1/software-lists";
import { recheckSoftwareLists } from "@/lib/softwareLists";

const ME = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const DETAILS: Record<string, object> = {
  "GHSA-hot": { aliases: ["CVE-2026-1111"], database_specific: { severity: "HIGH" } },
  "GHSA-low": { aliases: [], database_specific: { severity: "LOW" } },
};
const FOUND: Record<string, string[]> = { hot: ["GHSA-hot"], minor: ["GHSA-low"], mystery: ["GHSA-unread"] };
const keys = { writer: mintApiKey(), reader: mintApiKey(), old: mintApiKey(), threatWriter: mintApiKey() };

const purl = (n: string, v = "1.0.0") => ({ type: "library", name: n, version: v, purl: `pkg:npm/${n}@${v}` });
const cyclone = (...components: object[]) => ({ bomFormat: "CycloneDX", specVersion: "1.5", metadata: { authors: [{ name: "Private Person" }] }, components });

type List = {
  id: string; name: string; status: string; check_failed_at: string | null;
  parts: { total: number; checked: number; couldnt_check: number; couldnt_check_reasons: Record<string, number> };
  flaws: Record<string, number | null> | null;
  affected: Array<{ name: string; flaws: Array<{ id: string; exploited: boolean | null }> }> | null;
};
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as { list: List; lists: List[]; limit: number; error: string; code?: string };

function seed(plan = "pro", lists: Array<Record<string, unknown>> = []) {
  const key = (id: string, k: { key_hash: string }, scopes: readonly string[]) => ({ id, owner: ME, key_hash: k.key_hash, revoked_at: null, scopes });
  m.db = memoryDb({
    api_keys: [key("k1", keys.writer, ["software:write"]), key("k2", keys.reader, ["threats:read"]), key("k3", keys.old, DEFAULT_KEY_SCOPES), key("k4", keys.threatWriter, ["threats:read", "threats:write"])],
    users: [{ id: ME, email: "owner@example.com", is_admin: false }],
    subscriptions: [{ owner: ME, plan, status: "active" }],
    tool_kill_switches: [],
    audit_logs: [],
    software_flaw_statements: [],
    software_lists: [{ id: "theirs", owner: OTHER, name: "Till", format: "spdx", components: [], total_parts: 1, skipped: {}, result: null, checked_at: null, check_failed_at: null }, ...lists],
  });
}
const mine = () => m.db!.rows("software_lists").filter((l) => l.owner === ME);

async function call(method: RequestMethod, key: string, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, headers: { authorization: `Bearer ${key}` }, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}
const send = (sbom: unknown, name = "Till") => call("POST", keys.writer.plaintext, { name, sbom });

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  seed();
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.batch.mockReset().mockImplementation(async (q: Array<{ name: string }>) => ({ ok: true, vulnIds: q.map((p) => FOUND[p.name] ?? []) }));
  m.kev.mockReset().mockResolvedValue(new Map([["CVE-2026-1111", { ransomware: false }]]));
  m.deliver.mockReset().mockResolvedValue({ delivered: true, errors: [] });
  vi.spyOn(console, "warn").mockImplementation(() => undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("POST /api/v1/software-lists", () => {
  it("reads the file, checks it and answers with what a build needs", async () => {
    const res = await send(cyclone(purl("hot"), purl("minor"), purl("mystery"), purl("safe"), { name: "no purl" }, { purl: "pkg:deb/debian/curl@8" }));
    expect(res.statusCode).toBe(201);
    expectContract(softwareListSavedSchema, res._getJSONData());
    expect(res.getHeader("cache-control")).toBe("private, no-store");
    const { list } = json(res);
    expect(list).toMatchObject({
      name: "Till", status: "checked",
      parts: { total: 6, checked: 4, couldnt_check: 2, couldnt_check_reasons: { no_package_url: 1, no_version: 0, unsupported_source: 1, over_limit: 0 } },
      flaws: { total: 3, critical: 0, high: 1, medium: 0, low: 1, unknown_severity: 1, exploited: 1 },
    });
    expect(list.affected!.map((a) => a.name)).toEqual(["hot", "minor", "mystery"]);
    // Only registry, name and version are kept.
    expect(JSON.stringify(mine())).not.toContain("Private Person");
    expect(m.db!.rows("audit_logs")).toEqual([expect.objectContaining({ action: "software_list.created", owner: ME, metadata: { name: "Till", parts: 4, via: "api" } })]);
  });

  it("reads SPDX 2, and replaces the caller's own list of that name only", async () => {
    await send(cyclone(purl("minor")));
    const spdx = { spdxVersion: "SPDX-2.3", packages: [{ SPDXID: "a", versionInfo: "2.0.0", externalRefs: [{ referenceType: "purl", referenceLocator: "pkg:npm/safe@2.0.0" }] }] };
    expect((await send(spdx)).statusCode).toBe(201);
    expect(mine()).toEqual([expect.objectContaining({ name: "Till", format: "spdx", components: [{ e: "npm", n: "safe", v: "2.0.0" }] })]);
    expect(m.db!.rows("software_lists").find((l) => l.id === "theirs")).toMatchObject({ components: [], result: null });
    expect(m.db!.rows("audit_logs").map((a) => a.action)).toEqual(["software_list.created", "software_list.replaced"]);
  });

  it("never makes a failed lookup look clean", async () => {
    await send(cyclone(purl("minor")));
    m.batch.mockResolvedValue({ ok: false, error: "HTTP 503" });
    const res = await send(cyclone(purl("minor")));
    expect(res.statusCode).toBe(201);
    expectContract(softwareListSavedSchema, res._getJSONData());
    expect(json(res).list).toMatchObject({ status: "check_failed", check_failed_at: expect.any(String), flaws: null, affected: null, parts: { total: 1, checked: 0, couldnt_check: 1 } });
    expect(m.deliver).not.toHaveBeenCalled();
  });

  it("says exploited is unknown, not 0, when CISA's list can't be read", async () => {
    m.kev.mockResolvedValue(null);
    const { list } = json(await send(cyclone(purl("hot"))));
    expect(list.flaws).toMatchObject({ high: 1, exploited: null });
    expect(list.affected![0].flaws[0].exploited).toBeNull();
  });

  it("answers 400 with the reason for a file it can't read, and spends no check on it", async () => {
    for (const [sbom, reason] of [
      [undefined, "isn't a software parts list"],
      ["<bom/>", "isn't a JSON file"],
      [{ hello: 1 }, "isn't a CycloneDX or SPDX 2 parts list"],
      [{ "@graph": [] }, "SPDX 3 files can't be read yet"],
      [cyclone(), "no parts in that list"],
      [cyclone({ name: "x" }), "nothing to check"],
    ] as const) {
      const res = await send(sbom);
      expect([res.statusCode, json(res).error]).toEqual([400, expect.stringContaining(reason)]);
      expectContract(errorSchema, res._getJSONData());
    }
    for (const name of ["", "  ", "x".repeat(121), 7]) expect((await send(cyclone(purl("safe")), name as string)).statusCode).toBe(400);
    expect(m.rate).not.toHaveBeenCalledWith(ME, "software-list-check", expect.anything());
    expect(mine()).toEqual([]);
    expect(config.api.bodyParser.sizeLimit).toBe("11mb");
  });

  it("refuses an eleventh list, but still replaces one of the ten", async () => {
    seed("pro", Array.from({ length: 10 }, (_, i) => ({ id: `l${i}`, owner: ME, name: `L${i}` })));
    const res = await send(cyclone(purl("safe")));
    expect([res.statusCode, json(res).code]).toEqual([400, "list_limit"]);
    expect((await send(cyclone(purl("safe")), "L3")).statusCode).toBe(201);
    expect(mine()).toHaveLength(10);
  });

  it("shares the page's limit on checks", async () => {
    m.rate.mockImplementation(async (_k: string, ns: string) => ({ allowed: ns !== "software-list-check", retryAfterSeconds: 9 }));
    const res = await send(cyclone(purl("safe")));
    expect([res.statusCode, res.getHeader("retry-after")]).toEqual([429, "9"]);
    expect(m.rate).toHaveBeenCalledWith(ME, "software-list-check", { max: 30, windowSeconds: 3600 });
    expect(mine()).toEqual([]);
  });

  it("hides the database's own words when a write fails", async () => {
    m.db!.fail({ table: "software_lists", op: "upsert", message: "secret detail" });
    const res = await send(cyclone(purl("safe")));
    expect(res.statusCode).toBe(500);
    expect(res._getData()).not.toContain("secret detail");
  });
});

describe("telling the owner what a build found", () => {
  const later = (hours: number) => new Date(Date.now() + hours * 3_600_000);

  it("alerts once for an exploited flaw nobody was looking at, however many builds follow", async () => {
    await send(cyclone(purl("hot"), purl("minor")));
    expect(m.deliver).toHaveBeenCalledTimes(1);
    expect(m.deliver.mock.calls[0][2]).toBe("owner@example.com");
    expect(m.deliver.mock.calls[0][3]).toMatchObject({ kind: "software_flaws", lines: ["hot 1.0.0: CVE-2026-1111"] });
    expect(mine()[0].told_flaws).toEqual(["GHSA-hot"]);

    await send(cyclone(purl("hot", "1.0.1")));
    await send(cyclone(purl("safe")));
    await send(cyclone(purl("hot")));
    await recheckSoftwareLists(m.db!.client, { now: later(30) });
    expect(m.deliver).toHaveBeenCalledTimes(1);
  });

  it("still tells them about a different flaw later", async () => {
    await send(cyclone(purl("hot")));
    m.kev.mockResolvedValue(new Map([["CVE-2026-1111", {}], ["CVE-2026-2222", {}]]));
    vi.spyOn(DETAILS, "GHSA-low", "get").mockReturnValue({ aliases: ["CVE-2026-2222"], database_specific: { severity: "LOW" } });
    await send(cyclone(purl("hot"), purl("minor")));
    expect(m.deliver).toHaveBeenCalledTimes(2);
    expect(m.deliver.mock.calls[1][3]).toMatchObject({ lines: ["minor 1.0.0: CVE-2026-2222"] });
  });

  it("doesn't repeat what the owner has already seen on the page", async () => {
    seed("pro", [{ id: "l1", owner: ME, name: "Till", told_flaws: ["GHSA-hot"] }]);
    await send(cyclone(purl("hot")));
    expect(m.deliver).not.toHaveBeenCalled();
    expect(mine()[0].told_flaws).toEqual(["GHSA-hot"]);
  });

  it("answers the build as usual when the alert can't be sent, and tries again next time", async () => {
    m.deliver.mockResolvedValueOnce({ delivered: false, errors: ["email failed: 500"] }).mockRejectedValueOnce(new Error("down"));
    for (let i = 0; i < 2; i++) {
      expect((await send(cyclone(purl("hot")))).statusCode).toBe(201);
      expect(mine()[0].told_flaws).toEqual([]);
    }
    await recheckSoftwareLists(m.db!.client, { now: later(30), deliver: m.deliver });
    expect(m.deliver).toHaveBeenCalledTimes(3);
    expect(mine()[0].told_flaws).toEqual(["GHSA-hot"]);
  });
});

describe("GET /api/v1/software-lists", () => {
  it("lists the caller's own, by name, with their results", async () => {
    await send(cyclone(purl("minor")), "Web");
    await send(cyclone(purl("safe")), "App");
    const res = await call("GET", keys.reader.plaintext);
    expect(res.statusCode).toBe(200);
    expectContract(softwareListsSchema, res._getJSONData());
    expect(json(res).limit).toBe(10);
    expect(json(res).lists.map((l) => [l.name, l.flaws?.total])).toEqual([["App", 0], ["Web", 1]]);
    expect(res._getData()).not.toContain("theirs");
  });

  it("leaves out of the counts what the owner said doesn't affect them, and still lists it", async () => {
    await send(cyclone(purl("hot"), purl("minor")));
    const said = { id: "s1", owner: ME, list_id: mine()[0].id, ecosystem: "npm", part: "hot", version: "1.0.0", flaw_id: "GHSA-hot", justification: "component_not_present", detail: "Only in the test build", review_on: "2099-01-01", exploited_when_set: true };
    m.db!.rows("software_flaw_statements").push(said);
    const get = async () => {
      const res = await call("GET", keys.reader.plaintext);
      expectContract(softwareListsSchema, res._getJSONData());
      return json(res).lists[0];
    };
    const list = await get();
    expect(list.flaws).toMatchObject({ total: 1, high: 0, low: 1, exploited: 0, set_aside: 1 });
    expect(list.affected!.find((a) => a.name === "hot")!.flaws).toEqual([expect.objectContaining({ exploited: true, not_affected: expect.objectContaining({ counts: false, state: "set_aside" }) })]);
    // It keeps for the next build of the same version, and lapses if the attacks came after.
    expect(json(await send(cyclone(purl("hot")))).list.flaws).toMatchObject({ total: 0, set_aside: 1 });
    Object.assign(m.db!.rows("software_flaw_statements")[0], { exploited_when_set: false });
    expect((await get()).flaws).toMatchObject({ total: 1, exploited: 1, set_aside: 0 });
    expect(json(await send(cyclone(purl("hot", "2.0.0")))).list.flaws).toMatchObject({ total: 1, set_aside: 0 });
  });

  it("saves nothing when what the owner said can't be read", async () => {
    m.db!.fail({ table: "software_flaw_statements", op: "select", message: "down" });
    expect((await send(cyclone(purl("hot")))).statusCode).toBe(500);
    expect(mine()).toEqual([]);
  });

  it("shows an unchecked list as unchecked, and a failed read as an error", async () => {
    seed("pro", [{ id: "l1", owner: ME, name: "New", format: "spdx", total_parts: 3, skipped: {}, result: null, checked_at: null, check_failed_at: null, updated_at: "2026-12-28T00:00:00Z" }]);
    const res = await call("GET", keys.reader.plaintext);
    expectContract(softwareListsSchema, res._getJSONData());
    expect(json(res).lists[0]).toMatchObject({ status: "not_checked", flaws: null, affected: null, parts: { checked: 0, couldnt_check: 3 } });
    m.db!.fail({ table: "software_lists", op: "select", message: "down" });
    expect((await call("GET", keys.reader.plaintext)).statusCode).toBe(500);
  });
});

describe("who may use it", () => {
  it("needs software:write to send one, which no existing key has", async () => {
    for (const k of [keys.old, keys.reader, keys.threatWriter]) {
      const res = await call("POST", k.plaintext, { name: "Till", sbom: cyclone(purl("safe")) });
      expect([res.statusCode, json(res).code]).toEqual([403, "insufficient_scope"]);
    }
    expect((await call("GET", keys.writer.plaintext)).statusCode).toBe(403);
    expect((await call("GET", mintApiKey().plaintext)).statusCode).toBe(401);
    expect(mine()).toEqual([]);
  });

  it("is for Pro and up, while Threat Watch is on", async () => {
    seed("basic");
    for (const res of [await send(cyclone(purl("safe"))), await call("GET", keys.reader.plaintext)]) expect([res.statusCode, json(res).code]).toEqual([403, "plan_required"]);
    seed();
    m.db!.rows("tool_kill_switches").push({ tool_name: "threat_watch.board", disabled: true });
    expect((await send(cyclone(purl("safe")))).statusCode).toBe(503);
    expect((await call("DELETE", keys.writer.plaintext)).statusCode).toBe(405);
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await send(cyclone(purl("safe")))).statusCode).toBe(404);
    expect(mine()).toEqual([]);
  });
});
