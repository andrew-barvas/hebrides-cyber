import { afterEach, describe, it, expect, vi, beforeEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const m = vi.hoisted(() => ({ view: vi.fn(), targets: vi.fn() }));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./estatePriority", async (o) => ({ ...(await o<typeof import("./estatePriority")>()), loadTargetContexts: m.targets }));

import { loadEstateMap } from "./estateMap";
import { loadEvidencePack } from "./evidencePack";
import { memoryDb } from "./threatWatch/testDb";

type R = { data: unknown; error: unknown };
function client(tables: Record<string, R>) {
  return {
    from: (t: string) => {
      const r = tables[t] ?? { data: [], error: null };
      let past = false; // the page after the last row is empty
      const q: Record<string, unknown> = {
        select: () => q, eq: () => q, is: () => q, neq: () => q, order: () => q, limit: () => q,
        gt: () => ((past = true), q),
        maybeSingle: async () => r,
        then: (res: (v: unknown) => void) => res(past ? { data: [], error: null } : r),
      };
      return q;
    },
  } as unknown as SupabaseClient;
}

const row = (over: Record<string, unknown>) => ({ key: "k", host: "www.example.com", checkId: "tls.expiring", checkBase: "tls.expiring", category: "tls", severity: "high", title: "t", triage: null, ...over });

beforeEach(() => {
  m.view.mockReset().mockResolvedValue({ ok: true, data: { rows: [row({})], detailByHost: new Map() } });
  m.targets.mockReset().mockResolvedValue({ contexts: new Map() });
});

describe("loadEstateMap on the asset register", () => {
  afterEach(() => vi.unstubAllEnvs());
  const seen = { first_seen_at: "2026-10-01T00:00:00Z", last_seen_at: "2026-12-20T00:00:00Z" };
  const reg = (asset_key: string, over: object = {}) => ({ id: `r-${asset_key}`, owner: "o", kind: "web_host", asset_key, status: "active", status_reason: "seen", ...seen, ...over });
  const inv = (hostname: string, over: object = {}) => ({ id: `i-${hostname}`, owner: "o", hostname, kind: "subdomain", review_state: "accepted", ...seen, ...over });
  const seed = () =>
    memoryDb({
      assets: [reg("www.example.com"), reg("mail.example.com"), reg("old.example.com", { status: "retired" }), reg("gone.example.com", { status: "unknown", status_reason: "source_removed" }), reg("missed.example.com"), reg("device:1", { kind: "device" }), reg("other.test", { owner: "o2" })],
      asset_inventory: [inv("www.example.com", { kind: "domain" }), inv("mail.example.com"), inv("missed.example.com", { review_state: "rejected" })],
      scans: [{ id: "s1", owner: "o", status: "completed", target_url: "https://www.example.com", created_at: "2026-12-20T00:00:00Z" }],
    });
  // The fake can't answer the scans' embedded results; the reads and the list are what's under test.
  const load = async (flag: string, db = seed()) => {
    vi.stubEnv("ONE_ASSET_LIST", flag);
    db.tables.scans = db.tables.scans.map((s) => ({ ...s, "scan_results(httpx:results->extended->httpx->results": null }));
    return loadEstateMap(db.client, "o");
  };

  it("shows the same map from either list", async () => {
    const before = await load("");
    expect(before.ok && before.map.totals.hosts).toBe(2);
    expect(await load("estate_map")).toEqual(before);
  });

  it("leaves out a host the customer rejected even when the register missed it, and fails if that can't be read", async () => {
    const out = await load("estate_map");
    expect(JSON.stringify(out)).not.toContain("missed.example.com");
    const down = seed();
    down.fail({ table: "asset_inventory", op: "select", message: "down" });
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await load("estate_map", down)).toEqual({ ok: false, error: "Could not read which hosts are yours" });
    error.mockRestore();
  });

  it("fails when the register can't be read", async () => {
    const db = seed();
    db.fail({ table: "assets", op: "select", message: "register down" });
    expect(await load("estate_map", db)).toEqual({ ok: false, error: "register down" });
  });
});

describe("loadEstateMap", () => {
  it("builds the map from inventory, the latest scans and open findings", async () => {
    const out = await loadEstateMap(
      client({
        asset_inventory: { data: [{ id: "i1", hostname: "www.example.com", kind: "domain", first_seen_at: "2026-10-01T00:00:00Z", last_seen_at: "2026-11-19T00:00:00Z" }], error: null },
        scans: { data: [{ id: "s1", target_url: "https://www.example.com", created_at: "2026-11-19T00:00:00Z", scan_results: [{ httpx: [{ url: "https://www.example.com", host: "www.example.com", status_code: 200, title: "Shop" }], tls: { status: "checked", certificateExpiresAt: "2026-12-01T00:00:00Z", daysUntilExpiry: 11, issuer: "LE" } }] }], error: null },
      }),
      "o"
    );
    expect(out.ok).toBe(true);
    if (out.ok) {
      expect(out.map.totals.hosts).toBe(1);
      expect(out.map.domains[0].hosts[0]).toMatchObject({ host: "www.example.com", scanId: "s1" });
    }
  });

  it("copes with scan results as an object, or missing", async () => {
    const out = await loadEstateMap(
      client({
        asset_inventory: { data: [], error: null },
        scans: { data: [{ id: "s1", target_url: "https://a.example.com", created_at: "t", scan_results: { httpx: "not a list", tls: null } }, { id: "s2", target_url: "https://b.example.com", created_at: "t", scan_results: null }], error: null },
      }),
      "o"
    );
    expect(out.ok).toBe(true);
  });

  it("fails when any read fails", async () => {
    expect(await loadEstateMap(client({ asset_inventory: { data: null, error: { message: "inv" } } }), "o")).toEqual({ ok: false, error: "inv" });
    expect(await loadEstateMap(client({ scans: { data: null, error: { message: "scans" } } }), "o")).toEqual({ ok: false, error: "scans" });
    m.view.mockResolvedValue({ ok: false, error: "view" });
    expect(await loadEstateMap(client({}), "o")).toEqual({ ok: false, error: "view" });
  });
});

describe("loadEvidencePack", () => {
  it("gathers sites, self-assessment answers and M365/Workspace checks, dropping false positives", async () => {
    m.view.mockResolvedValue({ ok: true, data: { rows: [row({}), row({ key: "fp", triage: { state: "false_positive", reason: "r", expiresAt: null } })], detailByHost: new Map() } });
    const pack = await loadEvidencePack(
      client({
        ce_self_assessment: { data: [{ question_key: "fw-default-passwords", answer: "yes", note: null }], error: null },
        users: { data: { company_name: "Acme Ltd" }, error: null },
        scans: { data: [{ target_url: "https://www.example.com", created_at: "2026-11-19T00:00:00Z" }, { target_url: "https://www.example.com", created_at: "2026-11-01T00:00:00Z" }, { target_url: "not a url", created_at: "x" }], error: null },
        m365_tenants: { data: { last_checked_at: "2026-11-18T00:00:00Z" }, error: null },
        workspace_connections: { data: null, error: null },
      }),
      "o",
      new Date("2026-11-20T00:00:00Z")
    );
    expect(pack.company).toBe("Acme Ltd");
    expect(pack.generatedAt).toBe("2026-11-20T00:00:00.000Z");
    expect(JSON.stringify(pack)).toContain("www.example.com");
  });

  it("throws when the findings can't be read", async () => {
    m.view.mockResolvedValue({ ok: false, error: "view" });
    await expect(loadEvidencePack(client({}), "o")).rejects.toThrow("view");
  });
});
