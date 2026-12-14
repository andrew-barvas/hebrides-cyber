import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import type { KevAddition } from "../emergingThreats";
import { intelUpdate, runThreatCatalogue, type IntelSources, type KevCandidate } from "./job";
import { STARTER_THREATS } from "./starters";

const { auditMock } = vi.hoisted(() => ({ auditMock: vi.fn() }));
vi.mock("../audit", () => ({ logAuditEvent: auditMock }));

const NOW = new Date("2026-12-14T06:40:00Z");
const ALL_STARTERS = STARTER_THREATS.map((s) => ({ slug: s.draft.slug }));

const addition = (cveId: string, over: Partial<KevAddition> = {}): KevAddition => ({
  cveId,
  vendorProject: "Vite",
  product: "Vite",
  vulnerabilityName: `${cveId} flaw`,
  dateAdded: "2026-12-11",
  ransomware: false,
  ...over,
});
const ranges = (cveId: string) => ({ cveId, byTech: new Map([["Apache", [{ source: "nvd" as const, endExcluding: "2.4.62" }]]]) });

const noIntel: IntelSources = {
  kev: null,
  loadEpss: async () => null,
  loadExploitDb: async () => null,
  loadPocIndex: async () => null,
};

type Handler = (c: FakeCall) => FakeResult | undefined;
/** Starters already present, no existing CVEs, no intel rows, unless a handler says otherwise. */
function db(handler: Handler = () => undefined) {
  return fakeSupabase((c) => {
    const special = handler(c);
    if (special) return special;
    if (c.table === "tool_kill_switches") return { data: [] };
    if (c.table === "threats" && c.op === "select") return { data: ALL_STARTERS };
    if (c.table === "threats" && c.op === "upsert") return { data: [{ id: "new-threat" }] };
    if (c.table === "threat_cves" && c.op === "select") return { data: [] };
    if (c.table === "threat_match_rules" && c.op === "select") return { data: null, count: 0 };
    return { data: [] };
  });
}

const run = (sb: ReturnType<typeof db>, candidates: KevCandidate[], intel = noIntel, dryRun = false) =>
  runThreatCatalogue(sb.client, { candidates, intel, now: NOW }, { dryRun });

beforeEach(() => {
  auditMock.mockReset();
});

describe("KEV auto-drafts", () => {
  it("drafts a new KEV entry within the run, with its rules, CVE and CISA source, and audits threat.drafted", async () => {
    const sb = db();
    const out = await run(sb, [{ kev: addition("CVE-2026-140097"), ranges: ranges("CVE-2026-140097") }]);
    expect(out.drafted).toEqual(["CVE-2026-140097"]);
    expect(out.errors).toEqual([]);
    const upsert = sb.calls.find((c) => c.table === "threats" && c.op === "upsert")!;
    expect(upsert.values).toMatchObject({ slug: "kev-cve-2026-140097", status: "draft", origin: "kev_auto" });
    expect(upsert.options).toEqual({ onConflict: "slug", ignoreDuplicates: true });
    expect(sb.calls.find((c) => c.table === "threat_cves" && c.op === "insert")?.values).toEqual({
      threat_id: "new-threat",
      cve_id: "CVE-2026-140097",
      kev_date_added: "2026-12-11",
      kev_ransomware: false,
    });
    expect(sb.calls.find((c) => c.table === "threat_match_rules" && c.op === "insert")?.values).toHaveLength(1);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ actorId: null, action: "threat.drafted", metadata: expect.objectContaining({ source: "check-emerging-threats" }) }));
  });

  it("skips a CVE already in the catalogue, and an insert an overlapping run won", async () => {
    const sb = db((c) => {
      if (c.table === "threat_cves" && c.op === "select") return { data: [{ threat_id: "t1", cve_id: "CVE-2026-142748", threats: { origin: "curated", status: "published" } }] };
      if (c.table === "threats" && c.op === "upsert") return { data: [] };
      return undefined;
    });
    const out = await run(sb, [
      { kev: addition("CVE-2026-142748"), ranges: ranges("CVE-2026-142748") },
      { kev: addition("CVE-2026-150000"), ranges: null },
    ]);
    expect(out.drafted).toEqual([]);
    expect(sb.calls.filter((c) => c.table === "threats" && c.op === "upsert")).toHaveLength(1);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("adds rules once to a KEV draft created before NVD analysed its CVE", async () => {
    const existing = { data: [{ threat_id: "t1", cve_id: "CVE-2026-140097", threats: { origin: "kev_auto", status: "draft" } }] };
    const sb = db((c) => (c.table === "threat_cves" && c.op === "select" ? existing : undefined));
    const out = await run(sb, [{ kev: addition("CVE-2026-140097"), ranges: ranges("CVE-2026-140097") }]);
    expect(out.rulesAdded).toEqual(["CVE-2026-140097"]);
    const withRules = db((c) => (c.table === "threat_cves" && c.op === "select" ? existing : c.table === "threat_match_rules" && c.op === "select" ? { data: null, count: 2 } : undefined));
    expect((await run(withRules, [{ kev: addition("CVE-2026-140097"), ranges: ranges("CVE-2026-140097") }])).rulesAdded).toEqual([]);
  });

  it("writes nothing on a dry run", async () => {
    const sb = db((c) => (c.table === "threats" && c.op === "select" ? { data: [] } : undefined));
    const out = await run(sb, [{ kev: addition("CVE-2026-140097"), ranges: null }], noIntel, true);
    expect(out.drafted).toEqual(["CVE-2026-140097"]);
    expect(out.startersAdded).toEqual(["nemesiis", "java4shell", "iis2bleed"]);
    expect(sb.calls.some((c) => c.op !== "select")).toBe(false);
  });

  it("reports a failed draft as an error so the run exits 1", async () => {
    const sb = db((c) => (c.table === "threats" && c.op === "upsert" ? { error: { message: "down" } } : undefined));
    const out = await run(sb, [{ kev: addition("CVE-2026-140097"), ranges: null }]);
    expect(out.errors).toEqual(["CVE-2026-140097: could not draft: down"]);
  });
});

describe("starter threats", () => {
  it("adds the missing starters, publishing NemesIIS and Java4Shell and leaving IIS2Bleed a draft", async () => {
    let versions = 0;
    const sb = fakeSupabase((c) => {
      if (c.table === "tool_kill_switches") return { data: [] };
      if (c.table === "threats" && c.op === "select" && c.columns === "slug") return { data: [{ slug: "nemesiis" }] };
      if (c.table === "threats" && c.op === "insert") return { data: { id: "new-id" } };
      if (c.table === "threats" && c.op === "select") {
        return {
          data: {
            id: "new-id",
            slug: "java4shell",
            name: "Java4Shell",
            status: "draft",
            severity: "critical",
            summary: "s",
            affected_text: "a",
            fix_text: "f",
            mitigation_text: null,
            blog_slug: null,
            disclosed_at: null,
            published_at: null,
            retired_at: null,
            current_version: 0,
            origin: "curated",
            created_by: null,
            created_at: "x",
            updated_at: "x",
          },
        };
      }
      if (c.table === "threat_cves" && c.op === "select") return { data: [{ cve_id: "CVE-2026-114938" }] };
      if (c.table === "threat_sources" && c.op === "select") return { data: [{ kind: "nvd", url: "https://nvd.nist.gov/x", title: "NVD", retrieved_at: null }] };
      if (c.table === "threat_versions" && c.op === "insert") versions++;
      if (c.table === "threats" && c.op === "update") return { data: [{ id: "new-id" }] };
      return { data: [] };
    });
    const out = await run(sb, []);
    expect(out.startersAdded).toEqual(["java4shell", "iis2bleed"]);
    expect(out.errors).toEqual([]);
    expect(versions).toBe(1);
  });
});

describe("kill switch and missing migration", () => {
  it("does nothing while the KEV auto-draft switch is off", async () => {
    const sb = db((c) => (c.table === "tool_kill_switches" ? { data: [{ tool_name: "threat_watch.kev_seed", disabled: true }] } : undefined));
    const out = await run(sb, [{ kev: addition("CVE-2026-140097"), ranges: null }]);
    expect(out.skipped).toMatch(/switch is off/);
    expect(sb.calls.map((c) => c.table)).toEqual(["tool_kill_switches"]);
  });

  it("errors when the switches can't be read, and stops quietly before migration 090", async () => {
    expect((await run(db((c) => (c.table === "tool_kill_switches" ? { error: { message: "x" } } : undefined)), [])).errors).toHaveLength(1);
    const out = await run(db((c) => (c.table === "threats" ? { error: { code: "42P01", message: "missing" } } : undefined)), []);
    expect(out).toMatchObject({ migrationPending: true, errors: [] });
  });
});

describe("intel", () => {
  const row = { id: "r1", cve_id: "CVE-2026-142748", public_exploit_seen_at: null };
  const kev = new Map([["CVE-2026-142748", { ransomware: true, dateAdded: "2026-12-09" }]]);

  it("takes each source it could read and leaves the rest alone", () => {
    expect(intelUpdate(row, { kev, epss: new Map([["CVE-2026-142748", { epss: 0.9, percentile: 0.99 }]]), exploitDb: null, poc: new Set(["CVE-2026-142748"]) }, NOW)).toEqual({
      kev_date_added: "2026-12-09",
      kev_ransomware: true,
      epss: 0.9,
      epss_percentile: 0.99,
      public_exploit_seen_at: NOW.toISOString(),
      intel_refreshed_at: NOW.toISOString(),
    });
    expect(intelUpdate(row, { kev: null, epss: null, exploitDb: null, poc: null }, NOW)).toEqual({});
    // Absent from a KEV feed we read: not on KEV. An exploit signal, once seen, is never cleared.
    expect(intelUpdate({ ...row, public_exploit_seen_at: "2026-12-01T00:00:00Z" }, { kev: new Map(), epss: null, exploitDb: null, poc: new Set() }, NOW)).toEqual({
      kev_date_added: null,
      kev_ransomware: null,
      intel_refreshed_at: NOW.toISOString(),
    });
  });

  it("refreshes catalogue CVEs and warns about unreadable sources", async () => {
    const sb = db((c) => (c.table === "threat_cves" && c.op === "select" && c.columns?.includes("public_exploit_seen_at") ? { data: [row] } : undefined));
    const intel: IntelSources = { kev, loadEpss: async () => null, loadExploitDb: async () => new Map([["CVE-2026-142748", ["1"]]]), loadPocIndex: async () => null };
    const out = await run(sb, [], intel);
    expect(out.intelRefreshed).toBe(1);
    expect(out.intelWarnings).toEqual(["EPSS unreadable: scores kept as they were"]);
    expect(sb.calls.find((c) => c.table === "threat_cves" && c.op === "update")?.values).toMatchObject({ kev_date_added: "2026-12-09", public_exploit_seen_at: NOW.toISOString() });
    const none = await run(db((c) => (c.table === "threat_cves" && c.op === "select" && c.columns?.includes("public_exploit_seen_at") ? { data: [row] } : undefined)), [], noIntel);
    expect(none.intelWarnings).toHaveLength(3);
    expect(none.intelRefreshed).toBe(0);
  });
});
