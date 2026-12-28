import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import type { KevAddition } from "../emergingThreats";
import { intelUpdate, runThreatCatalogue, type IntelSources, type KevCandidate } from "./job";
import { IIS2BLEED_AGENT_RULES_V1, IIS_PRESENCE_RULES, STARTER_THREATS } from "./starters";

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

  it("enriches a vendor-advisory draft once KEV lists its CVE, instead of drafting it again (§20.5)", async () => {
    const existing = { data: [{ id: "tc1", threat_id: "adv", cve_id: "CVE-2026-142748", threats: { origin: "advisory_auto", status: "draft" } }] };
    const sb = db((c) => (c.table === "threat_cves" && c.op === "select" ? existing : c.table === "threat_sources" && c.op === "select" ? { data: [] } : undefined));
    const out = await run(sb, [{ kev: addition("CVE-2026-142748", { dateAdded: "2026-12-09" }), ranges: ranges("CVE-2026-142748") }]);
    expect(out.drafted).toEqual([]);
    expect(out.rulesAdded).toEqual(["CVE-2026-142748"]);
    expect(out.kevEnriched).toEqual(["CVE-2026-142748"]);
    expect(sb.calls.filter((c) => c.table === "threats" && c.op === "upsert")).toHaveLength(0);
    expect(sb.calls.find((c) => c.table === "threat_sources" && c.op === "insert")?.values).toMatchObject({ threat_id: "adv", kind: "cisa", title: "CISA Known Exploited Vulnerabilities: CVE-2026-142748" });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.updated", resourceId: "adv", metadata: expect.objectContaining({ enriched: "kev" }) }));

    // The CISA source is there already: nothing more is added.
    const again = db((c) => (c.table === "threat_cves" && c.op === "select" ? existing : c.table === "threat_sources" && c.op === "select" ? { data: [{ id: "s" }] } : c.table === "threat_match_rules" && c.op === "select" ? { data: null, count: 1 } : undefined));
    const second = await run(again, [{ kev: addition("CVE-2026-142748"), ranges: ranges("CVE-2026-142748") }]);
    expect([second.kevEnriched, second.rulesAdded]).toEqual([[], []]);
    expect(again.calls.some((c) => c.op === "insert")).toBe(false);
  });

  it("reports a CISA source it couldn't add to an advisory draft", async () => {
    const existing = { data: [{ id: "tc1", threat_id: "adv", cve_id: "CVE-2026-142748", threats: { origin: "advisory_auto", status: "draft" } }] };
    const sb = db((c) =>
      c.table === "threat_cves" && c.op === "select" ? existing : c.table === "threat_sources" && c.op === "insert" ? { error: { message: "down" } } : c.table === "threat_sources" ? { data: [] } : undefined
    );
    const out = await run(sb, [{ kev: addition("CVE-2026-142748"), ranges: null }]);
    expect(out.errors).toEqual(["CVE-2026-142748: could not add the CISA source: down"]);
    const unreadable = db((c) => (c.table === "threat_cves" && c.op === "select" ? existing : c.table === "threat_sources" ? { error: { message: "x" } } : undefined));
    expect((await run(unreadable, [{ kev: addition("CVE-2026-142748"), ranges: null }])).errors).toEqual(["CVE-2026-142748: could not read its sources: x"]);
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
      if (c.table === "threat_cves" && c.op === "select") return { data: [{ id: "tc1", cve_id: "CVE-2026-114938" }] };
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

describe("starter rule upgrades", () => {
  type Stored = { id: string; slug: string; status: string; rules: unknown[]; updatedAt?: string; publishedAt?: string | null };
  const PUBLISHED_AT = "2026-12-14T00:00:00.000Z";
  const stored = (slug: string, status: string, rules: unknown[], over: Partial<Stored> = {}): Stored => ({ id: `id-${slug}`, slug, status, rules, updatedAt: PUBLISHED_AT, publishedAt: status === "draft" ? null : PUBLISHED_AT, ...over });

  /** A database holding these starters: every load answers from them, every write succeeds. */
  function starterDb(threats: Stored[]) {
    const idOf = (c: FakeCall) => (c.filters.find((f) => f[1] === "id" || f[1] === "threat_id")?.[2] as string | undefined) ?? "";
    const byId = (c: FakeCall) => threats.find((t) => t.id === idOf(c));
    return fakeSupabase((c) => {
      if (c.table === "tool_kill_switches") return { data: [] };
      if (c.table === "threats" && c.op === "select" && c.columns === "slug") return { data: threats.map((t) => ({ slug: t.slug })) };
      if (c.table === "threats" && c.op === "select" && c.columns === "id, slug, status") return { data: threats.map(({ id, slug, status }) => ({ id, slug, status })) };
      if (c.table === "threats" && c.op === "select") {
        const t = byId(c);
        if (!t) return { data: null };
        return {
          data: {
            id: t.id, slug: t.slug, name: t.slug, status: t.status, severity: "critical", summary: "s", affected_text: "a", fix_text: "f", mitigation_text: null, blog_slug: null,
            disclosed_at: null, published_at: t.publishedAt, retired_at: null, current_version: t.publishedAt ? 1 : 0, origin: "curated", created_by: null, created_at: "x", updated_at: t.updatedAt,
          },
        };
      }
      if (c.table === "threat_match_rules" && c.op === "select") return { data: (byId(c)?.rules ?? []).map((rule, position) => ({ rule, position })) };
      if (c.table === "threat_versions" && c.op === "select") {
        const t = byId(c);
        return { data: t?.publishedAt ? [{ version: 1, published_at: t.publishedAt, change_note: null, published_by: null }] : [] };
      }
      if (c.table === "threat_cves" && c.op === "select") return { data: c.filters.some((f) => f[1] === "threat_id") ? [{ cve_id: "CVE-2026-142748" }] : [] };
      if (c.table === "threat_sources" && c.op === "select") return { data: [{ kind: "nvd", url: "https://nvd.nist.gov/x", title: "NVD", retrieved_at: null }] };
      if (c.table === "threats" && c.op === "update") return { data: [{ id: idOf(c) }] };
      return { data: [] };
    });
  }
  const rulesWritten = (sb: ReturnType<typeof starterDb>) =>
    sb.calls.filter((c) => c.table === "threat_match_rules" && c.op === "insert").map((c) => (c.values as Array<{ threat_id: string; rule: { id: string } }>).map((r) => `${r.threat_id}:${r.rule.id}`));
  const versionsWritten = (sb: ReturnType<typeof starterDb>) => sb.calls.filter((c) => c.table === "threat_versions" && c.op === "insert").length;

  it("brings untouched starters up to date: republishes the published ones, saves the draft", async () => {
    const sb = starterDb([stored("nemesiis", "published", IIS_PRESENCE_RULES), stored("java4shell", "published", []), stored("iis2bleed", "draft", [])]);
    const out = await run(sb, []);
    expect(out.errors).toEqual([]);
    expect(out.startersUpdated).toEqual(["nemesiis", "java4shell", "iis2bleed"]);
    const written = rulesWritten(sb);
    expect(written[0]).toEqual(["id-nemesiis:web-iis", "id-nemesiis:web-aspnet", "id-nemesiis:service-iis", "id-nemesiis:agent-dotnet-kb"]);
    expect(written[1]).toEqual(["id-java4shell:agent-java-runtime"]);
    expect(written[2]).toEqual(["id-iis2bleed:agent-http-sys-iis", "id-iis2bleed:agent-http-sys"]);
    expect(versionsWritten(sb)).toBe(2);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.updated", metadata: expect.objectContaining({ source: "starter" }) }));
  });

  it("replaces IIS2Bleed's first shipped rules, whose 26100 range caught patched Windows 11 PCs", async () => {
    const sb = starterDb([stored("nemesiis", "retired", []), stored("java4shell", "retired", []), stored("iis2bleed", "draft", IIS2BLEED_AGENT_RULES_V1)]);
    const out = await run(sb, []);
    expect(out.errors).toEqual([]);
    expect(out.startersUpdated).toEqual(["iis2bleed"]);
    expect(versionsWritten(sb)).toBe(0); // still a draft
  });

  it("never touches a curator's rules, a retired starter, or one already up to date", async () => {
    const curated = [{ id: "mine", source: "web_tech", product: "IIS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "low" }];
    const current = STARTER_THREATS.find((s) => s.draft.slug === "iis2bleed")!.draft.rules;
    const sb = starterDb([stored("nemesiis", "published", curated), stored("java4shell", "retired", []), stored("iis2bleed", "draft", current)]);
    const out = await run(sb, []);
    expect(out.startersUpdated).toEqual([]);
    expect(out.errors).toEqual([]);
    expect(rulesWritten(sb)).toEqual([]);
  });

  it("holds a published starter with unpublished edits, and a dry run writes nothing", async () => {
    const held = await run(starterDb([stored("java4shell", "published", [], { updatedAt: "2026-12-14T09:00:00.000Z" })]), []);
    expect(held.startersUpdated).toEqual([]);
    expect(held.startersHeld).toEqual([expect.stringMatching(/^java4shell: it has unpublished edits/)]);

    const sb = starterDb([stored("nemesiis", "published", IIS_PRESENCE_RULES)]);
    const dry = await run(sb, [], noIntel, true);
    expect(dry.startersUpdated).toEqual(["nemesiis"]);
    expect(sb.calls.some((c) => c.op !== "select")).toBe(false);
  });

  it("is idempotent: a second run finds the rules current", async () => {
    const threats = [stored("nemesiis", "published", IIS_PRESENCE_RULES), stored("java4shell", "published", []), stored("iis2bleed", "draft", [])];
    const sb = starterDb(threats);
    expect((await run(sb, [])).startersUpdated).toHaveLength(3);
    for (const t of threats) t.rules = STARTER_THREATS.find((s) => s.draft.slug === t.slug)!.draft.rules;
    const again = starterDb(threats);
    expect((await run(again, [])).startersUpdated).toEqual([]);
    expect(rulesWritten(again)).toEqual([]);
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
    const looked = { ...row, intel_refreshed_at: "2026-12-13T00:00:00Z" };
    expect(intelUpdate(looked, { kev, epss: new Map([["CVE-2026-142748", { epss: 0.9, percentile: 0.99 }]]), exploitDb: null, poc: new Set(["CVE-2026-142748"]) }, NOW)).toEqual({
      kev_date_added: "2026-12-09",
      kev_ransomware: true,
      epss: 0.9,
      epss_percentile: 0.99,
      public_exploit_seen_at: NOW.toISOString(),
      intel_refreshed_at: NOW.toISOString(),
    });
    expect(intelUpdate(row, { kev: null, epss: null, exploitDb: null, poc: null }, NOW)).toEqual({});
    // Absent from a KEV feed we read: not on KEV. An exploit signal, once seen, is never cleared.
    expect(intelUpdate({ ...looked, public_exploit_seen_at: "2026-12-01T00:00:00Z" }, { kev: new Map(), epss: null, exploitDb: null, poc: new Set() }, NOW)).toEqual({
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
