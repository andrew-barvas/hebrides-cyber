import { describe, expect, it } from "vitest";
import { snapshotScanThreatWatch } from "./scanSnapshotLoad";
import { IIS_PRESENCE_RULES } from "./starters";
import { memoryDb, type MemoryDb } from "./testDb";
import type { MatchRule } from "./catalogue";

const NOW = new Date("2026-12-15T09:00:00.000Z");
const ON = { THREAT_WATCH_ENABLED: "true" };

const snapshot = (slug: string, name: string, rules: MatchRule[], cves: string[] = []) => ({
  schema: 1,
  version: 1,
  publishedAt: "2026-12-10T00:00:00.000Z",
  changeNote: null,
  slug,
  name,
  severity: "critical",
  summary: "",
  affectedText: "",
  fixText: "",
  mitigationText: null,
  blogSlug: null,
  cves,
  rules,
  safeChecks: [],
  guidance: { fix: [], afterPatch: [] },
  sources: [],
});

const iisResults = {
  fingerprint: { status: "checked", technologies: [{ name: "IIS", version: null, category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
  extended: { nmap: { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" }] } },
};
const nginxResults = {
  fingerprint: { status: "checked", technologies: [{ name: "nginx", version: "1.25.3", category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
  extended: { nmap: { status: "completed", ports: [] } },
};

function seed(plan = "pro", status = "active"): MemoryDb {
  return memoryDb({
    subscriptions: [{ owner: "o1", plan, status }],
    users: [{ id: "o1", is_admin: false }],
    tool_kill_switches: [],
    threats: [
      { id: "t-iis", slug: "nemesiis", status: "published", current_version: 1 },
      { id: "t-draft", slug: "draft", status: "draft", current_version: 1 },
    ],
    threat_versions: [
      { threat_id: "t-iis", version: 1, snapshot: snapshot("nemesiis", "NemesIIS", IIS_PRESENCE_RULES, ["CVE-2026-1111"]) },
      { threat_id: "t-draft", version: 1, snapshot: snapshot("draft", "Draft", IIS_PRESENCE_RULES) },
    ],
    threat_cves: [{ threat_id: "t-iis", cve_id: "CVE-2026-1111", kev_date_added: "2026-12-01" }],
  });
}

const input = (results: unknown = iisResults) => ({ ownerId: "o1", scanId: "s1", targetUrl: "https://shop.example.test/", results: results as never });

describe("snapshotScanThreatWatch", () => {
  it("a site that answered with an error page is listed as Couldn't check, not as nothing matched", async () => {
    const results = { fingerprint: { status: "checked", httpStatus: 503, technologies: [], riskySoftware: [] } };
    const out = await snapshotScanThreatWatch(seed().client, input(results), { env: ON, now: NOW });
    expect(out).toMatchObject({ status: "checked", items: [{ slug: "nemesiis", verdict: "error", assets: [{ verdict: "error", reason: "source_failed" }] }] });
    expect(out.items[0].assets[0].note).toContain("error page (503)");
  });

  it("tests the scan against published threats and keeps what matched, with KEV", async () => {
    const db = seed();
    const tw = await snapshotScanThreatWatch(db.client, input(), { env: ON, now: NOW });
    expect(tw).toMatchObject({ status: "checked", evaluatedAt: NOW.toISOString(), threatsChecked: 1, serviceScanFailed: false, truncated: false });
    expect(tw.items).toHaveLength(1);
    expect(tw.items[0]).toMatchObject({ slug: "nemesiis", name: "NemesIIS", severity: "critical", kev: true, verdict: "possibly_exposed", cves: ["CVE-2026-1111"] });
    expect(tw.items[0].assets.map((a) => a.key).sort()).toEqual(["shop.example.test", "shop.example.test:443/tcp"]);
  });

  it("counts a threat nothing matched without listing it, and ignores drafts", async () => {
    const tw = await snapshotScanThreatWatch(seed().client, input(nginxResults), { env: ON, now: NOW });
    expect(tw).toMatchObject({ status: "checked", threatsChecked: 1, items: [] });
  });

  it("is off while Threat Watch is off, or the board's kill switch is on", async () => {
    expect((await snapshotScanThreatWatch(seed().client, input(), { env: {}, now: NOW })).status).toBe("off");
    const db = seed();
    db.tables.tool_kill_switches.push({ tool_name: "threat_watch.board", disabled: true });
    expect((await snapshotScanThreatWatch(db.client, input(), { env: ON, now: NOW })).status).toBe("off");
  });

  it("follows the per-host tier: below Pro, or a lapsed Pro, is not on the plan", async () => {
    expect((await snapshotScanThreatWatch(seed("basic").client, input(), { env: ON, now: NOW })).status).toBe("not_on_plan");
    expect((await snapshotScanThreatWatch(seed("pro", "cancelled").client, input(), { env: ON, now: NOW })).status).toBe("not_on_plan");
  });

  it("stores Couldn't check, never an empty result, when the plan or catalogue can't be read", async () => {
    const planDown = seed();
    planDown.fail({ table: "subscriptions", op: "select", message: "timeout" });
    expect((await snapshotScanThreatWatch(planDown.client, input(), { env: ON, now: NOW })).status).toBe("error");

    const catalogueDown = seed();
    catalogueDown.fail({ table: "threats", op: "select", message: "timeout" });
    const tw = await snapshotScanThreatWatch(catalogueDown.client, input(), { env: ON, now: NOW });
    expect(tw).toMatchObject({ status: "error", items: [], threatsChecked: 0 });
  });

  it("keeps the matches but leaves KEV unknown when threat_cves can't be read", async () => {
    const db = seed();
    db.fail({ table: "threat_cves", op: "select", message: "timeout" });
    const tw = await snapshotScanThreatWatch(db.client, input(), { env: ON, now: NOW });
    expect(tw.status).toBe("checked");
    expect(tw.items[0].kev).toBeNull();
  });

  it("is Couldn't check for a target with no host", async () => {
    expect((await snapshotScanThreatWatch(seed().client, { ...input(), targetUrl: "not a url" }, { env: ON, now: NOW })).status).toBe("error");
  });
});
