// @vitest-environment node
// A busy account: one site scanned over and over, so another site's last scan is
// far down the list. Everything that says something about "each site's latest
// scan" must still find it.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { planGate } = vi.hoisted(() => ({ planGate: vi.fn() }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate }));

import { loadLatestHostScans } from "./emergingThreatAlerts";
import { loadEstateMap } from "./estateMap";
import { loadEvidencePack } from "./evidencePack";
import { syncFindingLifecycle } from "./findingLifecycle";
import { loadFindingsView } from "./findingsView";
import { latestScanOfEachSite } from "./latestScans";
import { loadPortfolioInput } from "./portfolioData";
import { loadEvidenceFacts } from "./questionnaire/evidence";
import { findPreviousFindings } from "./scanReport";
import { latestHostScans } from "./threatWatch/observe";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-29T12:00:00.000Z");
const minutesAgo = (n: number) => new Date(NOW.getTime() - n * 60_000).toISOString();
const id = (n: number) => `s${String(n).padStart(6, "0")}`;
const BUSY = "https://busy.example.test/";
const QUIET = "https://quiet.example.test/";
const DAY = 24 * 60;

const quietResults = {
  findings: [{ checkId: "nuclei.cve-1", title: "Old Apache", detail: "Upgrade it.", threatIntel: { knownExploited: true } }],
  tls: { status: "checked", certificateExpiresAt: "2027-03-01T00:00:00Z", issuer: "LE" },
  fingerprint: { status: "checked", technologies: [{ name: "nginx", version: "1.20.0", category: "", confidence: "high", source: "header" }], riskySoftware: [] },
};

function busyAccount(): MemoryDb {
  const scans: Array<Record<string, unknown>> = Array.from({ length: 1200 }, (_, i) => ({ id: id(i), owner: "o1", target_url: BUSY, status: "completed", created_at: minutesAgo(i + 1), scan_results: null }));
  scans.push({ id: id(5000), owner: "o1", target_url: QUIET, status: "completed", created_at: minutesAgo(20 * DAY), scan_results: [{ results: quietResults }] });
  scans.push({ id: id(5001), owner: "o1", target_url: QUIET.slice(0, -1), status: "completed", created_at: minutesAgo(25 * DAY), scan_results: null });
  scans.push({ id: id(5002), owner: "o1", target_url: QUIET, status: "failed", created_at: minutesAgo(5 * DAY), scan_results: null });
  scans.push({ id: id(9000), owner: "o2", target_url: "https://someone-else.test/", status: "completed", created_at: minutesAgo(1), scan_results: null });
  const db = memoryDb({
    scans,
    scan_results: [
      { id: "r1", scan_id: id(0), score: 90, results: { findings: [] }, findings: [] },
      { id: "r2", scan_id: id(5000), score: 40, results: quietResults, findings: quietResults.findings },
    ],
    finding_lifecycle: [{ id: "f1", owner: "o1", target_host: "quiet.example.test", check_id: "nuclei.cve-1", severity: "critical", title: "Old Apache", first_seen_at: minutesAgo(30 * DAY), last_seen_at: minutesAgo(20 * DAY), resolved_at: null, last_scan_id: id(5000), source: "base" }],
    monitored_targets: [{ id: "t1", owner: "o1", target_url: BUSY }, { id: "t2", owner: "o1", target_url: QUIET }],
    version_reads: [],
  });
  db.maxRows = 1000;
  return db;
}

beforeEach(() => {
  planGate.mockReset().mockResolvedValue("denied");
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("latestScanOfEachSite", () => {
  it("finds every site's newest completed scan, newest first, whatever the spelling of its address", async () => {
    const read = await latestScanOfEachSite(busyAccount().client, "o1");
    expect(read.ok && [...read.byHost].map(([host, s]) => [host, s.id])).toEqual([["busy.example.test", id(0)], ["quiet.example.test", id(5000)]]);
  });

  it("skips an address that isn't one, and says when it couldn't read them", async () => {
    const db = memoryDb({ scans: [{ id: "s1", owner: "o1", target_url: "not a url", status: "completed", created_at: minutesAgo(1) }] });
    expect(await latestScanOfEachSite(db.client, "o1")).toEqual({ ok: true, byHost: new Map() });
    db.fail({ table: "latest_scans", op: "select", message: "timeout" });
    expect(await latestScanOfEachSite(db.client, "o1")).toMatchObject({ ok: false, error: { message: "timeout" } });
  });
});

describe("a site last scanned long ago, on a busy account", () => {
  it("keeps its exploit data in the findings list", async () => {
    const view = await loadFindingsView(busyAccount().client, "o1", NOW);
    expect(view.ok && view.data.rows[0]).toMatchObject({ host: "quiet.example.test", knownExploited: true, detail: "Upgrade it.", scanId: id(5000) });
  });

  it("is on the estate map with its report and certificate", async () => {
    const out = await loadEstateMap(busyAccount().client, "o1");
    const hosts = out.ok ? out.map.domains.flatMap((d) => d.hosts) : [];
    expect(hosts.find((h) => h.host === "quiet.example.test")).toMatchObject({ scanId: id(5000) });
  });

  it("is in the evidence pack and the questionnaire answers", async () => {
    const pack = await loadEvidencePack(busyAccount().client, "o1", NOW);
    expect(pack.sites.map((s) => s.host)).toEqual(["busy.example.test", "quiet.example.test"]);
    const facts = await loadEvidenceFacts(busyAccount().client, "o1", NOW);
    expect(facts.sites.map((s) => s.host)).toContain("quiet.example.test");
  });

  it("isn't 'never scanned' in the portfolio report", async () => {
    const report = await loadPortfolioInput(busyAccount().client, "o1", NOW);
    expect(report.sites.map((s) => s.scan?.id)).toEqual([id(0), id(5000)]);
  });

  it("has something to compare its next scan with, so what's new is alerted on", async () => {
    expect(await findPreviousFindings(busyAccount().client, "o1", id(9999), QUIET, NOW.toISOString())).toEqual(quietResults.findings);
  });

  it("keeps the date a finding was first seen when it starts being tracked", async () => {
    const db = busyAccount();
    db.tables.finding_lifecycle = [];
    const findings = [{ checkId: "nuclei.cve-1", severity: "critical", title: "Old Apache", detail: "Upgrade it." }] as never;
    await syncFindingLifecycle(db.client, { ownerId: "o1", scanId: id(9999), targetUrl: QUIET, scanAt: NOW.toISOString(), findings, extendedCheckIds: new Set(), extended: undefined });
    expect(db.tables.finding_lifecycle[0]).toMatchObject({ check_id: "nuclei.cve-1", first_seen_at: minutesAgo(20 * DAY) });
  });

  it("is checked by Threat Watch and the emerging-threat alerts", async () => {
    expect((await latestHostScans(busyAccount().client, "o1", NOW)).get("quiet.example.test")?.id).toBe(id(5000));
    expect((await loadLatestHostScans(busyAccount().client, "o1", NOW)).map((h) => h.host)).toContain("quiet.example.test");
  });
});
