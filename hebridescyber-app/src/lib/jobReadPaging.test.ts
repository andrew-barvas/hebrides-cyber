// @vitest-environment node
// Reads that jobs and pages used to have cut short at Supabase's 1,000 rows:
// the 1,001st row is read, and a page that fails is an error, or whatever the
// caller shows for "couldn't read", never a short list.
import type { SupabaseClient } from "@supabase/supabase-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));
const { crtSh, tracker } = vi.hoisted(() => ({ crtSh: vi.fn(), tracker: { closed: [] as string[] } }));
vi.mock("./scanners/recon", async (orig) => ({ ...(await orig<typeof import("./scanners/recon")>()), fetchCrtSh: crtSh }));
vi.mock("./ticketLinks", async (orig) => ({
  ...(await orig<typeof import("./ticketLinks")>()),
  findTicketIntegration: vi.fn(async () => ({ provider: "jira", auto_close_enabled: true })),
  buildProviderClient: vi.fn(() => ({
    provider: "jira",
    closeIssue: async (key: string) => (tracker.closed.push(key), { ok: true, detail: "closed" }),
    addComment: async () => ({ ok: true }),
  })),
}));

import { loadExistingAssets, mirrorTargetContext } from "./assetRegister/store";
import { runEasmDiscovery } from "./easmDiscovery";
import { runEasmPipeline } from "./easmPipeline";
import { loadEligibleOwners } from "./emergingThreatAlerts";
import { loadTargetContexts } from "./estatePriority";
import { sendKevAlertIfReady } from "./kevRecheck/service";
import { sendMonthlyDigest } from "./monthlyDigest";
import { collectRecentScanStats } from "./newsletter";
import { loadScoreHistory } from "./reportTrends";
import { gatherReportData } from "./scheduledReports";
import { loadExposurePage } from "./threatWatch/exposures";
import { loadThreatNudge } from "./threatWatch/fixReport";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";
import { closeVerifiedThreatTickets } from "./threatWatch/threatTickets";
import { findOpenTicketLinks } from "./ticketLinks";
import { createMonitorsForTargets } from "./uptimeService";
import { sendWeeklyFixEmails } from "./weeklyFixEmail";

type Row = Record<string, unknown>;
const CAP = 1000;
const NOW = new Date("2026-12-24T12:00:00.000Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();
const pad = (n: number) => String(n).padStart(6, "0");
const site = (n: number) => `https://s${pad(n)}.example.test`;
const LAST = site(CAP);

/** One row more than a single answer carries; ids sort in the order made. */
const rows = (make: (i: number) => Row, count = CAP + 1): Row[] => Array.from({ length: count }, (_, i) => ({ id: `r${pad(i)}`, ...make(i) }));

function capped(seed: Record<string, Row[]>): MemoryDb {
  const db = memoryDb(seed);
  db.maxRows = CAP;
  return db;
}
/** The first page of `table` arrives, the second fails. */
function secondPageFails(db: MemoryDb, table: string): SupabaseClient {
  db.fail({ table, op: "select", message: "timeout", after: 1 });
  return db.client;
}

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
  vi.spyOn(console, "error").mockImplementation(() => {});
  sendEmailMock.mockReset();
  sendEmailMock.mockResolvedValue({ ok: true });
  tracker.closed = [];
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("runEasmPipeline", () => {
  const accounts = () => capped({ subscriptions: rows((i) => ({ owner: `o${pad(i)}`, status: "active" })), monitored_targets: rows((i) => ({ owner: `o${pad(i)}`, target_url: site(i) })), users: [{ id: `o${pad(CAP)}`, is_admin: true }] });

  it("sweeps the site of the 1,001st account", async () => {
    expect(await runEasmPipeline(accounts().client, { dryRun: true })).toMatchObject({ targetsConsidered: CAP + 1, targetsSwept: 1 });
  });
  it("sweeps one account's 1,001st site", async () => {
    const db = capped({ subscriptions: [{ id: "s", owner: "o", status: "active" }], monitored_targets: rows((i) => ({ owner: "o", target_url: site(i) })), users: [{ id: "o", is_admin: true }] });
    expect(await runEasmPipeline(db.client, { dryRun: true })).toMatchObject({ targetsSwept: CAP + 1 });
  });
  it.each(["subscriptions", "monitored_targets"])("fails when a later page of %s can't be read", async (table) => {
    await expect(runEasmPipeline(secondPageFails(accounts(), table), { dryRun: true })).rejects.toThrow("timeout");
  });
});

describe("loadEligibleOwners", () => {
  const db = () => capped({ subscriptions: rows((i) => ({ owner: `o${pad(i)}`, plan: "pro", status: "active" })), users: [] });
  it("includes the 1,001st paying account", async () => {
    expect(await loadEligibleOwners(db().client)).toHaveLength(CAP + 1);
  });
  it("fails when a later page can't be read", async () => {
    await expect(loadEligibleOwners(secondPageFails(db(), "subscriptions"))).rejects.toThrow("Could not load subscriptions: timeout");
  });
});

describe("sendWeeklyFixEmails", () => {
  const db = () => capped({ subscriptions: rows((i) => ({ owner: `o${pad(i)}`, status: "active", notify_weekly_fix: false })) });
  it("considers the 1,001st account", async () => {
    expect(await sendWeeklyFixEmails(db().client, { now: NOW })).toMatchObject({ skipped: CAP + 1, errors: [] });
  });
  it("fails when a later page can't be read", async () => {
    await expect(sendWeeklyFixEmails(secondPageFails(db(), "subscriptions"), { now: NOW })).rejects.toThrow("timeout");
  });
});

describe("sendMonthlyDigest", () => {
  const finding = (checkId: string) => ({ severity: "low", title: checkId, detail: "", checkId });
  const base = { subscriptions: [{ id: "s", owner: "o", status: "active" }], users: [{ id: "o", email: "jo@example.test" }] };
  // Newest first by id, so the month-old comparison is the row past the cap.
  const history = () =>
    capped({
      ...base,
      monitored_targets: [{ id: "t", owner: "o", target_url: site(0) }],
      scans: rows((i) => ({ owner: "o", status: "completed", target_url: site(0), created_at: i === CAP ? ago(30) : new Date(NOW.getTime() - i * 60_000).toISOString() })),
      scan_results: rows((i) => ({ scan_id: `r${pad(i)}`, score: i === CAP ? 60 : 80, results: { findings: i === CAP ? [finding("a.one"), finding("b.two")] : [finding("a.one")] } })),
    });
  const estate = () =>
    capped({
      ...base,
      monitored_targets: rows((i) => ({ owner: "o", target_url: site(i) })),
      scans: [{ id: "scan", owner: "o", status: "completed", target_url: LAST, created_at: ago(1) }],
      scan_results: [{ id: "res", scan_id: "scan", score: 70, results: { findings: [] } }],
    });

  it("compares with a scan past the first 1,000", async () => {
    expect(await sendMonthlyDigest(history().client)).toMatchObject({ sent: 1, errors: [] });
    const { html } = sendEmailMock.mock.calls[0][0];
    expect(html).toContain("80/100 (+20)");
    expect(html).toContain("0 new · 1 fixed");
  });
  it("covers the 1,001st site", async () => {
    expect(await sendMonthlyDigest(estate().client)).toMatchObject({ sent: 1 });
    expect(sendEmailMock.mock.calls[0][0].html).toContain(new URL(LAST).hostname);
  });
  it("emails the 1,001st account", async () => {
    const db = capped({ subscriptions: rows((i) => ({ owner: `o${pad(i)}`, status: "active" })) });
    expect(await sendMonthlyDigest(db.client)).toMatchObject({ skipped: CAP + 1 });
  });
  it.each([
    ["scans", history],
    ["scan_results", history],
    ["monitored_targets", estate],
  ])("sends nothing, and says why, when a later page of %s fails", async (table, make) => {
    const out = await sendMonthlyDigest(secondPageFails(make(), table));
    expect(out).toMatchObject({ sent: 0, skipped: 0, errors: ["o: timeout"] });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
  it("fails when a later page of accounts can't be read", async () => {
    const db = capped({ subscriptions: rows((i) => ({ owner: `o${pad(i)}`, status: "active" })) });
    await expect(sendMonthlyDigest(secondPageFails(db, "subscriptions"))).rejects.toThrow("timeout");
  });
});

describe("gatherReportData", () => {
  const db = () => capped({ monitored_targets: rows((i) => ({ owner: "o", target_url: site(CAP - i) })) });
  it("reports the 1,001st site, in a steady order", async () => {
    const out = await gatherReportData(db().client, "o", null, NOW);
    expect(out.map((s) => s.targetUrl)).toEqual(Array.from({ length: CAP + 1 }, (_, i) => site(i)));
  });
  it("fails when a later page can't be read", async () => {
    await expect(gatherReportData(secondPageFails(db(), "monitored_targets"), "o", null, NOW)).rejects.toThrow("Could not read monitored sites: timeout");
  });
});

describe("the asset register", () => {
  const sites = () => capped({ monitored_targets: rows((i) => ({ owner: "o", target_url: site(i), criticality: "normal" })) });
  const linked = () =>
    capped({
      assets: [{ id: "a", owner: "o", kind: "web_host", asset_key: "a.example.test" }],
      asset_sources: rows((i) => ({ owner: "o", asset_id: "a", source: "easm", source_id: `src${i}`, first_linked_at: ago(1) })),
    });

  it("finds the 1,001st monitored site", async () => {
    const db = sites();
    expect(await mirrorTargetContext(db.client, "o", new URL(LAST).hostname, { criticality: "high", environment: null })).toBe(1);
    expect(db.rows("monitored_targets")[CAP].criticality).toBe("high");
  });
  it("fails when a later page of sites can't be read", async () => {
    await expect(mirrorTargetContext(secondPageFails(sites(), "monitored_targets"), "o", new URL(LAST).hostname, { criticality: "high", environment: null })).rejects.toThrow("read failed");
  });
  it("reads an asset's 1,001st source", async () => {
    expect((await loadExistingAssets(linked().client, "o"))[0].sources).toHaveLength(CAP + 1);
  });
  it("fails when a later page of sources can't be read", async () => {
    await expect(loadExistingAssets(secondPageFails(linked(), "asset_sources"), "o")).rejects.toThrow("asset_sources: timeout");
  });
});

describe("runEasmDiscovery", () => {
  const known = () => capped({ asset_inventory: rows((i) => ({ owner: "o", hostname: `h${pad(i)}.example.test` })) });
  beforeEach(() => {
    crtSh.mockReset();
    crtSh.mockResolvedValue({ ok: true, json: async () => [] });
  });
  it("knows the 1,001st hostname already", async () => {
    expect((await runEasmDiscovery(known().client, "o", "example.test")).assetsDiscovered).toBe(CAP + 1);
  });
  it("decides nothing when a later page of known hostnames fails, and logs no domain", async () => {
    const out = await runEasmDiscovery(secondPageFails(known(), "asset_inventory"), "o", "example.test");
    expect(out).toMatchObject({ assetsDiscovered: 0, newAssets: 0, ctRead: false });
    expect(crtSh).not.toHaveBeenCalled();
    expect(JSON.stringify(vi.mocked(console.error).mock.calls)).not.toContain("example.test");
  });
});

describe("loadTargetContexts", () => {
  const db = () =>
    capped({
      monitored_targets: rows((i) => ({ owner: "o", target_url: site(i), criticality: "high" })),
      assets: rows((i) => ({ owner: "o", kind: "web_host", asset_key: `m${pad(i)}.example.test`, criticality: "low", context_updated_at: ago(1) })),
    });
  it("reads the 1,001st site's and asset's context", async () => {
    const out = await loadTargetContexts(db().client, "o");
    expect(out.complete).toBe(true);
    expect(out.contexts.get(new URL(LAST).hostname)?.criticality).toBe("high");
    expect(out.contexts.get(`m${pad(CAP)}.example.test`)?.criticality).toBe("low");
  });
  it.each(["monitored_targets", "assets"])("is incomplete when a later page of %s fails", async (table) => {
    expect((await loadTargetContexts(secondPageFails(db(), table), "o")).complete).toBe(false);
  });
});

describe("sendKevAlertIfReady", () => {
  const db = () => capped({ emerging_threat_alerts: rows((i) => ({ owner: "o", cve_id: "CVE-2099-1", target_host: `h${i}`, kit_item_id: null, recheck_status: i === CAP ? "confirmed" : "cleared", confidence: "affected", product: "p", matched_at: ago(1) })), kev_alerts: [], users: [{ id: "o", email: "jo@example.test", is_admin: true }] });
  const opts = { now: NOW, siteUrl: "https://www.example.test" } as Parameters<typeof sendKevAlertIfReady>[3];
  it("alerts when only the 1,001st site is affected", async () => {
    const d = db();
    expect((await sendKevAlertIfReady(d.client, "o", "CVE-2099-1", opts)).outcome).toBe("sent");
    expect(d.rows("emerging_threat_alerts")[CAP].notified_at).toBe(NOW.toISOString());
  });
  it("fails, and sends nothing, when a later page can't be read", async () => {
    expect((await sendKevAlertIfReady(secondPageFails(db(), "emerging_threat_alerts"), "o", "CVE-2099-1", opts)).outcome).toBe("failed");
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
});

describe("collectRecentScanStats", () => {
  const db = () => capped({ scan_results: rows(() => ({ created_at: ago(1), results: { findings: [{ severity: "low", title: "Missing HSTS header" }] } })) });
  it("counts every scan of the week", async () => {
    expect(await collectRecentScanStats(db().client)).toMatchObject({ totalScans: CAP + 1, findingsBySeverity: { low: CAP + 1 } });
  });
  it("fails rather than publish low figures", async () => {
    await expect(collectRecentScanStats(secondPageFails(db(), "scan_results"))).rejects.toThrow("Could not read the week's scan results: timeout");
  });
});

describe("loadScoreHistory", () => {
  const db = () =>
    capped({
      monitored_targets: rows((i) => ({ owner: "o", target_url: site(i) })),
      scans: rows((i) => ({ owner: "o", status: "completed", target_url: site(i), created_at: ago(1) })),
      scan_results: rows((i) => ({ scan_id: `r${pad(i)}`, score: 50 })),
    });
  it("has a trend for the 1,001st site", async () => {
    expect((await loadScoreHistory(db().client, "o", new Date(ago(10)), NOW))?.get(new URL(LAST).hostname)).toHaveLength(1);
  });
  it.each(["monitored_targets", "scans"])("has no trend at all when a later page of %s fails", async (table) => {
    expect(await loadScoreHistory(secondPageFails(db(), table), "o", new Date(ago(10)), NOW)).toBeNull();
  });
});

describe("loadExposurePage by asset kind", () => {
  const db = () =>
    capped({
      threat_assets: rows((i) => ({ owner: "o", kind: "web_host", asset_key: `k${i}`, label: `l${i}` })),
      threat_exposures: rows((i) => ({ owner: "o", threat_id: "t", asset_id: `r${pad(i)}`, verdict: "exposed", status: "open", confidence: "confirmed", reason: "version_in_range", evidence: [], last_changed_at: new Date(NOW.getTime() + i * 1000).toISOString() })),
    });
  it("lists the newest first across every asset, the 1,001st included", async () => {
    const out = await loadExposurePage(db().client, "o", "t", { limit: 2, filters: { assetKind: "web_host" } });
    if (!out.ok) throw new Error(out.error);
    expect(out.exposures.map((e) => e.id)).toEqual([`r${pad(CAP)}`, `r${pad(CAP - 1)}`]);
    expect(out.nextCursor).not.toBeNull();
  });
  it("is an error when a later page of assets fails", async () => {
    expect(await loadExposurePage(secondPageFails(db(), "threat_assets"), "o", "t", { filters: { assetKind: "web_host" } })).toMatchObject({ ok: false, status: 500 });
  });
});

describe("loadThreatNudge", () => {
  const db = () =>
    capped({
      users: [{ id: "o", is_admin: true }],
      threat_exposures: rows(() => ({ owner: "o", threat_id: "t", status: "open", verdict: "error", last_changed_at: ago(9), check_error: { at: ago(9) } })),
      threat_alerts: [{ id: "al", owner: "o", threat_id: "t", asset_id: "a", exposure_id: `r${pad(CAP)}`, notified_at: ago(8), escalated_second_at: ago(4) }],
      threats: [],
      threat_versions: [],
    });
  beforeEach(() => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  });
  it("counts the 1,001st exposure", async () => {
    const d = db();
    d.tables.threats = [{ id: "t", slug: "big", current_version: 1, status: "published" }];
    d.tables.threat_versions = [{ id: "v", threat_id: "t", version: 1, snapshot: SNAPSHOT }];
    const out = await loadThreatNudge(d.client, "o", NOW);
    if (!out.ok) throw new Error(out.error);
    expect(out.nudge.stillOpen).toMatchObject([{ slug: "big", assets: 1 }]);
    expect(out.nudge.uncheckable).toMatchObject([{ slug: "big", assets: CAP + 1 }]);
  });
  it("is an error when a later page fails", async () => {
    // Three first pages, then the failure.
    const d = db();
    d.fail({ table: "threat_exposures", op: "select", message: "timeout", after: 3 });
    expect(await loadThreatNudge(d.client, "o", NOW)).toEqual({ ok: false, error: "timeout" });
  });
});
const SNAPSHOT = { schema: 1, slug: "big", name: "Big", cves: [], guidance: {}, sources: [] };

// Closing 1,001 tickets one by one takes a few seconds on a busy machine.
describe("tickets", { timeout: 30_000 }, () => {
  const links = () => capped({ ticket_links: rows((i) => ({ owner: "o", provider: "jira", target_host: "h", check_id: `c${i}`, exposure_id: `e${i}`, issue_key: `K-${i}`, closed_at: null })) });
  const exposures = Array.from({ length: CAP + 1 }, (_, i) => `e${i}`);

  it("closes the ticket of the 1,001st fixed exposure", async () => {
    expect(await closeVerifiedThreatTickets(links().client, "o", exposures)).toEqual({ closed: CAP + 1, failed: 0 });
  });
  it("closes none when a later read fails, so the next poll closes them all", async () => {
    expect(await closeVerifiedThreatTickets(secondPageFails(links(), "ticket_links"), "o", exposures)).toEqual({ closed: 0, failed: 0 });
    expect(tracker.closed).toEqual([]);
  });
  it("finds the 1,001st open ticket on one site", async () => {
    expect(await findOpenTicketLinks(links().client, "o", "jira", "h")).toHaveLength(CAP + 1);
  });
  it("fails when a later page of a site's tickets can't be read", async () => {
    await expect(findOpenTicketLinks(secondPageFails(links(), "ticket_links"), "o", "jira", "h")).rejects.toThrow("Could not read open tickets: timeout");
  });
});

describe("createMonitorsForTargets", () => {
  const db = () => capped({ monitored_targets: rows((i) => ({ owner: "o", target_url: site(i) })), uptime_monitors: [{ id: "m", owner: "o", provider: "p", target_url: LAST }] });
  const provider = { id: "p" } as unknown as Parameters<typeof createMonitorsForTargets>[2];
  it("recognises the 1,001st site", async () => {
    expect(await createMonitorsForTargets(db().client, "o", provider, [LAST])).toEqual([{ targetUrl: LAST, result: "exists" }]);
  });
  it("is an error when a later page fails", async () => {
    expect(await createMonitorsForTargets(secondPageFails(db(), "monitored_targets"), "o", provider, [LAST])).toMatchObject([{ result: "error", kind: "database" }]);
  });
});
