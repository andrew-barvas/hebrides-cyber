// Threat Watch in documents: the Cyber Essentials lines, the report section
// (HTML and both PDFs, drawn without a browser) and the weekly email's items.
import { PDFDocument } from "pdf-lib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assessCeReadiness } from "../cyberEssentialsReadiness";
import { ceReadinessFromRows, insuranceAnswers, renderEvidencePackHtml, type EvidencePack } from "../evidencePack";
import { renderEvidencePackPdf } from "../evidencePackPdf";
import { renderHtmlPdf } from "../htmlPdf";
import { renderLookoutReportHtml } from "../lookoutReportPdf";
import { fixBlocks, FIX_SECTION_TITLE, summariseThreatFixes, threatWatchCeLines, type ThreatFixEvidence } from "./fixEvidence";
import { loadFixReport, loadThreatNudge, threatFixSectionHtml } from "./fixReport";
import { memoryDb, type MemoryDb } from "./testDb";
import { exposureTimeline, threatMetrics } from "./timeline";
import type { ReportAsset, ThreatReportItem } from "./tracker";
import { STATUS_LABELS, type ExposureStatus } from "./transitions";

const NOW = new Date("2026-12-31T12:00:00.000Z");
const day = (n: number) => new Date(Date.UTC(2026, 11, n)).toISOString();

function asset(status: ExposureStatus, over: Partial<{ opened: string; patched: string | null; verified: string | null; verdict: ReportAsset["verdict"]; label: string; acceptedUntil: string | null; checkFailingSince: string | null }> = {}): ReportAsset {
  const opened = over.opened ?? day(1);
  const timeline = exposureTimeline({ status, first_seen_at: opened, first_alerted_at: opened, patched_at: over.patched ?? null, verified_at: over.verified ?? null }, [{ kind: "opened", at: opened }], NOW);
  return { exposureId: `${status}-${opened}`, label: over.label ?? "www.example.test", kindLabel: "Website", verdict: over.verdict ?? "exposed", status, statusLabel: STATUS_LABELS[status], timeline, dueAt: null, acceptedUntil: over.acceptedUntil ?? null, checkFailingSince: over.checkFailingSince ?? null, lastCheckedAt: "2026-12-20T06:00:00Z" };
}
function threat(assets: ReportAsset[], over: Partial<ThreatReportItem> = {}): ThreatReportItem {
  const dates = over.dates ?? { disclosedAt: "2026-11-28", kevDateAdded: "2026-11-30", publishedAt: day(1) };
  return { threatId: "t1", slug: "big-one", name: "Big <one>", severity: "high", cves: ["CVE-2026-1111"], metrics: threatMetrics(dates, assets.map((a) => a.timeline)), assets, ...over, dates };
}

describe("Cyber Essentials lines", () => {
  const none: ThreatFixEvidence = { fixedInWindow: 0, fixedLate: 0, openInWindow: 0, openLate: 0, possiblyLate: 0, patchedUnconfirmed: 0, accepted: 0, acceptedLate: 0, gone: 0, notAffected: 0 };

  it("counts each asset once, by what's confirmed", () => {
    const e = summariseThreatFixes([
      threat([
        asset("verified_fixed", { verified: day(5) }),
        asset("verified_fixed", { verified: day(20) }),
        asset("open"),
        asset("open", { verdict: "possibly_exposed" }),
        asset("in_progress", { opened: day(28) }),
        asset("patched_unverified", { patched: day(3) }),
        asset("risk_accepted"),
        asset("risk_accepted", { opened: day(28) }),
        asset("no_longer_seen"),
        asset("not_affected", { opened: day(28) }),
      ]),
    ]);
    expect(e).toEqual({ fixedInWindow: 1, fixedLate: 1, openLate: 1, possiblyLate: 1, openInWindow: 1, patchedUnconfirmed: 1, accepted: 2, acceptedLate: 1, gone: 1, notAffected: 1 });
  });

  it("covers critical and high threats, and any being exploited", () => {
    const medium = (kevDateAdded: string | null) => summariseThreatFixes([threat([asset("open")], { severity: "medium", dates: { disclosedAt: null, kevDateAdded, publishedAt: null } })]);
    expect(medium(null)).toEqual(none);
    expect(medium("2026-11-30").openLate).toBe(1);
  });

  it("an accepted risk is always a gap, never evidence", () => {
    const within = threatWatchCeLines({ ...none, accepted: 1 });
    expect(within).toMatchObject({ status: "partial", evidence: [] });
    expect(within.gaps[0]).toContain("Accepting a risk doesn't meet the 14-day requirement");
    expect(threatWatchCeLines({ ...none, accepted: 1, acceptedLate: 1 }).status).toBe("fail");
  });

  it("patched but unconfirmed is a gap too, and only a late exposure fails the control", () => {
    expect(threatWatchCeLines({ ...none, patchedUnconfirmed: 2 })).toMatchObject({ status: "partial", gaps: [expect.stringContaining("2 assets marked as patched")] });
    expect(threatWatchCeLines({ ...none, possiblyLate: 1 }).status).toBe("partial");
    expect(threatWatchCeLines({ ...none, openLate: 1 }).status).toBe("fail");
    const good = threatWatchCeLines({ ...none, fixedInWindow: 1, fixedLate: 1, gone: 2 });
    expect(good).toMatchObject({ status: null, gaps: [] });
    expect(good.evidence[0]).toContain("counts from the vendor's release");
    expect(good.evidence[2]).toContain("don't count as fixed");
    expect(threatWatchCeLines(none)).toEqual({ evidence: [], gaps: [], status: null });
  });

  it("move the security update control, and take back the scan's all-clear", () => {
    const control = (e: ThreatFixEvidence | null) => assessCeReadiness([], { threatWatch: e }).controls.find((c) => c.control === "Security update management")!;
    expect(control(null).status).toBe("pass");
    const accepted = control({ ...none, accepted: 1, acceptedLate: 1 });
    expect(accepted.status).toBe("fail");
    expect(accepted.evidence.join()).not.toContain("up to date");
    expect(control({ ...none, openInWindow: 1 }).status).toBe("partial");
    expect(control({ ...none, fixedInWindow: 1 }).status).toBe("pass");
  });

  it("answer the insurer's patching question, over a self-declared yes", () => {
    const ask = (threats: ThreatFixEvidence | null) =>
      insuranceAnswers({ rows: [], scannedSites: [{ host: "a", lastScanAt: day(1) }], m365Checked: null, workspaceChecked: null, answers: [{ questionKey: "updates.patch-window", answer: "yes", note: null }], threats }).find((a) => a.id === "patching")!;
    expect(ask(null).source).toBe("declared");
    expect(ask({ ...none, accepted: 1 })).toMatchObject({ source: "gap", answer: "Partly: a major threat isn't confirmed fixed" });
  });
});

describe("the report section", () => {
  const threats = [
    threat([
      asset("verified_fixed", { patched: day(3), verified: day(5) }),
      asset("risk_accepted", { label: "old.example.test", acceptedUntil: day(40) }),
      asset("open", { label: "x.example.test", checkFailingSince: day(20) }),
    ]),
  ];

  it("says what's confirmed, accepted and failing, and escapes names", () => {
    const html = threatFixSectionHtml({ ok: true, threats });
    expect(html).toContain("Big &lt;one&gt; (CVE-2026-1111)");
    expect(html).toContain("1 of 3 assets confirmed fixed, 1 within 14 days");
    expect(html).toContain("Risk accepted, not fixed (until 2027-01-09)");
    expect(html).toContain("Couldn't check since 2026-12-20");
    expect(html).toContain("not a promise");
    expect(html).not.toMatch(/\bsafe\b/i);
  });

  it("is left out with nothing to say, and says so when it couldn't be read", () => {
    expect(threatFixSectionHtml(null)).toBe("");
    expect(threatFixSectionHtml({ ok: true, threats: [] })).toBe("");
    expect(threatFixSectionHtml({ ok: false })).toContain("mean nothing was found");
  });

  it("lists up to 25 assets a threat", () => {
    const many = threat(Array.from({ length: 30 }, (_, i) => asset("open", { label: `h${i}` })), { cves: ["1", "2", "3", "4", "5"] });
    const [b] = fixBlocks([many]);
    expect([b.rows.length, b.more]).toEqual([25, 5]);
    expect(b.heading).toContain("and others");
    expect(threatFixSectionHtml({ ok: true, threats: [many] })).toContain("And 5 more assets");
  });

  const pages = async (bytes: Uint8Array | Buffer) => (await PDFDocument.load(new Uint8Array(bytes))).getPageCount();
  const pack = (t: EvidencePack["threats"]): EvidencePack => ({ company: "Acme", generatedAt: NOW.toISOString(), sites: [], ce: ceReadinessFromRows([], [], t?.ok ? summariseThreatFixes(t.threats) : null), insurance: [], fixFirst: [], threats: t });
  const lots = Array.from({ length: 6 }, (_, n) => threat(Array.from({ length: 30 }, (_, i) => asset("open", { label: `host-${n}-${i}.example.test` }))));

  it("draws in the evidence pack PDF without a browser", async () => {
    expect(renderEvidencePackHtml(pack({ ok: true, threats }))).toContain(FIX_SECTION_TITLE);
    const without = await pages(await renderEvidencePackPdf(pack(null)));
    expect(await pages(await renderEvidencePackPdf(pack({ ok: true, threats: lots })))).toBeGreaterThan(without);
    expect(await pages(await renderEvidencePackPdf(pack({ ok: false })))).toBeGreaterThan(0);
  });

  it("draws in the Lookout report PDF without a browser", async () => {
    const report = { period_start: "2026-12-01", period_end: "2026-12-31", status: "published" as const, summary: "Quiet.", published_at: day(31), acknowledged_at: null };
    const html = (t: EvidencePack["threats"]) => renderLookoutReportHtml({ report, items: [], gallery: [], threats: t, now: NOW });
    expect(html({ ok: true, threats })).toContain(FIX_SECTION_TITLE);
    expect(html(null)).not.toContain(FIX_SECTION_TITLE);
    expect(await pages(await renderHtmlPdf(html({ ok: true, threats: lots })))).toBeGreaterThan(await pages(await renderHtmlPdf(html(null))));
  });
});

describe("loading", () => {
  let db: MemoryDb;
  const exposure = (id: string, over: Record<string, unknown> = {}) => ({ id, owner: "o1", threat_id: "t1", asset_id: `a-${id}`, verdict: "exposed", status: "open", assignee: null, first_seen_at: day(1), first_alerted_at: day(1), patched_at: null, verified_at: null, due_at: null, accepted_until: null, last_changed_at: day(1), last_checked_at: day(30), check_error: null, ...over });
  beforeEach(() => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const snapshot = { schema: 1, version: 1, publishedAt: day(1), changeNote: null, slug: "big-one", name: "Big one", severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null, disclosedAt: null, cves: [], rules: [], safeChecks: [], guidance: { fix: [], afterPatch: [] }, sources: [] };
    db = memoryDb({
      subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
      users: [{ id: "o1", email: "o@example.test", is_admin: false }],
      threats: [{ id: "t1", slug: "big-one", status: "published", current_version: 1, published_at: day(1) }],
      threat_versions: [{ threat_id: "t1", version: 1, snapshot }],
      threat_assets: [{ id: "a-e1", kind: "web_host", label: "www.example.test" }],
      threat_exposures: [exposure("e1")],
    });
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("loadFixReport is for Pro with the flag on, and a failed read isn't an empty one", async () => {
    const load = () => loadFixReport(db.client, "o1", { now: NOW });
    expect(await load()).toMatchObject({ ok: true, threats: [{ slug: "big-one", metrics: { total: 1 } }] });
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect(await load()).toEqual({ ok: false });
    db.fail({ table: "subscriptions", op: "select", message: "boom", once: true });
    expect(await load()).toEqual({ ok: false });
    db.rows("subscriptions")[0].plan = "basic";
    expect(await load()).toBeNull();
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await load()).toBeNull();
  });

  const nudge = async () => {
    const r = await loadThreatNudge(db.client, "o1", NOW);
    if (!r.ok) throw new Error(r.error);
    return r.nudge;
  };

  it("the weekly email names a threat still open after its second escalation", async () => {
    db.rows("threat_alerts").push({ id: "al1", owner: "o1", exposure_id: "e1", notified_at: day(2), escalated_second_at: null });
    expect(await nudge()).toEqual({ stillOpen: [], uncheckable: [] });
    db.rows("threat_alerts")[0].escalated_second_at = day(9);
    expect((await nudge()).stillOpen).toEqual([{ name: "Big one", slug: "big-one", assets: 1, since: day(2) }]);
    db.rows("threat_exposures")[0].status = "in_progress";
    expect((await nudge()).stillOpen).toEqual([]);
  });

  it("and checks failing for 48 hours, counted once, never a closed or retired one", async () => {
    db.tables.threat_exposures = [
      exposure("e1", { check_error: { at: day(29) } }),
      exposure("e2", { verdict: "error", status: null, last_changed_at: day(10) }),
      exposure("e3", { verdict: "error", status: null, last_changed_at: day(31) }),
      exposure("e4", { status: "verified_fixed", check_error: { at: day(5) } }),
    ];
    expect((await nudge()).uncheckable).toEqual([{ name: "Big one", slug: "big-one", assets: 2, since: day(10) }]);
    db.rows("threats")[0].status = "retired";
    expect(await nudge()).toEqual({ stillOpen: [], uncheckable: [] });
  });

  it("is quiet without the flag, a paid plan or the tables, and reports a failure", async () => {
    db.fail({ table: "threat_alerts", op: "select", message: "boom", once: true });
    expect(await loadThreatNudge(db.client, "o1", NOW)).toMatchObject({ ok: false });
    db.fail({ table: "subscriptions", op: "select", message: "boom", once: true });
    expect(await loadThreatNudge(db.client, "o1", NOW)).toMatchObject({ ok: false });
    db.fail({ table: "threat_alerts", op: "select", message: "none", code: "42P01", once: true });
    expect(await nudge()).toEqual({ stillOpen: [], uncheckable: [] });
    db.rows("subscriptions")[0].status = "cancelled";
    db.rows("threat_exposures")[0].check_error = { at: day(1) };
    expect(await nudge()).toEqual({ stillOpen: [], uncheckable: [] });
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await nudge()).toEqual({ stillOpen: [], uncheckable: [] });
  });
});
