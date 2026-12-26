// @vitest-environment node
import { describe, expect, it } from "vitest";
import { writeFileSync } from "node:fs";
import { PDFDocument } from "pdf-lib";
import { renderHtmlPdf } from "./htmlPdf";
import type { Pulse } from "./pulse";
import { renderPulseSummaryHtml, summaryFileName } from "./pulseSummaryPdf";

const full: Pulse = {
  generatedAt: "2026-12-26T09:00:00Z",
  sites: { monitored: 12, checkedRecently: 11, notChecked: 1, foundNotMonitored: 4 },
  findings: { open: 31, critical: 2, high: 7, knownExploited: 1, overdue: 3, inProgress: 4, accepted: 5, complete: true },
  certificates: { expired: 1, expiringSoon: 2, unknown: 1 },
  uptime: { down: 1, monitored: 12 },
  threats: { exposed: 2 },
  tests: { active: 1 },
  change: { since: "2026-11-26T09:00:00Z", found: 9, fixed: 14, events: [] },
  timeToFix: { days: 90, cases: 21, medianDays: 6.2, bySeverity: {} as never },
  assets: null,
  attention: [
    { key: "exploited", count: 1, text: "open finding on a flaw attackers are using now", href: "/x" },
    { key: "threats", count: 2, text: "exposures to tracked threats still to fix", href: "/x" },
    { key: "certs_expired", count: 1, text: "certificate has expired", href: "/x" },
    { key: "critical", count: 2, text: "critical findings are open", href: "/x" },
  ],
  couldNotCheck: [],
};
const TREND = { since: "2026-11-27", open: 36, critical: 3 };
const html = (over: Partial<Pulse> = {}, rest: { trend?: typeof TREND; company?: string } = {}) =>
  renderPulseSummaryHtml({ pulse: { ...full, ...over }, trend: rest.trend ?? null, company: rest.company ?? null });

describe("the one-page summary", () => {
  it("gives the position, the three most urgent things and what changed", () => {
    const page = html({}, { trend: TREND, company: "Ann & Co" });
    expect(page).toContain("Ann &amp; Co");
    expect(page).toContain("31: 2 critical, 7 high, 22 lower");
    expect(page).toContain("certificate has expired");
    expect(page).not.toContain("critical findings are open");
    expect(page).toContain("And 1 more on the dashboard.");
    expect(page).toContain("In the last 30 days, 9 found and 14 fixed.");
    expect(page).toContain("5 fewer open findings than on 27 November: 36 then, 31 now.");
    expect(page).toContain("6 days, the middle of 21 in the last 90 days");
    expect(page).toContain("isn't a penetration test");
  });

  it("says what couldn't be read, and never shows it as zero or as all clear", () => {
    const page = html({ sites: null, threats: null, attention: [], couldNotCheck: ["sites", "threats"], findings: { ...full.findings!, complete: false } }, { trend: TREND });
    expect(page).toMatch(/We couldn(&#39;|')t read these when this was made: your sites, tracked threats\./);
    expect(page).toContain("at least 31");
    expect(page).toContain("Nothing urgent in the parts we could check.");
    expect(page).not.toContain("Sites monitored");
    expect(page).not.toContain("then, 31 now");
  });

  it("fits one page with everything on it", async () => {
    const page = html({ couldNotCheck: ["assets"], findings: { ...full.findings!, complete: false } }, { trend: TREND, company: "A company with quite a long name in Scotland Limited" });
    const pdf = await renderHtmlPdf(page);
    if (process.env.PDF_OUT) writeFileSync(process.env.PDF_OUT, pdf);
    expect((await PDFDocument.load(pdf)).getPageCount()).toBe(1);
    expect(summaryFileName(full.generatedAt)).toBe("security-summary-2026-12-26.pdf");
  });
});
