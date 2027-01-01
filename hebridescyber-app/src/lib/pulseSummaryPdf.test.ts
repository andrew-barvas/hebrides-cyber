// @vitest-environment node
import { describe, expect, it } from "vitest";
import { PDFDocument } from "pdf-lib";
import { renderHtmlPdf } from "./htmlPdf";
import type { Pulse } from "./pulse";
import { renderPulseSummaryHtml, summaryFileName } from "./pulseSummaryPdf";

const full: Pulse = {
  generatedAt: "2026-12-26T09:00:00Z",
  sites: { monitored: 12, checkedRecently: 11, notChecked: 1, foundNotMonitored: 4 },
  findings: { open: 31, critical: 2, high: 7, info: 10, knownExploited: 1, overdue: 3, inProgress: 4, accepted: 5, setAside: 6, complete: true },
  certificates: { expired: 1, expiringSoon: 2, unknown: 1 },
  uptime: { down: 1, monitored: 12, notKnown: 2 },
  threats: { exposed: 2, unsettled: 3 },
  tests: { active: 1 },
  change: { since: "2026-11-26T09:00:00Z", found: 9, fixed: 14, events: [] },
  timeToFix: { days: 90, cases: 21, medianDays: 6.2, bySeverity: {} as never },
  assets: { known: 20, byKind: [{ kind: "web_host", known: 14, seenRecently: 12 }, { kind: "device", known: 4, seenRecently: 3 }, { kind: "kit_item", known: 2, seenRecently: null }] },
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
    expect(page).toContain("31: 2 critical, 7 high, 12 lower, 10 for information only");
    expect(page).toContain("certificate has expired");
    expect(page).not.toContain("critical findings are open");
    expect(page).toContain("And 1 more on the dashboard.");
    expect(page).toContain("In the last 30 days, 9 found and 14 fixed, not counting those for information only.");
    expect(page).toContain("5 fewer open findings than on 27 November: 36 then, 31 now.");
    expect(page).toContain("6 days, the middle of 21 in the last 90 days");
    expect(page).toContain("isn't a penetration test");
  });

  it("says what couldn't be read, and never shows it as zero or as all clear", () => {
    const page = html({ sites: null, threats: null, attention: [], couldNotCheck: ["sites", "threats"], findings: { ...full.findings!, complete: false } }, { trend: TREND });
    expect(page).toMatch(/We couldn(&#39;|')t read these when this was made: monitored sites, tracked threats\./);
    expect(page).toContain("at least 31");
    expect(page).toContain("Nothing urgent in the parts we could check.");
    expect(page).not.toContain("Sites monitored");
    expect(page).not.toContain("then, 31 now");
  });

  it("says how many findings came back, only when some did", () => {
    expect(html({ cameBack: { count: 2, items: [] } })).toContain("2 findings that looked fixed have come back in the last 30 days and are still open.");
    expect(html({ cameBack: { count: 1, items: [] } })).toContain("1 finding that looked fixed has come back in the last 30 days and is still open.");
    expect(html({ cameBack: { count: 0, items: [] } })).not.toContain("come back");
  });

  it("puts another account's name in the file name, so two can't be mixed up", () => {
    expect(summaryFileName("2026-12-26T09:00:00Z")).toBe("security-summary-2026-12-26.pdf");
    expect(summaryFileName("2026-12-26T09:00:00Z", 'Ann & "Co" Ltd')).toBe("security-summary-ann-co-ltd-2026-12-26.pdf");
  });

  it("never lets an old, unread or set-aside figure look like none", () => {
    const page = html({ threats: { exposed: 0, unsettled: 3 }, uptime: { down: 0, monitored: 3, notKnown: 3 }, certificates: { expired: 0, expiringSoon: 0, unknown: 12 }, attention: [] });
    expect(page).toContain("0 confirmed exposures still to fix, 3 more possible, accepted or not yet checked");
    expect(page).toContain("<b>Sites down now</b></td><td>not known<");
    expect(page).toContain("not known for any site");
    expect(page).toContain("<b>Snoozed or dismissed</b></td><td>6<");
    expect(page).toContain("Nothing urgent in the parts we could check.");
  });

  it("says how much of the asset list was seen, and what a team member's copy leaves out", () => {
    expect(html()).toMatch(/Websites and hostnames: 12 of 14 seen recently\. Devices: 3 of 4 seen recently\. Office kit: 2, listed, not looked for/);
    const shared = html({ shared: true, uptime: null, tests: null, certificates: null, threats: null, attention: [] });
    expect(shared).toContain("shown only to the account");
    expect(shared).toContain("Nothing urgent in the parts we could check.");
  });

  it("names the file by the date on the page, not the UTC one", () => {
    expect(summaryFileName("2026-07-01T23:30:00Z")).toBe("security-summary-2026-07-02.pdf");
  });

  it("fits one page with everything on it", async () => {
    const page = html({ couldNotCheck: ["deadlines", "assets"], findings: { ...full.findings!, complete: false } }, { trend: TREND, company: "A company with quite a long name in Scotland Limited" });
    const pdf = await renderHtmlPdf(page);
    expect((await PDFDocument.load(pdf)).getPageCount()).toBe(1);
    expect(summaryFileName(full.generatedAt)).toBe("security-summary-2026-12-26.pdf");
  });
});
