import { describe, expect, it, vi } from "vitest";
import type { Pulse } from "./pulse";
import { runDueSummaryEmail, type SummaryEmailDeps } from "./pulseSummaryEmail";
import { renderPulseSummaryHtml } from "./pulseSummaryPdf";
import type { ScheduledReport } from "./scheduledReports";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-04T00:15:00Z");
const pulse = (over: Partial<Pulse> = {}): Pulse => ({
  generatedAt: NOW.toISOString(),
  sites: { monitored: 3, checkedRecently: 2, notChecked: 1, foundNotMonitored: 0 },
  findings: { open: 41, critical: 2, high: 7, info: 5, knownExploited: 1, overdue: 6, inProgress: 0, accepted: 4, setAside: 9, complete: true },
  certificates: { expired: 0, expiringSoon: 1, unknown: 0 },
  uptime: null,
  threats: null,
  tests: null,
  change: { since: "2026-12-05T00:15:00.000Z", found: 11, fixed: 23, events: [] },
  timeToFix: { days: 90, cases: 23, medianDays: 8.4, bySeverity: {} as never },
  assets: null,
  attention: [{ key: "critical", count: 2, text: "critical findings are open", href: "/x" }],
  couldNotCheck: [],
  ...over,
});
const TREND = { since: "2026-12-05", open: 53, critical: 4 };
const report: ScheduledReport = { id: "r1", owner: "o1", kind: "board", target_url: null, frequency: "monthly", format: "pdf", recipients: ["director@example.test"], enabled: true, last_sent: null, next_due: "2027-01-04T00:00:00.000Z" };
const world = () => memoryDb({ scheduled_reports: [{ ...report }], users: [{ id: "o1", company_name: "Ann & Co" }, { id: "o2", company_name: "Someone else" }] });
const deps = (over: Partial<SummaryEmailDeps> = {}) => ({
  siteUrl: "https://www.example.test",
  now: NOW,
  planCheck: async () => "ok" as const,
  send: vi.fn<SummaryEmailDeps["send"]>(async () => ({ ok: true })),
  loadPulse: vi.fn(async () => pulse()),
  loadTrend: async () => TREND,
  ...over,
});
const run = (db: ReturnType<typeof world>, d: SummaryEmailDeps) => runDueSummaryEmail(db.client, report, d);

describe("runDueSummaryEmail", () => {
  it("emails the Overview's own page over 30 days, as text and as a PDF, and is due again next month", async () => {
    const db = world();
    const d = deps();
    expect((await run(db, d)).kind).toBe("sent");
    expect(d.loadPulse).toHaveBeenCalledWith(expect.anything(), "o1", NOW, { changeDays: 30 });
    const mail = vi.mocked(d.send).mock.calls[0][0];
    expect(mail.to).toBe("director@example.test");
    expect(mail.subject).toBe("Monthly security summary: Ann & Co");
    const page = renderPulseSummaryHtml({ pulse: pulse(), trend: TREND, company: "Ann & Co" });
    expect(mail.html.startsWith(page.slice(0, page.indexOf("</body>")))).toBe(true);
    expect(mail.html).toContain("https://www.example.test/dashboard/integrations");
    expect(mail.attachments[0].filename).toBe("security-summary-2027-01-04.pdf");
    expect(Buffer.from(mail.attachments[0].content as Buffer).subarray(0, 4).toString()).toBe("%PDF");
    expect(db.rows("scheduled_reports")[0].next_due).toBe("2027-02-04T00:00:00.000Z");
  });

  it.each([
    ["a lapsed plan", { planCheck: async () => "denied" as const }, "not_entitled"],
    ["no monitored sites", { loadPulse: vi.fn(async () => pulse({ sites: { monitored: 0, checkedRecently: 0, notChecked: 0, foundNotMonitored: 0 } })) }, "no_sites"],
    ["an email nobody got", { send: vi.fn(async () => ({ ok: false, error: "no" })) }, "undelivered"],
  ])("stays due with %s", async (_name, over, kind) => {
    const db = world();
    expect((await run(db, deps(over))).kind).toBe(kind);
    expect(db.rows("scheduled_reports")[0].last_sent).toBeNull();
  });

  it.each([
    ["plan", { planCheck: async () => "error" as const }],
    ["findings", { loadPulse: vi.fn(async () => pulse({ findings: null, couldNotCheck: ["findings"] })) }],
    ["sites", { loadPulse: vi.fn(async () => pulse({ sites: null, couldNotCheck: ["sites"] })) }],
  ])("sends nothing and tries again next run when the %s couldn't be read", async (_name, over) => {
    const db = world();
    const d = deps(over);
    await expect(run(db, d)).rejects.toThrow(/could not/i);
    expect(d.send).not.toHaveBeenCalled();
    expect(db.rows("scheduled_reports")[0].last_sent).toBeNull();
  });

  it("still sends when only the comparison and the name couldn't be read, and says what else is missing", async () => {
    const db = world();
    db.tables.users = [];
    const d = deps({ loadTrend: async () => Promise.reject(new Error("x")), loadPulse: vi.fn(async () => pulse({ certificates: null, couldNotCheck: ["certificates"] })) });
    expect((await run(db, d)).kind).toBe("sent");
    const mail = vi.mocked(d.send).mock.calls[0][0];
    expect(mail.subject).toBe("Monthly security summary");
    expect(mail.html).toMatch(/We couldn(&#39;|')t read these when this was made/);
  });
});
