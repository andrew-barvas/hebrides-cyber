import { describe, expect, it, vi, beforeEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { PrioritisedFinding } from "./estatePriority";

const { loadViewMock, targetsMock, rankMock, sendEmailMock, nudgeMock } = vi.hoisted(() => ({
  nudgeMock: vi.fn(),
  loadViewMock: vi.fn(),
  targetsMock: vi.fn(),
  rankMock: vi.fn(),
  sendEmailMock: vi.fn(),
}));
vi.mock("./threatWatch/fixReport", () => ({ loadThreatNudge: nudgeMock }));
vi.mock("./findingsView", async (orig) => ({ ...(await orig<typeof import("./findingsView")>()), loadFindingsView: loadViewMock }));
vi.mock("./estatePriority", async (orig) => ({ ...(await orig<typeof import("./estatePriority")>()), loadTargetContexts: targetsMock, rankFindings: rankMock }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import { buildWeeklyFixEmail, pickWeeklyFix, ratingStepFor, remediationFor, sendWeeklyFixEmails } from "./weeklyFixEmail";
import { pagedAnswer } from "./threatWatch/testDb";

const finding = (over: Partial<PrioritisedFinding> = {}): PrioritisedFinding =>
  ({
    key: "shop.example.com tls.expiring",
    host: "shop.example.com",
    checkId: "tls.cert-expiring-soon",
    checkBase: "tls.cert-expiring-soon",
    category: "tls",
    severity: "high",
    title: "Certificate expires in 9 days",
    detail: "Expires on 29 November.",
    scanId: "scan-1",
    triage: null,
    priority: { rank: 1, score: 9, base: 5, factors: [], reason: "High severity on your shop, expiring soon" },
    ...over,
  }) as unknown as PrioritisedFinding;

describe("pickWeeklyFix", () => {
  it("takes the top-ranked untriaged, non-info finding", () => {
    const triaged = finding({ key: "a", triage: { state: "snoozed", reason: "x", expiresAt: null } });
    const info = finding({ key: "b", severity: "info" });
    expect(pickWeeklyFix([triaged, info, finding({ key: "c" })])?.key).toBe("c");
    expect(pickWeeklyFix([])).toBeNull();
  });
});

describe("remediationFor", () => {
  it("reads the stored remediation from the latest scan of that site", () => {
    const detail = new Map([["shop.example.com", { scanId: "s", findings: [{ checkId: "tls.cert-expiring-soon", remediation: "Renew it." } as never] }]]);
    expect(remediationFor(detail, "shop.example.com", "tls.cert-expiring-soon")).toBe("Renew it.");
    expect(remediationFor(detail, "shop.example.com", "other")).toBeNull();
  });
});

describe("ratingStepFor", () => {
  const detail = (score: number | null | undefined, findings: Array<{ checkId: string; severity: string }>) => ({ scanId: "s", score, findings });
  // 100 - 30 - 15 - 7 = 48: At risk; Needs attention is 50+.
  const findings = [
    { checkId: "crit", severity: "critical" },
    { checkId: "high", severity: "high" },
    { checkId: "med", severity: "medium" },
  ];
  const open = new Set(["crit", "high", "med"]);

  it("counts the fixes, starting with this week's, to the next rating", () => {
    expect(ratingStepFor(detail(48, findings), open, "med")).toEqual({ fixes: 1, fromLabel: "At risk", toLabel: "Needs attention" });
    expect(ratingStepFor(detail(60, [{ checkId: "low", severity: "low" }, ...findings]), new Set(["low", "crit"]), "low")).toEqual({ fixes: 2, fromLabel: "Needs attention", toLabel: "Good" });
  });

  it("is null with no stored score, at Strong, when this week's isn't open, or when the next rating is out of reach", () => {
    expect(ratingStepFor(detail(null, findings), open, "med")).toBeNull();
    expect(ratingStepFor(detail(undefined, findings), open, "med")).toBeNull();
    expect(ratingStepFor(detail(95, findings), open, "med")).toBeNull();
    expect(ratingStepFor(undefined, open, "med")).toBeNull();
    expect(ratingStepFor(detail(48, findings), new Set(["crit"]), "med")).toBeNull();
    expect(ratingStepFor(detail(20, [{ checkId: "low", severity: "low" }]), new Set(["low"]), "low")).toBeNull();
  });
});

describe("buildWeeklyFixEmail", () => {
  const base = { finding: finding(), remediation: "**On WordPress:** renew in the dashboard.\n<script>x</script>", openCount: 4, last: null, siteUrl: "https://www.hebridescyber.co.uk" };

  it("names one finding, why, how to fix it (escaped), and links to its report", () => {
    const { subject, html } = buildWeeklyFixEmail(base);
    expect(subject).toBe("One thing to fix this week: Certificate expires in 9 days");
    expect(html).toContain("High severity on your shop, expiring soon");
    expect(html).toContain("<b>On WordPress:</b> renew in the dashboard.<br>&lt;script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain('href="https://www.hebridescyber.co.uk/dashboard/scans/scan-1"');
    expect(html).toContain("3 other open issues can wait");
    expect(html).toContain("/dashboard/integrations");
  });

  it("gives a rough effort in minutes or hours, from the fix difficulty", () => {
    expect(buildWeeklyFixEmail({ ...base, finding: finding({ checkId: "tls.hsts-missing" }) }).html).toMatch(/shop\.example\.com · about \d+ minutes/);
    expect(buildWeeklyFixEmail({ ...base, finding: finding({ checkId: "malware.cryptominer" }) }).html).toMatch(/about \d+ hours/);
    expect(buildWeeklyFixEmail({ ...base, finding: finding({ checkId: "unmapped.check" }) }).html).not.toContain(" · about");
  });

  it("says how many fixes lift the site to the next rating, when known", () => {
    expect(buildWeeklyFixEmail({ ...base, ratingStep: { fixes: 1, fromLabel: "Needs attention", toLabel: "Good" } }).html).toContain("<b>Fixing this one</b> should take shop.example.com from Needs attention to Good.");
    expect(buildWeeklyFixEmail({ ...base, ratingStep: { fixes: 3, fromLabel: "At risk", toLabel: "Needs attention" } }).html).toContain("<b>Fixing this and 2 more</b> should take shop.example.com from At risk to Needs attention.");
    expect(buildWeeklyFixEmail(base).html).not.toContain("should take");
  });

  it("says when last week's is fixed, or that it's still the same one", () => {
    expect(buildWeeklyFixEmail({ ...base, last: { host: "x", checkId: "y", title: "Missing HSTS", fixed: true } }).html).toContain("Last week's is fixed:</b> Missing HSTS");
    expect(buildWeeklyFixEmail({ ...base, last: { host: "shop.example.com", checkId: "tls.cert-expiring-soon", title: "t", fixed: false } }).html).toContain("still last week's suggestion");
  });
});

describe("Threat Watch in the weekly email", () => {
  const now = new Date("2026-12-15T08:00:00Z");
  const open = { name: "Big <one>", slug: "big-one", assets: 2, since: "2026-12-01T08:00:00Z" };
  const unchecked = { name: "Other", slug: "other", assets: 1, since: "2026-12-12T08:00:00Z" };
  const base = { remediation: null, openCount: 1, last: null, siteUrl: "https://www.hebridescyber.co.uk", now };

  it("puts a threat still open above this week's fix, and a failed check below it", () => {
    const { subject, html } = buildWeeklyFixEmail({ ...base, finding: finding(), threats: { stillOpen: [open], uncheckable: [unchecked] } });
    expect(subject).toBe("Still open: Big <one>");
    const at = (text: string) => html.indexOf(text);
    expect(at("still open on 2 of your systems, 14 days after we first alerted you")).toBeGreaterThan(0);
    expect(at("Major threat still open")).toBeLessThan(at("One thing to fix this week"));
    expect(at("One thing to fix this week")).toBeLessThan(at("been able to check 1 of your systems for 3 days"));
    expect(html).toContain("Big &lt;one&gt;");
    expect(html).toContain("/dashboard/threats/big-one");
  });

  it("a failed check is never the headline while there's a finding to fix", () => {
    expect(buildWeeklyFixEmail({ ...base, finding: finding(), threats: { stillOpen: [], uncheckable: [unchecked] } }).subject).toBe("One thing to fix this week: Certificate expires in 9 days");
  });

  it("can be the whole email", () => {
    const only = buildWeeklyFixEmail({ ...base, finding: null, threats: { stillOpen: [], uncheckable: [unchecked] } });
    expect(only.subject).toBe("Threat Watch couldn't check some of your systems");
    expect(only.html).not.toContain("One thing to fix");
    expect(only.html).toContain("Notification preferences");
    expect(buildWeeklyFixEmail({ ...base, finding: null, threats: { stillOpen: [open, unchecked], uncheckable: [] } }).subject).toBe("Still open: Big <one> and 1 more");
  });
});

describe("sendWeeklyFixEmails", () => {
  type Sub = Record<string, unknown>;
  let subs: Sub[];
  let updates: Array<Record<string, unknown>>;
  const db = () =>
    ({
      from: (table: string) => {
        const q: Record<string, unknown> = {
          select: () => (table === "subscriptions" ? { eq: () => pagedAnswer(subs) } : q),
          eq: () => q,
          maybeSingle: async () => ({ data: { email: "owner@example.com" }, error: null }),
          update: (row: Record<string, unknown>) => {
            updates.push(row);
            return { eq: async () => ({ error: null }) };
          },
          then: (r: (v: unknown) => void) => r({ data: [], error: null }),
        };
        return q;
      },
    }) as unknown as SupabaseClient;

  beforeEach(() => {
    updates = [];
    subs = [{ owner: "o1", notify_weekly_fix: true, weekly_fix_sent_at: null, weekly_fix_host: "shop.example.com", weekly_fix_check_id: "headers.hsts", weekly_fix_title: "Missing HSTS" }];
    loadViewMock.mockReset().mockResolvedValue({ ok: true, data: { rows: [], detailByHost: new Map() } });
    targetsMock.mockReset().mockResolvedValue({ contexts: new Map() });
    rankMock.mockReset().mockReturnValue([finding()]);
    sendEmailMock.mockReset().mockResolvedValue({ ok: true });
    nudgeMock.mockReset().mockResolvedValue({ ok: true, nudge: { stillOpen: [], uncheckable: [] } });
  });

  it("sends one email, says last week's is fixed, and remembers this week's", async () => {
    const r = await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z"), siteUrl: "https://www.hebridescyber.co.uk" });
    expect(r).toEqual({ sent: 1, skipped: 0, errors: [] });
    expect(sendEmailMock.mock.calls[0][0].to).toBe("owner@example.com");
    expect(sendEmailMock.mock.calls[0][0].html).toContain("Last week's is fixed:</b> Missing HSTS");
    expect(updates[0]).toMatchObject({ weekly_fix_host: "shop.example.com", weekly_fix_check_id: "tls.cert-expiring-soon", weekly_fix_sent_at: "2026-11-23T08:00:00.000Z" });
  });

  it("skips anyone opted out, sent in the last six days, or with nothing worth fixing", async () => {
    subs = [
      { owner: "a", notify_weekly_fix: false },
      { owner: "b", notify_weekly_fix: true, weekly_fix_sent_at: "2026-11-20T08:00:00Z" },
    ];
    expect(await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") })).toEqual({ sent: 0, skipped: 2, errors: [] });
    subs = [{ owner: "c", notify_weekly_fix: true }];
    rankMock.mockReturnValue([]);
    expect(await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") })).toEqual({ sent: 0, skipped: 1, errors: [] });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("sends for a threat alone, and still sends the fix when the threats can't be read", async () => {
    rankMock.mockReturnValue([]);
    nudgeMock.mockResolvedValue({ ok: true, nudge: { stillOpen: [{ name: "Big one", slug: "big-one", assets: 1, since: "2026-11-01T00:00:00Z" }], uncheckable: [] } });
    expect(await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") })).toMatchObject({ sent: 1, errors: [] });
    expect(sendEmailMock.mock.calls[0][0].subject).toBe("Still open: Big one");
    expect(updates[0]).toMatchObject({ weekly_fix_host: null, weekly_fix_check_id: null });
    rankMock.mockReturnValue([finding()]);
    nudgeMock.mockResolvedValue({ ok: false, error: "boom" });
    expect(await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") })).toEqual({ sent: 1, skipped: 0, errors: ["o1: Threat Watch items left out: boom"] });
  });

  it("warns about accepted risks whose end date is near, even in a quiet week", async () => {
    rankMock.mockReturnValue([]);
    const accepted = finding({ title: "Old <TLS>", triage: { state: "accepted_risk", reason: "private reason", expiresAt: "2026-12-01T00:00:00Z" } });
    loadViewMock.mockResolvedValue({ ok: true, data: { rows: [accepted], detailByHost: new Map() } });
    expect(await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") })).toMatchObject({ sent: 1, errors: [] });
    const { subject, html } = sendEmailMock.mock.calls[0][0];
    expect(subject).toBe("1 decision about a finding ends soon");
    expect(html).toContain("Old &lt;TLS&gt;");
    expect(html).toContain("1 Dec 2026");
    expect(html).not.toContain("private reason");
    expect(html).not.toContain("Threat Watch this week");

    rankMock.mockReturnValue([finding()]);
    await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") });
    expect(sendEmailMock.mock.calls[1][0].subject).toContain("One thing to fix this week");
    expect(sendEmailMock.mock.calls[1][0].html).toContain("Old &lt;TLS&gt;");
  });

  it("adds the rating line from the site's latest score and open findings", async () => {
    loadViewMock.mockResolvedValue({ ok: true, data: { rows: [], detailByHost: new Map([["shop.example.com", { scanId: "scan-1", score: 85, findings: [{ checkId: "tls.cert-expiring-soon", severity: "high" }] }]]) } });
    await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") });
    expect(sendEmailMock.mock.calls[0][0].html).toContain("from Good to Strong");
  });

  it("reports a failed send as an error and doesn't record it as sent", async () => {
    sendEmailMock.mockResolvedValue({ ok: false, error: "RESEND_API_KEY not configured" });
    const r = await sendWeeklyFixEmails(db(), { now: new Date("2026-11-23T08:00:00Z") });
    expect(r.errors).toEqual(["o1: RESEND_API_KEY not configured"]);
    expect(updates).toEqual([]);
  });
});
