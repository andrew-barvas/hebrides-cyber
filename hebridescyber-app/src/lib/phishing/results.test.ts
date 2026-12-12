import { describe, expect, it } from "vitest";
import { campaignTrend, recommendations, summariseCampaign, type EventRow, type RecipientRow } from "./results";
import { parseRecipientList, MAX_RECIPIENTS } from "./recipients";
import { classifyClick, classifyUserAgent, dueRecipients, planSendTimes, MAX_SENDS_PER_RUN } from "./tracking";
import { isOwnDomain, liveSendingAvailable, normaliseDomain, parseSimulationDomains, readPhishingConfig } from "./config";

describe("summariseCampaign", () => {
  const recipients: RecipientRow[] = [
    ...Array.from({ length: 6 }, (_, i) => ({ id: `s${i}`, department: "Sales", delivery_status: "sent" })),
    { id: "f1", department: "Finance", delivery_status: "sent" },
    { id: "x1", department: null, delivery_status: "failed" },
    { id: "p1", department: null, delivery_status: "pending" },
  ];
  const events: EventRow[] = [
    { recipient_id: "s0", type: "clicked" },
    { recipient_id: "s0", type: "reported" },
    { recipient_id: "s1", type: "submitted" },
    { recipient_id: "s2", type: "reported" },
    { recipient_id: "s3", type: "scanned" },
    { recipient_id: "f1", type: "clicked" },
  ];

  it("counts per person and leads with reporting", () => {
    const s = summariseCampaign(recipients, events);
    expect(s).toMatchObject({ recipients: 9, delivered: 7, failed: 1, reported: 2, clicked: 3, submitted: 1, scanned: 1, clickedThenReported: 1 });
    expect(s.reportRate).toBe(28.6);
    expect(s.clickRate).toBe(42.9);
    expect(s.submitRate).toBe(14.3);
  });

  it("only shows departments big enough that nobody is singled out", () => {
    const s = summariseCampaign(recipients, events);
    expect(s.byDepartment).toEqual([{ department: "Sales", delivered: 6, reported: 2, clicked: 2, submitted: 1 }]);
    expect(s.hiddenDepartments).toBe(1);
  });

  it("gives null rates when nothing was delivered", () => {
    expect(summariseCampaign([], []).reportRate).toBeNull();
  });

  it("compares with the previous campaign", () => {
    expect(campaignTrend({ reportRate: 40, clickRate: 10 }, { reportRate: 25.5, clickRate: 20 })).toEqual({ reportRate: 14.5, clickRate: -10 });
    expect(campaignTrend({ reportRate: 40, clickRate: null }, null)).toEqual({ reportRate: null, clickRate: null });
  });

  it("makes supportive recommendations", () => {
    expect(recommendations({ delivered: 0, reportRate: null, clickRate: null })).toEqual([]);
    expect(recommendations({ delivered: 10, reportRate: 10, clickRate: 30 })).toHaveLength(2);
    expect(recommendations({ delivered: 10, reportRate: 60, clickRate: 5 })[0]).toMatch(/healthy/);
    for (const r of recommendations({ delivered: 10, reportRate: 10, clickRate: 30 })) expect(r).not.toMatch(/fail|blame|shame/i);
  });
});

describe("parseRecipientList", () => {
  it("parses CSV, skips a header, rejects other domains and keeps each person once", () => {
    const text = 'email,first,last,department\nann@acme.test,Ann,Smith,Sales\n"bob@acme.test";"Bob ""B""";;Ops\nann@ACME.test\nmal@evil.test\nnot an email\n\n';
    const r = parseRecipientList(text, ["ACME.test"]);
    expect(r.recipients).toEqual([
      { email: "ann@acme.test", first_name: "Ann", last_name: "Smith", department: "Sales" },
      { email: "bob@acme.test", first_name: 'Bob "B"', last_name: null, department: "Ops" },
    ]);
    expect(r.rejected.map((x) => x.reason)).toEqual(["Email domain isn't covered by the authorisation", "Not an email address"]);
  });

  it("caps the list", () => {
    const text = Array.from({ length: MAX_RECIPIENTS + 2 }, (_, i) => `p${i}@acme.test`).join("\n");
    const r = parseRecipientList(text, ["acme.test"]);
    expect(r.recipients).toHaveLength(MAX_RECIPIENTS);
    expect(r.rejected).toHaveLength(2);
  });
});

describe("tracking", () => {
  it("classifies user agents", () => {
    expect(classifyUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130")).toBe("desktop");
    expect(classifyUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Mobile/15E148")).toBe("mobile");
    expect(classifyUserAgent("Mozilla/5.0 (compatible; Googlebot/2.1)")).toBe("scanner");
    expect(classifyUserAgent("Mozilla/5.0 HeadlessChrome/130")).toBe("scanner");
    expect(classifyUserAgent("python-requests/2.31")).toBe("scanner");
    expect(classifyUserAgent("")).toBe("unknown");
    expect(classifyUserAgent("SomethingElse/1.0 thing")).toBe("unknown");
  });

  it("counts a real browser load as a click, and filters as scanned", () => {
    const now = new Date("2026-12-12T12:00:00Z");
    const browser = "Mozilla/5.0 (Windows NT 10.0) Chrome/130";
    expect(classifyClick({ ua: browser, webdriver: false, sentAt: "2026-12-12T11:00:00Z", now })).toEqual({ type: "clicked", uaClass: "desktop" });
    expect(classifyClick({ ua: browser, webdriver: true, sentAt: null, now })).toEqual({ type: "scanned", uaClass: "scanner" });
    expect(classifyClick({ ua: "curl/8.0", webdriver: false, sentAt: null, now }).type).toBe("scanned");
    expect(classifyClick({ ua: browser, webdriver: false, sentAt: "2026-12-12T11:59:55Z", now }).type).toBe("scanned");
  });

  it("spreads sends across the window, deterministically", () => {
    const ids = Array.from({ length: 10 }, (_, i) => `r${i}`);
    const start = new Date("2026-12-12T09:00:00Z");
    const end = new Date("2026-12-12T17:00:00Z");
    const a = planSendTimes(ids, start, end, "c1");
    const b = planSendTimes(ids, start, end, "c1");
    expect([...a.values()].map((d) => d.getTime())).toEqual([...b.values()].map((d) => d.getTime()));
    for (const d of a.values()) {
      expect(d.getTime()).toBeGreaterThanOrEqual(start.getTime());
      expect(d.getTime()).toBeLessThanOrEqual(start.getTime() + (end.getTime() - start.getTime()) * 0.9);
    }
    expect(new Set([...a.values()].map((d) => d.getTime())).size).toBeGreaterThan(5);
  });

  it("picks due recipients, earliest first, capped", () => {
    const now = new Date("2026-12-12T12:00:00Z");
    const rows = [
      { id: "late", send_after: "2026-12-12T11:00:00Z", delivery_status: "pending" },
      { id: "early", send_after: "2026-12-12T10:00:00Z", delivery_status: "pending" },
      { id: "future", send_after: "2026-12-12T13:00:00Z", delivery_status: "pending" },
      { id: "sent", send_after: "2026-12-12T09:00:00Z", delivery_status: "sent" },
      { id: "unplanned", send_after: null, delivery_status: "pending" },
    ];
    expect(dueRecipients(rows, now).map((r) => r.id)).toEqual(["early", "late"]);
    expect(dueRecipients(rows, now, 1).map((r) => r.id)).toEqual(["early"]);
    expect(MAX_SENDS_PER_RUN).toBeGreaterThan(0);
  });
});

describe("config", () => {
  it("parses simulation domains, never ours", () => {
    expect(parseSimulationDomains(" sim-one.example, SIM-TWO.example. hebridescyber.co.uk mail.hebridescyber.com bad_domain sim-one.example")).toEqual(["sim-one.example", "sim-two.example"]);
    expect(parseSimulationDomains(undefined)).toEqual([]);
    expect(isOwnDomain("www.hebridescyber.co.uk")).toBe(true);
    expect(isOwnDomain("nothebridescyber.co.uk")).toBe(false);
    expect(normaliseDomain("x")).toBeNull();
  });

  it("is off by default", () => {
    const c = readPhishingConfig({});
    expect(c).toEqual({ enabled: false, simulationDomains: [], tokenSecret: null, landingBaseUrl: "https://www.hebridescyber.co.uk", siteUrl: "https://www.hebridescyber.co.uk" });
    expect(liveSendingAvailable(c)).toBe(false);
  });

  it("needs both the flag and a domain for live sends", () => {
    const env = { PHISHING_ENABLED: "true", PHISHING_SIMULATION_DOMAINS: "sim.example", PHISHING_TOKEN_SECRET: "k".repeat(32), PHISHING_LANDING_BASE_URL: "https://learn.example/path", NEXT_PUBLIC_SITE_URL: "http://insecure.test" };
    const c = readPhishingConfig(env);
    expect(c).toMatchObject({ enabled: true, simulationDomains: ["sim.example"], tokenSecret: "k".repeat(32), landingBaseUrl: "https://learn.example", siteUrl: "https://www.hebridescyber.co.uk" });
    expect(liveSendingAvailable(c)).toBe(true);
    expect(liveSendingAvailable(readPhishingConfig({ ...env, PHISHING_ENABLED: "1" }))).toBe(false);
    expect(liveSendingAvailable(readPhishingConfig({ ...env, PHISHING_SIMULATION_DOMAINS: "hebridescyber.co.uk" }))).toBe(false);
    expect(readPhishingConfig({ PHISHING_TOKEN_SECRET: "short" }).tokenSecret).toBeNull();
    expect(readPhishingConfig({ NEXT_PUBLIC_SITE_URL: "http://localhost:3000" }).siteUrl).toBe("http://localhost:3000");
    expect(readPhishingConfig({ PHISHING_LANDING_BASE_URL: "not a url" }).landingBaseUrl).toBe("https://www.hebridescyber.co.uk");
  });
});
