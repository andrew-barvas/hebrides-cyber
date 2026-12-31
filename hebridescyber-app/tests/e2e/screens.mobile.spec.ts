import { summariseCeDevices } from "../../src/lib/deviceAgent/ceEvidence";
import { test, expect, type Page } from "@playwright/test";
import { attentionList, type PulseParts } from "../../src/lib/pulse";
import type { WorkItem } from "../../src/lib/workList";
import { SCAN_ID, SCAN_RESULT_ROWS, SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { accessibilityProblems } from "./helpers/accessibility";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn, TEST_USER } from "./helpers/session";
import { triageApi } from "./helpers/triage";

// The main signed-in screens on a phone (MB-01): nothing scrolls sideways or
// runs off the edge, and everything pressed is at least 44px tall. The Threat
// Watch screens are in threats.mobile.spec.ts. Each is then checked for
// accessibility faults, on the phone and at a desktop width (G-28). Names are awkwardly long on purpose.

const HOST = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";
const EMAIL = "infrastructure.and.operations.manager@example-holdings-group.co.uk";
const accounts = { json: { accounts: [{ ownerId: TEST_USER.id, email: null, role: "owner", own: true }, { ownerId: "o9", email: EMAIL, role: "developer", own: false }] } };

const pulse: PulseParts = {
  sites: { monitored: 6, checkedRecently: 5, notChecked: 1, foundNotMonitored: 3 },
  findings: { open: 41, critical: 2, high: 7, info: 0, knownExploited: 1, overdue: 4, inProgress: 5, accepted: 0, setAside: 0, complete: true },
  certificates: { expired: 1, expiringSoon: 2, unknown: 1 },
  uptime: { down: 1, monitored: 6, notKnown: 0 },
  threats: null,
  tests: null,
  change: { since: "2026-12-17T09:00:00.000Z", found: 2, fixed: 5, events: [{ kind: "found", host: HOST, checkId: "tls.old", severity: "high", title: "An old TLS version is still accepted", at: "2026-12-22T09:00:00.000Z" }] },
  timeToFix: { days: 90, cases: 12, medianDays: 6.4, bySeverity: { critical: { cases: 2, medianDays: 1.5 }, high: { cases: 4, medianDays: 5 }, medium: { cases: 6, medianDays: 12 }, low: { cases: 0, medianDays: null } } },
  assets: { known: 9, byKind: [{ kind: "web_host", known: 9, seenRecently: 7 }] },
  couldNotCheck: ["threats"],
};

const work: WorkItem[] = [
  { checkId: null, severity: "high", state: "open", assignee: null, overdue: true, ticket: null, score: 20, key: "test-t1", product: "test", id: "t1", title: "Any customer can open another customer's order", host: HOST, href: "/dashboard/engagements/g1", reason: "Proved in a penetration test. High severity", dueAt: "2026-12-20" },
  { checkId: "tls.old", severity: "medium", state: "open", assignee: null, overdue: false, ticket: { key: "SEC-1", url: "https://j.example/SEC-1" }, score: 10, key: "scan-1", product: "scan", id: null, title: "Old TLS version accepted", host: HOST, href: "/dashboard/scans/s1", reason: "Medium severity", dueAt: null },
];

const finding = (checkId: string, title: string, severity: string) => ({
  key: `${HOST} ${checkId}`, host: HOST, checkId, checkBase: checkId, category: "headers", severity, title, detail: null, firstSeenAt: "2026-10-01T00:00:00Z", ageDays: 50, slaState: "breached", slaDueAt: "2026-11-01T00:00:00Z",
  knownExploited: true, ransomware: false, epss: 0.9, cvssScore: 9.8, cveIds: ["CVE-2026-142748"], scanId: SCAN_ID, triage: null, exploitabilityAssessment: null, assignee: { id: "o9", email: EMAIL }, seenScanId: SCAN_ID, recheckBy: "full",
});
const findings = [finding("headers.hsts", "Missing Strict-Transport-Security header on the sign-in page", "medium"), finding("dns.spf", "No SPF record", "high")];
const findingList = {
  available: true, readOnly: false, triageAvailable: true, workAvailable: true, slaEnabled: true, detailComplete: true, truncated: false,
  facets: { sites: [{ value: HOST, count: 2 }], categories: [{ value: "headers", count: 2 }], severities: { critical: 0, high: 1, medium: 1, low: 0, info: 0 }, knownExploited: 2 },
  view: "rows", sort: "severity", totalFindings: 2, items: findings, groups: [], page: 1, pageSize: 50, total: 2, pageCount: 1,
};

const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const estate = {
  domains: [{ domain: "example-holdings-group.co.uk", hosts: [{ host: HOST, kind: "subdomain", firstSeenAt: "2026-10-01T00:00:00Z", lastSeenAt: "2026-11-19T00:00:00Z", web: { statusCode: 200, title: "Remote access for the accounts department", webserver: "nginx", url: `https://${HOST}` }, certificate: { expiresAt: "2026-11-29T00:00:00Z", daysLeft: 9, issuer: "Let's Encrypt" }, exposedPorts: ["3389"], openFindings: { ...zero, high: 1 }, scanId: SCAN_ID }] }],
  totals: { hosts: 1, live: 1, certificatesExpiringSoon: 1, withCriticalOrHigh: 1 },
};
const seen = (id: string, hostname: string, review_state: string) => ({ id, hostname, kind: "subdomain", review_state, target_url: "https://example.com", cms_type: null, cloud_hints: [], last_seen_at: "2026-12-24T00:00:00Z" });

const due = (id: string, title: string, severity: string, state: string, daysRemaining: number) => ({ id, host: HOST, checkId: id, severity, title, firstSeenAt: "2026-09-01T00:00:00Z", dueAt: "2026-09-16T00:00:00Z", daysRemaining, state });
const none = { count: 0, medianDaysToFix: null, withinSla: 0 };
const sla = {
  access: true, available: true, resolvedWindowDays: 90, policy: { days: { critical: 15, high: 30, medium: 90, low: 180 }, warnDays: 3, alertsEnabled: true },
  summary: {
    open: 2, triaged: 0, onTrack: 1, dueSoon: 0, breached: 1, truncated: false,
    items: [due("exposure.env", "Exposed .env file", "critical", "breached", -5), due("headers.csp", "Missing Content-Security-Policy header", "high", "on_track", 19)],
    resolved: { critical: { count: 1, medianDaysToFix: 4, withinSla: 1 }, high: none, medium: none, low: none },
    hosts: [{ host: HOST, open: 2, dueSoon: 0, breached: 1 }],
  },
};

const softwareLists = [{
  id: "l1", client_id: "c1", name: "Point-of-sale-and-stock-control-software-for-the-harbour-shops", format: "cyclonedx", total_parts: 212, skipped: { unidentified: 3, noVersion: 1, unsupported: 8, overLimit: 0 },
  result: {
    checked: 200, exploitedKnown: true, withoutDetails: 0,
    affected: [{ e: "Maven", n: "org.example-holdings-group.accounts:remote-gateway-connector-library", v: "2.14.1-release-candidate", flaws: ["GHSA-aaaa-bbbb-cccc"], fixed: "2.17.1" }],
    flaws: { "GHSA-aaaa-bbbb-cccc": { id: "GHSA-aaaa-bbbb-cccc", cves: ["CVE-2026-142748"], severity: "critical", exploited: true, summary: "Remote code execution when a crafted message is logged" } },
  },
  checked_at: "2026-12-28T09:00:00Z", check_failed_at: null, created_at: "2026-12-01T09:00:00Z", updated_at: "2026-12-01T09:00:00Z",
}];
const listClients = [{ id: "c1", name: "The Harbour and Islands Community Trading Partnership Ltd", archived: false }];
const lookalike = { target_domain: "example-holdings-group.co.uk", candidate_domain: "example-ho1dings-group.co.uk", technique: "homoglyph", first_seen_at: "2026-12-01T09:00:00Z", notified_at: "2026-12-02T09:00:00Z", case_status: "reported", reported_to: ["registrar"], reported_at: "2026-12-03T09:00:00Z", case_note: "Case 4471 with the registrar", case_updated_at: "2026-12-03T09:00:00Z", reopened_at: null };

const ceDevices = summariseCeDevices(
  ["accounts-department-laptop-01.example-holdings-group.co.uk", "Reception"].map((name, i) => ({ name, last_seen_at: "2026-12-31T08:00:00Z", token_expires_at: "2027-06-01T00:00:00Z", patch_status: "passes", posture: { items: [{ id: "firewall", state: i ? "ok" : "problem", detail: null }, { id: "antivirus", state: "ok", detail: null }], administrators: 1 + i }, last_match: null })),
  new Date("2026-12-31T12:00:00Z"),
);

type Screen = { name: string; path: string; ready: (page: Page) => ReturnType<Page["getByText"]>; api?: Parameters<typeof mockApi>[1] };
const SCREENS: Screen[] = [
  { name: "Overview", path: "/dashboard", ready: (p) => p.getByText("2 found, 5 fixed in the last 7 days"), api: { "GET /api/emerging-threats": { json: { available: true, alerts: [] } }, "GET /api/pulse": { json: { generatedAt: "2026-12-24T09:00:00.000Z", ...pulse, attention: attentionList(pulse) } } } },
  { name: "Work list", path: "/dashboard/work", ready: (p) => p.getByText("Old TLS version accepted"), api: { "GET /api/work": { json: { items: work, counts: { total: 2, scan: 1, threat: 0, test: 1, todo: 2, waiting: 0 }, matching: 2, page: 1, pages: 2, people: [{ id: "sam", email: EMAIL, role: "developer" }], me: "me", complete: false, couldNotCheck: ["tickets"] } } } },
  { name: "Scans", path: "/dashboard/scans", ready: (p) => p.getByRole("link", { name: "View report →" }).first() },
  { name: "Scan report", path: `/dashboard/scans/${SCAN_ID}`, ready: (p) => p.getByText("Exposed .env file").first(), api: { ...triageApi(), [`GET /api/scans/${SCAN_ID}/shares`]: { json: { shares: [] } } } },
  { name: "Findings", path: "/dashboard/findings", ready: (p) => p.getByText("No SPF record").first(), api: { "GET /api/findings": { json: findingList }, "GET /api/findings/assign": { json: { available: true, assignees: [{ id: TEST_USER.id, email: TEST_USER.email, role: "owner" }, { id: "o9", email: EMAIL, role: "developer" }] } } } },
  { name: "Assets", path: "/dashboard/assets", ready: (p) => p.getByText("Remote access for the accounts department").first(), api: { "GET /api/estate/map": { json: estate } } },
  { name: "Lookalike domains", path: "/dashboard/assets", ready: (p) => p.getByText(lookalike.candidate_domain).first(), api: { "GET /api/estate/map": { json: estate } } },
  { name: "Software parts lists", path: "/dashboard/threats/software", ready: (p) => p.getByText(softwareLists[0].name).first(), api: { "GET /api/threats/software": { json: { lists: softwareLists, statements: [], canAct: true, clients: listClients, limit: 50 } } } },
  { name: "Lookout contacts", path: "/dashboard/lookout", ready: (p) => p.getByText("Ring 1st").first(), api: {
    "GET /api/lookout/reports": { json: { reports: [{ id: "r1", period_start: "2026-10-21", period_end: "2026-11-20", status: "published", summary: "Two things to fix.", published_at: "2026-11-20T09:00:00Z", acknowledged_at: null }] } },
    "GET /api/lookout/contacts": { json: { contacts: [{ id: "c1", name: "Infrastructure and operations duty manager", role: "Information technology", email: EMAIL, phone: "+44 1851 000000", gets_reports: true, urgent_order: 1 }], limit: 10 } },
  } },
  { name: "SLAs", path: "/dashboard/sla", ready: (p) => p.getByText("Exposed .env file").first(), api: { "GET /api/account/sla": { json: sla } } },
  { name: "Cyber Essentials", path: "/dashboard/cyber-essentials", ready: (p) => p.getByText(/This doesn't match your answer/).first(), api: {
    "GET /api/account/ce-devices": { json: { evidence: ceDevices } },
    "GET /api/account/ce-assessment": { json: { available: true, answers: [{ questionKey: "firewalls.host", answer: "yes" }] } },
  } },
  { name: "Integrations", path: "/dashboard/integrations", ready: (p) => p.getByRole("button", { name: "Save preferences" }), api: { "GET /api/account/notification-prefs": { json: { notify_email: true, notify_score_threshold: null, notify_severity_min: null, notify_weekly_fix: true, alerts_off: [] } } } },
  { name: "Notices", path: "/dashboard/notices", ready: (p) => p.getByText("Assigned to you").first(), api: { "GET /api/notices": { json: { unread: 1, more: true, as_of: "2026-12-24T09:00:00Z", notices: [
    { id: "1", kind: "threat-exposure", title: "Urgent: Exposed: Remote-access-gateway-authentication-bypass (12 assets)", path: "/dashboard/threats/x", created_at: "2026-12-24T09:00:00Z", read: false, account: EMAIL },
    { id: "2", kind: "test-finding-assigned", title: "Assigned to you: Expired certificate on a-very-long-subdomain-name.example-holdings-group.co.uk", path: null, created_at: "2026-12-23T09:00:00Z", read: true, account: null },
  ] } } } },
  { name: "Alerts", path: "/dashboard/alerts", ready: (p) => p.getByText("Monthly score digest") },
  { name: "Help", path: "/dashboard/help", ready: (p) => p.getByLabel("What do you need help with?") },
  { name: "Account", path: "/account", ready: (p) => p.getByText("3 h 20 min"), api: { "GET /api/account/usage": { json: { sites: { count: 2, allowed: 3 }, devices: 12, months: [{ month: "2026-12", scans: 1204, scanSeconds: 12000, apiCalls: 12345, aiCalls: 3 }, { month: "2026-11", scans: 30, scanSeconds: 60, apiCalls: null, aiCalls: null }], callsCountedFrom: "2026-12-28T09:00:00Z" } } } },
];

for (const screen of SCREENS) {
  test(`${screen.name} works on a phone`, async ({ page, context }) => {
    await signIn(context);
    await mockSupabase(page, {
      subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }], scans: SCAN_ROWS, scan_results: SCAN_RESULT_ROWS,
      monitored_targets: [{ id: "m1", owner: TEST_USER.id, target_url: `https://${HOST}`, created_at: "2026-10-01T00:00:00Z" }],
      asset_inventory: [seen("a1", HOST, "accepted"), seen("a2", `preview.${HOST}`, "candidate")],
      lookalike_domains: [{ id: "k1", owner: TEST_USER.id, ...lookalike }],
    });
    await mockApi(page, { "GET /api/engagements": { json: { engagements: [] } }, "GET /api/findings/accounts": accounts, ...screen.api });
    for (const width of [360, 412]) {
      await page.setViewportSize({ width, height: 800 });
      if (width === 360) await page.goto(screen.path);
      await expect(screen.ready(page)).toBeVisible();
      // What starts closed is checked too.
      await page.evaluate(() => document.querySelectorAll<HTMLDetailsElement>("main details").forEach((d) => (d.open = true)));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${screen.name.replace(/ /g, "-")}-${width}.png`, fullPage: true });
      expect.soft(await phoneProblems(page, "main"), `${width}px`).toEqual([]);
    }
    expect.soft(await accessibilityProblems(page), "phone").toEqual([]);
    await page.setViewportSize({ width: 1280, height: 900 });
    expect.soft(await accessibilityProblems(page), "desktop").toEqual([]);
  });
}

test("setting a flaw aside works on a phone", async ({ page, context }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }], scans: SCAN_ROWS, scan_results: SCAN_RESULT_ROWS });
  const [part] = softwareLists[0].result.affected;
  const statement = { id: "s1", list_id: "l1", ecosystem: part.e, part: part.n, version: part.v, flaw_id: part.flaws[0], justification: "vulnerable_code_not_in_execute_path", detail: "The remote gateway is switched off in every shop, checked with the supplier", review_on: "2099-03-31", exploited_when_set: true, updated_at: "2026-12-29T09:00:00Z" };
  await mockApi(page, {
    "GET /api/threats/software": { json: { lists: softwareLists, statements: [], canAct: true, clients: listClients, limit: 50 } },
    "PUT /api/threats/software/l1/flaws": { json: { statement } },
  });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/dashboard/threats/software");
  await page.getByRole("button", { name: /^Doesn't affect us/ }).click();
  await page.getByLabel("Why it doesn't affect you").selectOption(statement.justification);
  await page.getByLabel("How you know").fill(statement.detail);
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/set-aside-form.png`, fullPage: true });
  expect.soft(await phoneProblems(page, "main"), "form").toEqual([]);
  await page.getByRole("button", { name: "Set it aside" }).click();
  await expect(page.getByText(/Every known flaw in the 200 parts checked/)).toBeVisible();
  await page.getByText(/all set aside/).click();
  await expect(page.getByText(/Set aside until 31 Mar 2099/)).toBeVisible();
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/set-aside-done.png`, fullPage: true });
  expect.soft(await phoneProblems(page, "main"), "set aside").toEqual([]);
});
