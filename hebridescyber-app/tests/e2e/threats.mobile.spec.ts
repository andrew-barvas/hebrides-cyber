import { test, expect, type Page } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { PORTFOLIO, PORTFOLIO_METRICS } from "./helpers/threatPortfolio";
import type { ThreatCard } from "@/lib/threatWatch/board";
import type { ExposureView } from "@/lib/threatWatch/exposures";
import type { ThreatReportItem, TrackerView } from "@/lib/threatWatch/tracker";

// Threat Watch on a phone (docs/THREAT-WATCH.md §13), run by the "mobile"
// Playwright project. 360px is the narrowest phone in common use, and the data
// is the awkward kind: long host names and emails, several CVEs.

const ID = "eeeeeeee-0000-4000-8000-000000000001";
const HOST = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";
const opened = "2026-12-13T00:00:00Z";
const card: ThreatCard = {
  slug: "nemesiis", name: "NemesIIS", severity: "critical",
  summary: "A flaw in a part of Windows web servers that attackers are already using. It lets someone on the internet run their own code on the server without signing in.",
  affectedText: "Windows servers running .NET Framework 3.5 or 4.6.2 to 4.8.1.", fixText: "Install Microsoft's December 2026 security updates.", mitigationText: "Limit who can reach the server until it's updated.", blogPath: "/blog/nemesiis",
  disclosedAt: "2026-12-08", publishedAt: "2026-12-10T09:00:00Z", versionPublishedAt: "2026-12-10T09:00:00Z", version: 2,
  cves: ["CVE-2026-142748", "CVE-2026-142749", "CVE-2026-142750"].map((cveId) => ({ cveId, kevDateAdded: "2026-12-09", kevRansomware: true, epss: 0.9999, epssPercentile: 0.9998, publicExploit: "yes", publicExploitSeenAt: "2026-12-10T00:00:00Z", intelRefreshedAt: "2026-12-14T06:00:00Z" })),
  guidance: { fix: [{ text: "Run Windows Update on each server and restart it.", linkUrl: "https://msrc.microsoft.com/" }], afterPatch: [{ text: "Check the server's logs for unexpected new accounts.", linkUrl: null }] },
  sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748", title: "Microsoft security update guide for CVE-2026-142748, CVE-2026-142749 and CVE-2026-142750", retrievedAt: null }],
  checks: ["web_host", "service"],
  yourStatus: { exposed: 1, possibly: 2, notSeen: 4, error: 1, fixed: 1, checkFailed: 0, updatedAt: "2026-12-14T06:00:00Z" },
};
const row = (n: number, label: string, verdict: ExposureView["verdict"], verdictLabel: string): ExposureView => ({
  id: ID.slice(0, -1) + n, asset: { kind: "web_host", kindLabel: "Website", label }, verdict, verdictLabel, confidence: "low", confidenceLabel: "Low",
  confidenceText: "Only the product name was visible in the website's response.", reason: "version_unknown",
  reasonText: "We can see IIS, but not which version or update it has. Install the device agent on this machine, or check the version yourself.", nextStep: null, caveat: null,
  evidence: { source: "web_scan", observed: { product: "Microsoft-IIS", version: "10.0.20348.4405-rollup-2026-11-preview-build" }, ruleId: "web-iis-dotnet-framework-cumulative-2026-12", catalogueVersion: 1, observedAt: opened },
  status: "open", statusLabel: "Open", firstSeenAt: opened, lastCheckedAt: "2026-12-14T06:00:00Z", lastChangedAt: opened, checkError: null,
});
const timeline: TrackerView["timeline"] = { disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", openedAt: opened, alertedAt: opened, firstAlertedAt: opened, patchedAt: null, verifiedAt: null, state: "open", within14: "pending", timeToFixMs: null };
const LONG_EMAIL = "infrastructure.and.operations.manager@example-holdings-group.co.uk";
const tracker: { tracker: TrackerView } = {
  tracker: {
    id: ID, ownerId: "o1", status: "open", statusLabel: "Open", nextStatuses: ["in_progress", "patched_unverified"], assignee: "u2", patchedAt: null, dueAt: "2026-12-27T00:00:00Z", overdue: false, timeline,
    history: [{ at: opened, kind: "opened", from: null, to: "open", actor: null, detail: {} }, { at: opened, kind: "assigned", from: null, to: "u2", actor: "u2", detail: {} }],
    risk: { available: true, pending: null, accepted: null, statement: null, canRequest: true, canRequestNotAffected: false, canDecide: false, selfApproval: false },
    checklist: [{ position: 0, text: "Rotate the ASP.NET machine keys on every affected server.", linkUrl: "https://learn.microsoft.com/", done: null }],
    mitigations: { available: true, canEdit: true, active: [{ id: "m1", description: `Blocked from the internet at the firewall for ${HOST}`, by: "u2", at: opened }] },
    recheck: { kind: "scan", available: true, description: "Reads the version your web server reports.", nextReportAt: null, latest: null },
    ticket: { available: false, link: null, canCreate: false },
    people: [{ id: "u2", email: LONG_EMAIL, role: "admin" }], canAct: true,
  },
};
const report: ThreatReportItem = {
  threatId: "t", slug: "nemesiis", name: "NemesIIS", severity: "critical", cves: ["CVE-2026-142748"], dates: { disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", publishedAt: "2026-12-10" },
  metrics: { total: 3, fixed: 1, within14: 1, patchedUnconfirmed: 1, accepted: 0, notAffected: 0, gone: 0, open: 1, timeToAlertMs: 7_200_000, firstAlertedAt: opened, late: 0, medianTimeToFixMs: 172_800_000 },
  assets: [HOST, "www.example.test", "RECEPTION-PC"].map((label, i) => ({ exposureId: `x${i}`, label, kindLabel: "Website", verdict: "exposed", status: "open", statusLabel: "Open", timeline, dueAt: null, acceptedUntil: null, checkFailingSince: null, lastCheckedAt: "2026-12-20T06:00:00Z" })),
};
// The exposures page (§3.8): the same rows with what only it shows.
const listed = (n: number, label: string) => ({
  ...row(n, label, "exposed", "Exposed"), assetId: `a${n}`, threat: { slug: "nemesiis", name: "NemesIIS", severity: "critical", kev: true, epss: 0.99 },
  priority: { score: 87, reason: "Critical severity, KEV listed and used in ransomware, on an internet-facing service (port 443), on a high-criticality site" },
  workStatus: "open", workStatusLabel: "Open", awaitingApproval: false, mitigated: false, assignee: "u2", dueAt: "2026-12-12T00:00:00Z", overdue: true,
  context: { criticality: "high", environment: "production", tags: [{ id: "t1", name: "Accounts department, Glasgow office" }] },
});
const options = {
  threats: [{ slug: "nemesiis", name: "NemesIIS" }], tags: [{ id: "t1", name: "Accounts department, Glasgow office" }, { id: "t2", name: "Warehouse" }],
  people: [{ id: "u2", email: LONG_EMAIL, role: "admin" }], viewerId: "u2", rights: { act: true, tag: true, manageTags: true, context: true, devices: true },
};
const coverage = { complete: true, gaps: [{ kind: "sites", total: 1, items: [{ label: HOST, lastSeenAt: null }] }, ...["devices", "kit", "errors"].map((kind) => ({ kind, total: 0, items: [] }))] };
const on = { email: true, slack: true, teams: false, webhooks: true, siem: false };

async function setUp(page: Page) {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
  await mockApi(page, {
    "GET /api/findings/accounts": { json: { accounts: [{ ownerId: "o9", email: LONG_EMAIL, own: false }] } },
    "GET /api/threats": { json: { threats: [card] } },
    "GET /api/threats/portfolio": { json: { portfolio: PORTFOLIO } },
    "GET /api/threats/portfolio/metrics": { json: { metrics: PORTFOLIO_METRICS } },
    "GET /api/threats/nemesiis": { json: { threat: card } },
    "GET /api/threats/nemesiis/exposures": { json: { exposures: [row(1, HOST, "exposed", "Exposed"), row(2, "www.example.test", "possibly_exposed", "Possibly exposed")], nextCursor: "n" } },
    "GET /api/threats/coverage": { json: coverage },
    "GET /api/threats/views": { json: { views: [] } },
    "GET /api/threats/exposures/options": { json: options },
    "GET /api/threats/exposures": { json: { exposures: [listed(1, HOST), listed(2, "www.example.test")], nextCursor: "n", total: 2, groups: null } },
    "POST /api/threats/exposures/bulk": { json: { results: [{ id: ID, ok: false, error: "That person isn't on the account." }], changed: 0, failed: 1 } },
    "GET /api/threats/nemesiis/timeline": { json: { report } },
    [`GET /api/threats/exposures/${ID}`]: { json: tracker },
    "GET /api/threats/alert-routes": { json: { routing: { urgent: on, exposed: on, possibly: on }, defaults: {}, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168, team: [{ user_id: "u2", email: LONG_EMAIL, role: "admin" }], plan: { email: true, chat: true, webhooks: true, siem: false, escalation: true } } },
  });
}

/** What a thumb or an iPhone would trip over inside `scope`. Links in running text are exempt (WCAG 2.5.8). */
async function phoneProblems(page: Page, scope: string) {
  // The set width, not window.innerWidth: a phone browser widens that to fit whatever overflows.
  return page.evaluate(({ selector, width }) => {
    const root = document.querySelector(selector);
    if (!root) return [`${selector} not found`];
    const problems: string[] = [];
    const doc = document.documentElement;
    if (doc.scrollWidth > width + 1) problems.push(`page scrolls sideways: ${doc.scrollWidth}`);
    const name = (e: Element) => `${e.tagName.toLowerCase()} "${(e.getAttribute("aria-label") ?? e.textContent ?? "").trim().slice(0, 50)}"`;
    for (const e of root.querySelectorAll("*")) {
      const r = e.getBoundingClientRect();
      if (r.width <= 1 || r.height <= 1 || e.closest("nav")) continue; // the menu row scrolls by design
      if (r.right > width + 1) problems.push(`${name(e)} runs off the right edge`);
      const field = e.matches("input:not([type=checkbox]), select, textarea");
      if (field && parseFloat(getComputedStyle(e).fontSize) < 16) problems.push(`${name(e)} makes an iPhone zoom in`);
      const target = e.matches("input[type=checkbox]") ? (e.closest("label") ?? document.querySelector(`label[for="${e.id}"]`) ?? e) : e;
      const inText = e.matches("a") && e.closest("li, p") !== null && !e.className.includes("min-h-");
      if ((field || e.matches("a, button, summary, input")) && !inText && target.getBoundingClientRect().height < 43.5) problems.push(`${name(e)} is ${Math.round(target.getBoundingClientRect().height)}px tall`);
    }
    return problems;
  }, { selector: scope, width: page.viewportSize()!.width });
}
const shot = (page: Page, name: string) => (process.env.SHOTS ? page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true }) : null);

test.beforeEach(async ({ context, page }) => {
  await signIn(context);
  await setUp(page);
});

test("the threat board fits a phone, and shows which page you're on", async ({ page }) => {
  await page.goto("/dashboard/threats");
  const article = page.getByRole("article", { name: "NemesIIS" });
  await expect(article).toBeVisible();
  await expect(article.getByText("The other 2 CVEs are on the details page.")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Dashboard" }).getByRole("link", { name: "Threats" })).toBeInViewport({ ratio: 1 });
  await shot(page, "board-360");
  expect(await phoneProblems(page, "[role=article]")).toEqual([]);
});

test("a threat's page puts the fix before its history, and the fix tracker is usable by thumb", async ({ page }) => {
  await page.goto("/dashboard/threats/nemesiis");
  await expect(page.getByRole("heading", { name: "How it went" })).toBeVisible();
  const headings = (await page.getByRole("heading", { level: 2 }).allTextContents()).map((h) => h.replace("// ", ""));
  expect(headings.slice(0, 7)).toEqual(["What it is", "Am I affected?", "The fix", "After you update", "How it went", "Exploitation", "Sources"]);

  await page.getByRole("button", { name: `Evidence for ${HOST}` }).click();
  await page.getByRole("button", { name: `Fix tracker for ${HOST}` }).click();
  const panel = page.getByRole("region", { name: `Fix tracker for ${HOST}` });
  await panel.getByRole("button", { name: /Ask to accept the risk/ }).click();
  await panel.getByText("History", { exact: true }).click();
  await shot(page, "tracker-360");
  expect(await phoneProblems(page, "main")).toEqual([]);
});

test("the exposures page filters, opens a row and acts on a selection by thumb", async ({ page }) => {
  await page.goto("/dashboard/threats/exposures");
  await page.getByRole("button", { name: "Decline" }).click();
  await expect(page.getByText("2 exposures")).toBeVisible();
  await shot(page, "exposures-360");
  expect.soft(await phoneProblems(page, "main")).toEqual([]);

  await page.getByRole("button", { name: "Filters" }).click();
  const form = page.getByRole("form", { name: "Filters" });
  await form.getByText("Possibly exposed", { exact: true }).click();
  await shot(page, "exposures-filters-360");
  expect.soft(await phoneProblems(page, "main")).toEqual([]);
  const asked = page.waitForRequest((r) => r.url().includes("verdict=possibly_exposed"));
  await form.getByRole("button", { name: "Apply filters" }).click();
  await asked;

  await page.getByRole("button", { name: `Details: NemesIIS on ${HOST}` }).click();
  await expect(page.getByRole("region", { name: `Fix tracker for ${HOST}` })).toBeVisible();
  await page.getByRole("checkbox", { name: `Select NemesIIS on ${HOST}` }).check();
  const bar = page.getByRole("region", { name: "Bulk actions" });
  await expect(bar).toBeInViewport();
  await bar.getByRole("button", { name: "Assign" }).click();
  await bar.getByRole("button", { name: "Unassign 1" }).click();
  await expect(bar.getByText("That person isn't on the account.")).toBeVisible();
  await shot(page, "exposures-bulk-360");
  expect.soft(await phoneProblems(page, "main")).toEqual([]);
});

test("every client's threats stack into cards on a phone", async ({ page }) => {
  await page.goto("/dashboard/threats/portfolio");
  await page.getByRole("button", { name: "Accounts for NemesIIS" }).click();
  await expect(page.getByRole("link", { name: "NemesIIS for office@acme.test" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "How quickly fixes happen" })).toBeVisible();
  // The headings move onto each value.
  await expect(page.getByRole("columnheader", { name: "Possibly exposed" })).toBeHidden();
  expect(await page.locator('td[data-label="Overdue"]').first().evaluate((el) => getComputedStyle(el, "::before").content)).toBe('"Overdue"');
  await shot(page, "portfolio-360");
  expect(await phoneProblems(page, "main")).toEqual([]);
});

test("the alert settings stack on a phone, with the whole line as the target", async ({ page }) => {
  await page.goto("/dashboard/integrations");
  await page.getByRole("button", { name: "Decline" }).click(); // the cookie bar covers the foot of the screen
  const section = page.locator("section", { has: page.getByRole("heading", { name: /threat watch alerts/ }) }).last();
  const teams = section.getByRole("checkbox", { name: "Exposed, urgent: Microsoft Teams" });
  await expect(teams).not.toBeChecked();
  await teams.locator("xpath=..").click({ position: { x: 10, y: 20 } });
  await expect(teams).toBeChecked();
  await section.evaluate((e) => e.setAttribute("data-test-scope", ""));
  await shot(page, "alerts-360");
  expect(await phoneProblems(page, "[data-test-scope]")).toEqual([]);
});

test("picking a draft on the admin Threats tab brings its editor into view", async ({ page }) => {
  const draft = (n: number) => ({ id: `dddddddd-0000-4000-8000-0000000000${10 + n}`, slug: `adv-${n}`, name: `Draft ${n}`, status: "draft", current_version: 0, severity: "high", origin: "advisory_auto", published_at: null, retired_at: null, updated_at: "2026-12-14", created_at: "2026-12-14", cves: [`CVE-2026-14000${n}`], kevDateAdded: null, sources: ["Microsoft"], score: 9.8, exploited: true });
  const first = draft(1);
  const fact = {
    cve_id: first.cves[0], feed: "msrc", advisory_url: `https://msrc.microsoft.com/update-guide/vulnerability/${first.cves[0]}`, advisory_title: `Microsoft Security Update Guide: ${first.cves[0]}`,
    product: "Windows", signal: "exploited", score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C", exploited: true, publicly_disclosed: false, exploitability: "detected", cwes: ["CWE-41"],
    affected: ["Windows Server 2016 (Server Core installation)"], affected_total: 1, fixes: [{ kb: "5143581", build: "10.0.14393.9784", restart: "yes", products: ["Windows Server 2016 (Server Core installation)"] }],
    disclosed_at: "2026-12-08", revised_at: "2026-12-14T08:00:00Z", retrieved_at: "2026-12-14T12:00:00Z",
  };
  let metricsCalls = 0;
  await mockSupabase(page, {});
  await mockApi(page, {
    "GET /api/admin/metrics": () => (metricsCalls++ === 0 ? { json: {} } : { status: 503, json: { error: "metrics not mocked" } }),
    "GET /api/admin/threats": { json: { enabled: true, switchesReadable: true, switches: [], threats: Array.from({ length: 20 }, (_, i) => draft(i + 1)), factsNote: null } },
    [`GET /api/admin/threats/${first.id}`]: {
      json: {
        threat: first,
        draft: { slug: first.slug, name: first.name, severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null, disclosedAt: null, cves: first.cves, rules: [], safeChecks: [], guidance: [], sources: [] },
        cves: [{ cve_id: first.cves[0], kev_date_added: null, epss: null, public_exploit_seen_at: null, intel_refreshed_at: null }],
        versions: [], problems: ["Write a summary."], safeCheckAllowlist: [], facts: [fact], factsNote: null,
      },
    },
  });
  await page.goto("/admin");
  await page.getByRole("button", { name: "Decline" }).click();
  await page.getByRole("button", { name: "Threats", exact: true }).click();
  await page.getByRole("navigation", { name: "Threats" }).getByRole("button", { name: /^Draft 1 / }).click();
  const editor = page.getByRole("form", { name: "Threat editor" });
  await expect(editor.getByLabel("Name")).toHaveValue("Draft 1");
  // The editor opens with what the advisories say.
  await expect(editor.getByRole("heading", { name: "What the advisories say" })).toBeInViewport();
  await editor.getByText("Affected products (1)").click();
  await editor.getByText("Updates listed (1)").click();
  await expect(editor.getByText("KB5143581")).toBeVisible();
  await shot(page, "admin-360");
  expect(await phoneProblems(page, "form[aria-label='Threat editor']")).toEqual([]);
});
