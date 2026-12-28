import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// Threat Watch phases 1 and 2 (docs/THREAT-WATCH.md): the customer board and
// a threat's detail page, reached by keyboard alone, "Am I affected?" (Pro's
// per-asset table, Basic's upgrade note), and the admin Threats tab
// publishing a KEV draft, and phase 5's fix tracker. playwright.config.ts turns THREAT_WATCH_ENABLED on.
// Every API call is mocked; no real Supabase.

const THREAT_ID = "dddddddd-0000-4000-8000-000000000001";

const card = {
  slug: "nemesiis",
  name: "NemesIIS",
  severity: "critical",
  summary: "A flaw in a part of Windows web servers that attackers are already using.",
  affectedText: "Windows servers running .NET Framework 3.5 or 4.6.2 to 4.8.1.",
  fixText: "Install Microsoft's December 2026 security updates.",
  mitigationText: null,
  blogPath: null,
  disclosedAt: "2026-12-08",
  publishedAt: "2026-12-10T09:00:00Z",
  versionPublishedAt: "2026-12-10T09:00:00Z",
  version: 1,
  cves: [
    {
      cveId: "CVE-2026-142748",
      kevDateAdded: "2026-12-09",
      kevRansomware: true,
      epss: 0.9999,
      epssPercentile: 0.9998,
      publicExploit: "yes",
      publicExploitSeenAt: "2026-12-10T00:00:00Z",
      intelRefreshedAt: "2026-12-14T06:00:00Z",
    },
  ],
  guidance: { fix: [{ text: "Run Windows Update on each server and restart it.", linkUrl: null }], afterPatch: [{ text: "Check the server's logs for unexpected new accounts.", linkUrl: null }] },
  sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748", title: "Microsoft security update guide", retrievedAt: null }],
  checks: ["web_host", "service"],
  yourStatus: { exposed: 0, possibly: 1, notSeen: 0, error: 0, fixed: 0, checkFailed: 0, updatedAt: "2026-12-14T06:00:00Z" },
};

const iisRow = {
  id: "eeeeeeee-0000-4000-8000-000000000001",
  asset: { kind: "web_host", kindLabel: "Website", label: "www.example.test" },
  verdict: "possibly_exposed",
  verdictLabel: "Possibly exposed",
  confidence: "low",
  confidenceLabel: "Low",
  confidenceText: "Only the product name was visible in the website's response.",
  reason: "version_unknown",
  reasonText: "We can see IIS, but not which version or update it has. Install the device agent on this machine, or check the version yourself.",
  caveat: null,
  evidence: { source: "web_scan", observed: { product: "IIS", version: null }, ruleId: "web-iis", catalogueVersion: 1, observedAt: "2026-12-13T00:00:00Z" },
  status: "open",
  statusLabel: "Open",
  firstSeenAt: "2026-12-13T00:00:00Z",
  lastCheckedAt: "2026-12-14T06:00:00Z",
  lastChangedAt: "2026-12-13T00:00:00Z",
  checkError: null,
};

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("a Basic customer reaches a threat's fix steps by keyboard alone", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  const api = await mockApi(page, {
    "GET /api/threats": { json: { threats: [card] } },
    "GET /api/threats/nemesiis": { json: { threat: card } },
    "GET /api/threats/nemesiis/exposures": { status: 403, json: { error: "Per-host answers with evidence are on Pro and above.", code: "plan_required" } },
  });

  await page.goto("/dashboard/threats");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Watch" })).toBeVisible();
  const article = page.getByRole("article", { name: "NemesIIS" });
  await expect(article).toBeVisible();
  await expect(article.getByText("Critical")).toBeVisible();
  await expect(article.getByText(/including in ransomware campaigns/)).toBeVisible();
  await expect(article.getByText("Affects you")).toBeVisible();
  await expect(article.getByText("Across your systems: 1 possibly exposed.")).toBeVisible();
  expect(api.to("GET", "/api/threats")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  // Tab from the top of the page until the threat's link has focus, then follow it.
  const link = article.getByRole("link", { name: "NemesIIS", exact: true });
  for (let i = 0; i < 60 && !(await link.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(link).toBeFocused();
  await page.keyboard.press("Enter");

  await expect(page).toHaveURL(/\/dashboard\/threats\/nemesiis$/);
  await expect(page.getByRole("heading", { level: 1, name: "NemesIIS" })).toBeVisible();
  await expect(page.getByText("Run Windows Update on each server and restart it.")).toBeVisible();
  await expect(page.getByText(/Public exploit code: yes/)).toBeVisible();
  await expect(page.getByRole("link", { name: /Microsoft security update guide/ })).toHaveAttribute("target", "_blank");
  // Basic: the counts, and a note that the per-asset table is on Pro.
  await expect(page.getByText(/Per-host answers with evidence are on Pro and above/)).toBeVisible();
  await expect(page.getByRole("link", { name: "Compare plans" })).toHaveAttribute("href", "/pricing");
  await expect(page.getByText(/\bsafe\b/i)).toHaveCount(0);

  await page.getByRole("link", { name: "All threats" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/dashboard\/threats$/);
});

test("a late check is said on the board, and beside a threat not checked yet", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  await mockApi(page, {
    "GET /api/threats": { json: { threats: [{ ...card, yourStatus: null }], check: { lastFinishedAt: new Date(Date.now() - 72 * 3_600_000).toISOString(), late: true, failed: false } } },
  });
  await page.goto("/dashboard/threats");
  await expect(page.getByText("Threat checks are running late")).toBeVisible();
  await expect(page.getByRole("article", { name: "NemesIIS" }).getByText(/haven't checked your systems against this threat yet\. The last complete check was 3 days ago/)).toBeVisible();
});

test("a Pro customer sees which of their assets a threat affects, and why", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
  const api = await mockApi(page, {
    "GET /api/threats/nemesiis": { json: { threat: card } },
    "GET /api/threats/nemesiis/exposures": { json: { exposures: [iisRow], nextCursor: null } },
  });
  await page.goto("/dashboard/threats/nemesiis");
  const region = page.getByRole("table", { name: "Each of your assets and whether this threat affects it" });
  await expect(region).toBeVisible();
  await expect(region.getByText("www.example.test")).toBeVisible();
  await expect(region.getByText("Possibly exposed")).toBeVisible();
  await expect(region.getByText(/We can see IIS, but not which version/)).toBeVisible();
  await expect(region.getByText(/Confidence: Low/)).toBeVisible();
  expect(api.to("GET", "/api/threats/nemesiis/exposures")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  const evidence = page.getByRole("button", { name: "Evidence for www.example.test" });
  await evidence.focus();
  await page.keyboard.press("Enter");
  await expect(evidence).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByText("Website scan")).toBeVisible();
  await expect(page.getByText("web-iis")).toBeVisible();
});

test("a Pro customer works a fix and asks for a recheck, by keyboard", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
  let status = "open";
  let checking = false;
  const opened = "2026-12-13T00:00:00Z";
  const LABELS: Record<string, string> = { open: "Open", in_progress: "In progress" };
  const timeline = () => ({ disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", openedAt: opened, alertedAt: null, firstAlertedAt: null, patchedAt: null, verifiedAt: null, state: "open", within14: "pending", timeToFixMs: null });
  const tracker = () => ({
    tracker: {
      id: iisRow.id,
      ownerId: "o1",
      status,
      statusLabel: LABELS[status],
      nextStatuses: status === "open" ? ["in_progress", "patched_unverified"] : ["open", "patched_unverified"],
      assignee: null,
      patchedAt: null,
      dueAt: "2026-12-27T00:00:00Z",
      overdue: false,
      timeline: timeline(),
      history: [{ at: opened, kind: "opened", from: null, to: "open", actor: null, detail: {} }],
      risk: { available: true, pending: null, accepted: null, statement: null, canRequest: true, canRequestNotAffected: false, canDecide: false, selfApproval: false },
      ticket: { available: false, link: null, canCreate: false },
      checklist: [],
      mitigations: { available: true, active: [], canEdit: true },
      recheck: {
        kind: "scan",
        available: true,
        description: "Reads the version your web server reports.",
        nextReportAt: null,
        latest: checking ? { id: "r1", state: "queued", requestedAt: "2026-12-14T06:00:00Z", outcome: null, outcomeLabel: null, note: null, settledAt: null } : null,
      },
      people: [],
      canAct: true,
    },
  });
  const path = `/api/threats/exposures/${iisRow.id}`;
  const api = await mockApi(page, {
    "GET /api/findings/accounts": { json: { accounts: [] } },
    "GET /api/threats/nemesiis": { json: { threat: card } },
    "GET /api/threats/nemesiis/exposures": { json: { exposures: [iisRow], nextCursor: null } },
    "GET /api/threats/nemesiis/timeline": { json: { report: null } },
    [`GET ${path}`]: () => ({ json: tracker() }),
    [`PATCH ${path}`]: (call) => {
      status = (call.body as { status: string }).status;
      return { json: tracker() };
    },
    [`POST ${path}/recheck`]: () => {
      checking = true;
      return { status: 202, json: { recheck: { id: "r1", status: "queued", requestedAt: "2026-12-14T06:00:00Z" }, message: "The check is queued." } };
    },
  });
  await page.goto("/dashboard/threats/nemesiis");
  const toggle = page.getByRole("button", { name: "Fix tracker for www.example.test" });
  await toggle.focus();
  await page.keyboard.press("Enter");
  const panel = page.getByRole("region", { name: "Fix tracker for www.example.test" });
  await expect(panel).toBeVisible();

  await panel.getByRole("button", { name: "Start work" }).focus();
  await page.keyboard.press("Enter");
  await expect(panel.getByText("Moved to In progress.")).toBeVisible();
  expect(api.to("PATCH", path)[0]).toMatchObject({ body: { status: "in_progress" }, authorization: `Bearer ${ACCESS_TOKEN}` });

  await panel.getByRole("button", { name: "Check it's fixed on www.example.test" }).focus();
  await page.keyboard.press("Enter");
  await expect(panel.getByRole("button", { name: "Checking www.example.test" })).toBeDisabled();
  expect(api.to("POST", `${path}/recheck`)).toHaveLength(1);
  await expect(page.getByText(/\bsafe\b/i)).toHaveCount(0);
});

test("the board says plainly when nothing is on it", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  await mockApi(page, { "GET /api/threats": { json: { threats: [] } } });
  await page.goto("/dashboard/threats");
  await expect(page.getByText("No major threats on the board")).toBeVisible();
});

test("a customer without a paid plan sees the plans prompt, not the board", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [] });
  const api = await mockApi(page, {});
  await page.goto("/dashboard/threats");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Watch" })).toBeVisible();
  await expect(page.getByRole("link", { name: "View plans" })).toBeVisible();
  expect(api.to("GET", "/api/threats")).toHaveLength(0);
});

test("the sidebar links to Threat Watch while it is enabled", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  await mockApi(page, { "GET /api/threats": { json: { threats: [] } } });
  await page.goto("/dashboard/threats");
  await expect(page.getByRole("link", { name: "Threats", exact: true }).first()).toHaveAttribute("aria-current", "page");
});

async function openAdminTab(page: Page) {
  let published = false;
  let metricsCalls = 0;
  const draft = {
    slug: "kev-cve-2026-140097",
    name: "CVE-2026-140097: Example product flaw",
    severity: "high",
    summary: "On CISA's list of vulnerabilities attackers are exploiting.",
    affectedText: "Example product before 2.4.62.",
    fixText: "Install the vendor's update.",
    mitigationText: null,
    blogSlug: null,
    disclosedAt: null,
    cves: ["CVE-2026-140097"],
    rules: [],
    safeChecks: [],
    guidance: [],
    sources: [{ kind: "cisa", url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", title: "CISA KEV", retrievedAt: "2026-12-14" }],
  };
  const row = () => ({ id: THREAT_ID, slug: draft.slug, name: draft.name, status: published ? "published" : "draft", current_version: published ? 1 : 0 });
  await mockSupabase(page, {});
  const api = await mockApi(page, {
    "GET /api/admin/metrics": () => (metricsCalls++ === 0 ? { json: {} } : { status: 503, json: { error: "metrics not mocked" } }),
    "GET /api/admin/threats": () => ({
      json: {
        enabled: true,
        switchesReadable: true,
        switches: [
          { name: "threat_watch.board", label: "Customer board", help: "Shows published threats to customers.", disabled: false },
          { name: "threat_watch.kev_seed", label: "KEV auto-drafts", help: "Drafts a threat for each new KEV entry.", disabled: false },
        ],
        threats: [{ ...row(), severity: "high", origin: "kev_auto", published_at: null, retired_at: null, updated_at: "2026-12-14", created_at: "2026-12-14", cves: ["CVE-2026-140097"], kevDateAdded: "2026-12-11", sources: ["CISA"], score: null, exploited: true }],
        factsNote: null,
      },
    }),
    [`GET /api/admin/threats/${THREAT_ID}`]: () => ({
      json: {
        threat: row(),
        draft,
        cves: [{ cve_id: "CVE-2026-140097", kev_date_added: "2026-12-11", kev_ransomware: false, epss: 0.4, epss_percentile: 0.9, public_exploit_seen_at: null, intel_refreshed_at: "2026-12-14T06:00:00Z" }],
        versions: published ? [{ version: 1, published_at: "2026-12-14T10:00:00Z", change_note: "First version", published_by: "admin" }] : [],
        problems: [],
        safeCheckAllowlist: [],
        facts: [],
        factsNote: null,
      },
    }),
    [`GET /api/admin/threats/${THREAT_ID}/dry-run`]: { json: { counts: { exposed: 3, possiblyExposed: 1, accounts: 2, matchedCves: ["CVE-2026-140097"], engine: "e68_stub" } } },
    [`POST /api/admin/threats/${THREAT_ID}/publish`]: () => {
      published = true;
      return { json: { version: 1 } };
    },
  });
  await page.goto("/admin");
  await page.getByRole("button", { name: "Threats", exact: true }).click();
  return api;
}

test("an admin dry-runs and publishes a KEV draft as version 1", async ({ page }) => {
  const api = await openAdminTab(page);
  await page.getByRole("navigation", { name: "Threats" }).getByRole("button", { name: /CVE-2026-140097: Example product flaw/ }).click();
  const editor = page.getByRole("form", { name: "Threat editor" });
  await expect(editor.getByLabel("Name")).toHaveValue("CVE-2026-140097: Example product flaw");

  await editor.getByRole("button", { name: "Dry run" }).click();
  await expect(editor.getByText(/would make 3 assets Exposed and 1 Possibly exposed across 2 accounts/)).toBeVisible();

  await editor.getByLabel("Change note (optional, shown in the version history)").fill("First version");
  // Publishing asks first, naming the public page.
  page.once("dialog", (dialog) => {
    expect(dialog.message()).toContain("/threats/");
    void dialog.accept();
  });
  await editor.getByRole("button", { name: "Publish saved draft" }).click();
  await expect(page.getByText("Published as version 1.")).toBeVisible();
  await expect(editor.getByText(/v1 · 2026-12-14 10:00/)).toBeVisible();
  expect(api.to("POST", `/api/admin/threats/${THREAT_ID}/publish`)[0].body).toEqual({ changeNote: "First version" });
  await expect(editor.getByRole("button", { name: "Retire" })).toBeVisible();
});
