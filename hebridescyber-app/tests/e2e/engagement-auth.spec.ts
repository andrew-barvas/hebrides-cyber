import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// The customer's engagement status page (Exploit, P-07): the stop button and
// signing an authorisation. The API is a small stateful mock, so what the page
// shows after a click is what it was told, not a hard-coded answer.

const ID = "e1000000-0000-4000-8000-000000000001";
const HOUR = 3_600_000;

function view(state: string, hostAuthorised = state !== "scoped") {
  const now = Date.now();
  return {
    engagement: {
      id: ID,
      owner: "11111111-1111-4111-8111-111111111111",
      reference: "ENG-2026-001",
      customer_name: "Acme Ltd",
      state,
      scan_profile: "offensive",
      window_start: new Date(now - 24 * HOUR).toISOString(),
      window_end: new Date(now + 24 * HOUR).toISOString(),
      expires_at: new Date(now + 48 * HOUR).toISOString(),
      contract_signed_at: new Date(now - 72 * HOUR).toISOString(),
      contract_signed_by_name: "A Person",
      contract_signed_by_role: "Director",
      contract_document_ref: "Contracts/ENG-2026-001.pdf",
      roe_signed_at: new Date(now - 72 * HOUR).toISOString(),
      roe_signed_by_name: "A Person",
      roe_signed_by_role: "Director",
      roe_document_ref: "ROE ENG-2026-001 v1",
      roe_document_sha256: null,
      created_at: new Date(now - 96 * HOUR).toISOString(),
      closed_at: null,
      aborted_at: state === "aborted" ? new Date(now).toISOString() : null,
      abort_reason: state === "aborted" ? "the site is slow" : null,
    },
    scope: [
      { host: "shop.example.com", included: true, targetUrls: ["https://shop.example.com"], authorization: !hostAuthorised ? null : { authorized_at: new Date(now - 48 * HOUR).toISOString(), expires_at: new Date(now + 48 * HOUR).toISOString() } },
      { host: "legacy.example.com", included: false, targetUrls: [], authorization: null },
    ],
    contacts: [{ id: "c1", kind: "emergency", name: "On-call engineer", role: null, email: null, phone: "+44 1851 000000" }],
    testingWindows: [],
  };
}

const REPORT = { id: "r1", status: "published", summary: "Two issues need attention.", published_at: "2026-12-10T10:00:00Z", acknowledged_at: null as string | null };
const REPORT_ITEMS = [
  { id: "i1", host: "shop.example.com", severity: "high", title: "Outdated server software on the checkout", priority: 1, outcome: "confirmed", retest_status: "fixed", business_impact: "Customers could be shown a fake payment page." },
];

const step = (checkId: string, title: string, gains: string[]) => ({ checkId, host: "shop.example.com", title, gains, attackRefs: [], band: "likely", score: 70, narrative: "" });
const CHAIN_SET = {
  chains: [
    {
      id: "chain-1",
      steps: [step("exposure.exposed-file", "A settings file can be downloaded by anyone", ["mat.credential-material"]), step("webapp.magento-default-admin-path", "The admin page is at its default address", ["impact.account-takeover"])],
      reaches: "impact.account-takeover",
      feasibility: 70,
      confidence: "high",
      brokenAt: null,
      truncatedAtScopeBoundary: false,
    },
  ],
  chokepoints: [{ reaches: "impact.account-takeover", findings: [{ host: "shop.example.com", checkId: "exposure.exposed-file" }], chainsBroken: 1 }],
  truncated: false,
  modelVersion: "exp-v1",
  coverage: { checked: [{ host: "shop.example.com", assessedAt: "2026-12-20T09:00:00Z" }], withoutFindings: [], refused: [] },
};

async function open(page: Page, initial: string, published = false) {
  let state = initial;
  let report = { ...REPORT };
  let hostAuthorised = initial !== "scoped";
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    [`GET /api/engagements/${ID}`]: () => ({ json: view(state, hostAuthorised) }),
    [`GET /api/engagements/${ID}/report`]: () => (published ? { json: { report, items: REPORT_ITEMS } } : { status: 404, json: { error: "Report not found" } }),
    [`POST /api/engagements/${ID}/report`]: () => {
      report = { ...report, status: "acknowledged", acknowledged_at: "2026-12-11T09:00:00Z" };
      return { json: { report } };
    },
    "GET /api/exploitability/chains": { json: { engagementId: ID, latest: null } },
    "POST /api/exploitability/chains": { status: 201, json: { id: "c1", chainSet: CHAIN_SET, refused: [] } },
    [`POST /api/engagements/${ID}/abort`]: () => {
      state = "aborted";
      return { json: { state: "aborted", authorisationsRevoked: 1, simulationsWithdrawn: 0 } };
    },
    "POST /api/account/offensive-authorization": () => {
      hostAuthorised = true;
      return { json: { ok: true, host: "shop.example.com" } };
    },
  });
  await page.goto(`/dashboard/engagements/${ID}`);
  await expect(page.getByRole("heading", { name: "Engagement ENG-2026-001", level: 1 })).toBeVisible();
  return api;
}

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("the stop button asks once, sends the reason, and the page then shows the engagement stopped", async ({ page }) => {
  const api = await open(page, "in_window");
  await expect(page.getByText("Testing may be running now.")).toBeVisible();
  await expect(page.getByText("legacy.example.com")).toBeVisible();

  await page.getByRole("button", { name: "Stop testing now" }).click();
  await page.getByLabel("Reason (optional)").fill("the site is slow");
  await page.getByRole("button", { name: "Yes, stop all testing" }).click();

  await expect(page.getByText("Testing is stopped. 1 authorisation was withdrawn. Anything still running stops within about half a minute, and nothing new starts.")).toBeVisible();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop testing now" })).toHaveCount(0);

  const [abort] = api.to("POST", `/api/engagements/${ID}/abort`);
  expect(abort.authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
  expect(abort.body).toEqual({ reason: "the site is slow" });
});

test("cancelling the stop sends nothing", async ({ page }) => {
  const api = await open(page, "authorised");
  await page.getByRole("button", { name: "Stop testing now" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Stop testing now" })).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/abort`)).toHaveLength(0);
});

test("authorising a host needs the acknowledgement and links it to this engagement", async ({ page }) => {
  const api = await open(page, "scoped");
  await expect(page.getByText("Not testing now: Scope agreed.")).toBeVisible();
  await page.getByRole("button", { name: "Authorise testing" }).click();
  const authorise = page.getByRole("button", { name: "Authorise", exact: true });
  await expect(authorise).toBeDisabled();
  await page.getByRole("checkbox").check();
  await authorise.click();
  await expect(page.getByText("shop.example.com is authorised for this engagement.")).toBeVisible();

  const [post] = api.to("POST", "/api/account/offensive-authorization");
  expect(post.body).toMatchObject({ targetUrl: "https://shop.example.com", acknowledge: true, engagementId: ID });
  // The engagement's own expiry (two days out here), inside the 30-day limit.
  const expiresAt = Date.parse((post.body as { expiresAt: string }).expiresAt);
  expect(expiresAt).toBeGreaterThan(Date.now() + 47 * HOUR);
  expect(expiresAt).toBeLessThan(Date.now() + 49 * HOUR);
});

test("no report shows until one is published", async ({ page }) => {
  await open(page, "in_window");
  await expect(page.getByRole("heading", { name: "Your security testing report" })).toHaveCount(0);
});

test("a published report shows its findings, offers the PDF and records that it was read", async ({ page }) => {
  const api = await open(page, "reported", true);
  await expect(page.getByRole("heading", { name: "Your security testing report" })).toBeVisible();
  await expect(page.getByText("Outdated server software on the checkout")).toBeVisible();
  await expect(page.getByText("Confirmed · Fixed (verified)")).toBeVisible();
  await expect(page.getByRole("button", { name: "Download PDF" })).toBeVisible();
  await page.getByRole("button", { name: "I've read this report" }).click();
  await expect(page.getByText("You confirmed you've read this report on 2026-12-11.")).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/report`).map((c) => c.body)).toEqual([{ action: "acknowledge" }]);
});

test("the report fits a phone screen without sideways scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await open(page, "reported", true);
  await expect(page.getByRole("button", { name: "Download PDF" })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

for (const width of [1280, 375]) {
  test(`the attack path map is worked out on request and fits a ${width}px screen`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const api = await open(page, "in_window");
    await page.getByRole("button", { name: "Map the attack paths" }).click();
    await expect(page.getByRole("list", { name: "Path 1: account takeover" }).getByRole("listitem")).toHaveCount(4);
    await expect(page.getByText("Fixing this closes the only open path to account takeover.")).toBeVisible();
    expect(api.to("POST", "/api/exploitability/chains").map((c) => c.body)).toEqual([{ engagementId: ID }]);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    if (process.env.SHOT_DIR) await page.getByRole("heading", { name: "Attack paths" }).locator("xpath=ancestor::section").screenshot({ path: `${process.env.SHOT_DIR}/chain-${width}.png` });
  });
}

test("a stopped engagement offers no stop and says when it stopped", async ({ page }) => {
  await open(page, "aborted");
  await expect(page.getByText("This engagement can no longer run any test.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop testing now" })).toHaveCount(0);
  await expect(page.getByText(/: the site is slow$/)).toBeVisible();
});

test("the engagements list links each engagement to its status page", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    "GET /api/engagements": {
      json: {
        engagements: [
          { id: ID, reference: "ENG-2026-001", customer_name: "Acme Ltd", state: "in_window", window_start: "2026-12-01T09:00:00Z", window_end: "2026-12-05T17:00:00Z", expires_at: "2026-12-06T00:00:00Z", created_at: "2026-11-20T00:00:00Z", aborted_at: null, closed_at: null },
        ],
      },
    },
  });
  await page.goto("/dashboard/engagements");
  await expect(page.getByRole("heading", { name: "Testing engagements", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "ENG-2026-001 (Acme Ltd)" })).toHaveAttribute("href", `/dashboard/engagements/${ID}`);
  await expect(page.getByText(/Testing window open ·/)).toBeVisible();
  expect(api.to("GET", "/api/engagements")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
});

test("the engagements list says so when there are none, and when it can't load", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  let fail = false;
  await mockApi(page, { "GET /api/engagements": () => (fail ? { status: 500, json: { error: "x" } } : { json: { engagements: [] } }) });
  await page.goto("/dashboard/engagements");
  await expect(page.getByText("You have no testing engagements.")).toBeVisible();
  fail = true;
  await page.reload();
  await expect(page.getByRole("alert").filter({ hasText: "Couldn't load your engagements" })).toHaveText("Couldn't load your engagements. Refresh to try again.");
});

test("signing early shows the 30-day warning", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const far = view("scoped", false);
  far.engagement.window_end = new Date(Date.now() + 60 * 24 * HOUR).toISOString();
  far.engagement.expires_at = new Date(Date.now() + 61 * 24 * HOUR).toISOString();
  await mockApi(page, { [`GET /api/engagements/${ID}`]: { json: far } });
  await page.goto(`/dashboard/engagements/${ID}`);
  await expect(page.getByText(/one signed today would end before the testing window does/)).toBeVisible();
});
