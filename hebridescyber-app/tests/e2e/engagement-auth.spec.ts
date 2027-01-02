import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// The customer's engagement status page (Exploit, P-07): the stop button and
// signing an authorisation. The API is a small stateful mock, so what the page
// shows after a click is what it was told, not a hard-coded answer.

const ID = "e1000000-0000-4000-8000-000000000001";
const HOUR = 3_600_000;
const CONSENT = "I give Hebrides Cyber permission to send real test traffic to shop.example.com under engagement ENG-2026-001.";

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
      { host: "shop.example.com", included: true, targetUrls: ["https://shop.example.com"], authorization: !hostAuthorised ? null : { authorized_at: new Date(now - 48 * HOUR).toISOString(), expires_at: new Date(now + 48 * HOUR).toISOString(), coversTerms: true }, consentWording: CONSENT },
      { host: "legacy.example.com", included: false, targetUrls: [], authorization: null, consentWording: null },
    ],
    contacts: [{ id: "c1", kind: "emergency", name: "On-call engineer", role: null, email: null, phone: "+44 1851 000000" }],
    testingWindows: [],
  };
}

const REPORT = { id: "r1", status: "published", summary: "Two issues need attention.", published_at: "2026-12-10T10:00:00Z", acknowledged_at: null as string | null,
  scanner_results: { total: 42, confirmed: 9, ruled_out: { false_alarm: 30, duplicate: 1, not_a_problem: 0, not_reproduced: 2 }, withdrawn: 0, information: 0, open: 0 } };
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

const JOIN_WORDING = "I own new.example.com, or its owner has authorised me to commission this test. I give Hebrides Cyber permission to send real test traffic to it under engagement ENG-2026-001, from 2026-12-09 09:00 to 2026-12-12 17:00 UTC, at any time in that window. These systems must not be tested: legacy.example.com. I can withdraw this and stop the testing at any time. Terms reference: 0123456789ab.";

const ticketView = (on: boolean) => ({
  on,
  canChange: true,
  tracker: { provider: "jira", destination: "project SEC", autoCloseEnabled: false },
  toMake: on ? 0 : 2,
  tickets: !on
    ? []
    : [
        { id: "t1", title: "Other people's orders can be read", host: "shop.example.com", severity: "high", state: "ready", key: "SEC-1", url: "https://team.atlassian.net/browse/SEC-1", failedAt: null },
        { id: "t2", title: "Outdated server software", host: "a-rather-long-name.for-a-system.shop.example.com", severity: "low", state: "waiting", key: null, url: null, failedAt: null },
      ],
});

async function open(page: Page, initial: string, published = false) {
  let state = initial;
  let report = { ...REPORT };
  let perSecond = 5;
  let hostAuthorised = initial !== "scoped";
  const secrets: object[] = [];
  let joining = "asked";
  let tickets = false;
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    [`GET /api/engagements/${ID}`]: () => {
      const seen = view(state, hostAuthorised);
      return { json: { ...seen, engagement: { ...seen.engagement, max_requests_per_second: perSecond } } };
    },
    [`PUT /api/engagements/${ID}/speed-limit`]: () => {
      perSecond = 2;
      return { json: { perSecond } };
    },
    [`GET /api/engagements/${ID}/tickets`]: () => ({ json: ticketView(tickets) }),
    [`PUT /api/engagements/${ID}/tickets`]: () => {
      tickets = true;
      return { json: ticketView(tickets) };
    },
    [`GET /api/engagements/${ID}/report`]: () => (published ? { json: { report, items: REPORT_ITEMS } } : { status: 404, json: { error: "Report not found" } }),
    [`POST /api/engagements/${ID}/report`]: () => {
      report = { ...report, status: "acknowledged", acknowledged_at: "2026-12-11T09:00:00Z" };
      return { json: { report } };
    },
    "GET /api/exploitability/chains": { json: { engagementId: ID, latest: null } },
    [`GET /api/engagements/${ID}/system-map`]: {
      json: {
        map: {
          groups: [{ addresses: ["192.0.2.10"], certificate: true, unsure: false, systems: [{ host: "a-very-long-name-for-the-old-payments-site.shop.example.com", place: "left_out" }, { host: "shop.example.com", place: "in" }] }],
          alone: [],
          behind: [],
          unknown: [],
          truncated: false,
        },
      },
    },
    "POST /api/exploitability/chains": { status: 201, json: { id: "c1", chainSet: CHAIN_SET, refused: [] } },
    [`GET /api/engagements/${ID}/handling`]: () => ({ json: { secrets, canAdd: true, hosts: ["shop.example.com"], evidence: { days: 365, deleteOn: null, deletedAt: null }, approval: null } }),
    [`POST /api/engagements/${ID}/handling`]: () => {
      secrets.push({ id: "s1", kind: "for_testing", host: "shop.example.com", label: "Standard user", created_at: "2026-12-20T00:00:00Z", erased_at: null });
      return { status: 201, json: { id: "s1" } };
    },
    [`GET /api/engagements/${ID}/scope-requests`]: () => ({
      json: {
        canAsk: state === "in_window",
        choices: [],
        requests: state !== "in_window" ? [] : [{ id: "r1", host: "new.example.com", putBack: false, reason: "It was left off the list", status: joining, askedByCustomer: false, askedAt: "2026-12-10T12:00:00Z", wording: JOIN_WORDING, signedAt: joining === "signed" ? "2026-12-10T13:00:00Z" : null, decidedAt: null, note: null, asker: null, approver: null, canApprove: false }],
        versions: state !== "in_window" ? [] : [{ version: 1, kind: "authorised", host: null, inScope: ["shop.example.com"], excluded: ["legacy.example.com"], takenOut: [], at: "2026-12-09T12:00:00Z", askedByCustomer: false, asker: null, approver: null }],
      },
    }),
    [`POST /api/engagements/${ID}/scope-requests`]: () => {
      joining = "signed";
      return { json: { ok: true } };
    },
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
  await expect(page.getByText("legacy.example.com", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Stop testing now" }).click();
  await page.getByLabel("Reason (optional)").fill("the site is slow");
  await page.getByRole("button", { name: "Yes, stop testing" }).click();

  await expect(page.getByText("Testing is stopped. 1 authorisation was withdrawn. Any test still running on these systems ends within about half a minute", { exact: false })).toBeVisible();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop testing now" })).toHaveCount(0);

  const [abort] = api.to("POST", `/api/engagements/${ID}/abort`);
  expect(abort.authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
  expect(abort.body).toEqual({ reason: "the site is slow" });
});

for (const width of [1280, 375]) {
  test(`getting ready, and accepting a risk, at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    let status = "todo";
    let decision: Record<string, unknown> | null = null;
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
    const api = await mockApi(page, {
      [`GET /api/engagements/${ID}`]: { json: view("in_window") },
      [`GET /api/engagements/${ID}/readiness`]: () => ({ json: { canAnswer: true, items: [{ id: "backups", title: "Backups are recent", why: "You should be able to put it back.", status, note: "", answeredAt: null }] } }),
      [`POST /api/engagements/${ID}/readiness`]: () => {
        status = "ready";
        return { json: { ok: true } };
      },
      [`GET /api/engagements/${ID}/risks`]: () => ({ json: { canDecide: true, findings: [{ id: "f1", host: "shop.example.com", title: "Outdated server software", severity: "high", fixed: false, accepted: decision, reviewDue: false, history: decision ? [decision] : [] }] } }),
      [`POST /api/engagements/${ID}/risks`]: (call) => {
        const b = call.body as Record<string, string>;
        decision = { id: "d1", reason: b.reason, name: b.name, role: b.role, reviewOn: b.reviewOn, decidedAt: new Date().toISOString(), endedAt: null };
        return { status: 201, json: { ok: true } };
      },
      [`GET /api/engagements/${ID}/testers`]: { json: { testers: [{ name: "Test Person", role: "Tester", qualifications: [] }] } },
    });
    await page.goto(`/dashboard/engagements/${ID}`);
    await expect(page.getByText("0 of 1 sorted")).toBeVisible();
    await page.getByRole("button", { name: "Done: Backups are recent" }).click();
    await expect(page.getByText("1 of 1 sorted")).toBeVisible();
    await expect(page.getByText("Test Person,")).toBeVisible();

    await page.getByRole("button", { name: "Accept the risk: Outdated server software on shop.example.com" }).click();
    await page.getByLabel("Why not fix it now?").fill("The shop is being replaced");
    await page.getByLabel("Who is deciding?").fill("Ann");
    await page.getByLabel("Their role").fill("Director");
    await page.getByLabel("Look at it again on").fill(new Date(Date.now() + 720 * HOUR).toISOString().slice(0, 10));
    await page.getByLabel(/This person may accept risks/).check();
    await page.getByRole("button", { name: "Accept until that date" }).click();
    await expect(page.getByText(/Risk accepted until .* by Ann, Director/)).toBeVisible();
    expect(api.to("POST", `/api/engagements/${ID}/risks`)[0].body).toMatchObject({ action: "accept", findingId: "f1", agree: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: test.info().outputPath("page.png"), fullPage: true });
  });

  test(`the stop button is two clicks from another page at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await mockSupabase(page, { subscriptions: [], scans: [], scan_results: [] });
    await mockApi(page, {
      "GET /api/engagements": { json: { engagements: [view("in_window").engagement] } },
      [`GET /api/engagements/${ID}`]: { json: view("in_window") },
    });
    const stop = page.getByRole("button", { name: "Stop testing now" });

    // By the banner, with no plan at all.
    await page.goto("/dashboard/scans");
    await page.getByRole("link", { name: "Go to the stop button" }).click();
    await expect(stop).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to the stop button" })).toHaveCount(0);

    // By the menu.
    await page.goto("/dashboard/scans");
    await page.getByRole("navigation", { name: "Dashboard" }).getByRole("link", { name: "Testing engagements" }).click();
    await page.getByRole("link", { name: /ENG-2026-001/ }).click();
    await expect(stop).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
}

test("someone with no engagement sees neither the menu link nor the banner", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [], scans: [], scan_results: [] });
  const api = await mockApi(page, { "GET /api/engagements": { json: { engagements: [] } } });
  await page.goto("/dashboard/scans");
  await expect.poll(() => api.to("GET", "/api/engagements").length).toBeGreaterThan(0);
  await expect(page.getByRole("navigation", { name: "Dashboard" }).getByRole("link", { name: "Scans" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Testing engagements" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Go to the stop button" })).toHaveCount(0);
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
  expect(post.body).toMatchObject({ targetUrl: "https://shop.example.com", acknowledge: true, engagementId: ID, scope: CONSENT });
  // The engagement's own expiry (two days out here), inside the 30-day limit.
  const expiresAt = Date.parse((post.body as { expiresAt: string }).expiresAt);
  expect(expiresAt).toBeGreaterThan(Date.now() + 47 * HOUR);
  expect(expiresAt).toBeLessThan(Date.now() + 49 * HOUR);
});

test("the customer reads and signs before a system can join a running test, on a phone too", async ({ page }) => {
  const api = await open(page, "in_window");
  const asked = page.getByRole("list", { name: "Systems asked for" });
  const sign = page.getByRole("button", { name: "Sign for new.example.com" });
  await expect(sign).toBeDisabled();
  if (process.env.SHOT_DIR) await asked.screenshot({ path: `${process.env.SHOT_DIR}/add-customer-desk.png` });
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await asked.screenshot({ path: `${process.env.SHOT_DIR}/add-customer-phone.png` });
  await page.getByRole("checkbox", { name: JOIN_WORDING }).check();
  await sign.click();
  await expect(asked.getByText(/Waiting for us to approve it/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Take new.example.com out of the test" })).toHaveCount(0);
  expect(api.to("POST", `/api/engagements/${ID}/scope-requests`).map((c) => c.body)).toEqual([{ action: "sign", requestId: "r1", agree: true, wording: JOIN_WORDING }]);
});

test("the customer lowers the speed limit while testing runs, on a phone too", async ({ page }) => {
  const api = await open(page, "in_window");
  const section = page.locator("section", { has: page.getByRole("heading", { name: "How fast testing may go" }) });
  if (process.env.SHOT_DIR) await section.screenshot({ path: `${process.env.SHOT_DIR}/speed-desk.png` });
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await section.screenshot({ path: `${process.env.SHOT_DIR}/speed-phone.png` });
  await section.getByLabel("Requests a second, 1 to 50").fill("9");
  await expect(section.getByRole("button", { name: "Save speed limit" })).toBeDisabled();
  await section.getByLabel("Requests a second, 1 to 50").fill("2");
  await section.getByRole("button", { name: "Save speed limit" }).click();
  await expect(section.getByText("No more than 2 requests a second to each system.")).toBeVisible();
  expect(api.to("PUT", `/api/engagements/${ID}/speed-limit`).map((c) => c.body)).toEqual([{ perSecond: 2 }]);
});

test("the customer has a ticket made for each finding, and sees one ready for retest, on a phone too", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const api = await open(page, "reported");
  await page.getByRole("button", { name: "Turn on tickets" }).click();
  await expect(page.getByText("This makes 2 tickets in Jira (project SEC) now", { exact: false })).toBeVisible();
  expect(api.to("PUT", `/api/engagements/${ID}/tickets`)).toEqual([]);
  await page.getByRole("button", { name: "Make 2 tickets and turn on" }).click();
  await expect(page.getByText("Ticket closed: ready for retest")).toBeVisible();
  await expect(page.getByRole("link", { name: "SEC-1" })).toHaveAttribute("href", "https://team.atlassian.net/browse/SEC-1");
  expect(api.to("PUT", `/api/engagements/${ID}/tickets`).map((c) => c.body)).toEqual([{ on: true, making: 2 }]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  const card = page.getByText("Turn off tickets").locator("xpath=ancestor::div[2]");
  if (process.env.SHOT_DIR) await card.screenshot({ path: `${process.env.SHOT_DIR}/tickets-phone.png` });
  await page.setViewportSize({ width: 1280, height: 900 });
  if (process.env.SHOT_DIR) await card.screenshot({ path: `${process.env.SHOT_DIR}/tickets-desk.png` });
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
  await expect(page.getByText(/We checked 42 scanner results: 9 confirmed, 33 ruled out/)).toBeVisible();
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
  test(`the report can be downloaded as data at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await open(page, "reported", true);
    await page.route(`**/api/engagements/${ID}/report-json`, (route) =>
      route.fulfill({
        status: 200,
        headers: { "Content-Disposition": 'attachment; filename="ENG-2026-001-report.json"' },
        json: { format: "security-testing-report", version: 1 },
      })
    );
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download data (JSON)" }).click()]);
    expect(download.suggestedFilename()).toBe("ENG-2026-001-report.json");
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/report-${width}.png` });
  });
}

for (const width of [1280, 375]) {
  test(`the attack path map is worked out on request and fits a ${width}px screen`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const api = await open(page, "in_window");
    await expect(page.getByRole("list", { name: "Probably the same server, and the same certificate" }).getByRole("listitem")).toHaveCount(2);
    if (process.env.SHOT_DIR) await page.getByRole("heading", { name: "How your systems connect" }).locator("xpath=ancestor::section").screenshot({ path: `${process.env.SHOT_DIR}/map-${width}.png` });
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

test("the customer sees progress and confirmed findings, and answers the defence check", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const started = "2026-12-02T09:00:00.000Z";
  const area = (id: string, name: string, status: string, note = "") => ({ area: id, name, plain: "What it covers.", status, note });
  const entry = { id: "a1", host: "shop.example.com", area: "ATHN", kind: "manual", description: "Repeated failed sign-ins", source_ip: null, started_at: started, ended_at: null, shared_at: started, response: null as string | null, noticed_at: null, response_note: "", responded_at: null as string | null };
  const defence = { shared: 1, answered: 0, scored: 0, noticed: 0, logged: 0, missed: 0, unsure: 0, noticedPercent: null as number | null, medianMinutesToNotice: null, gaps: [] as object[] };
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    [`GET /api/engagements/${ID}`]: { json: view("in_window") },
    [`GET /api/engagements/${ID}/report`]: { status: 404, json: { error: "Report not found" } },
    [`GET /api/engagements/${ID}/progress`]: () => ({
      json: {
        coverage: [area("ATHN", "Sign-in", "done"), area("SESS", "Sessions", "in_progress"), area("APIT", "APIs", "not_applicable", "There is no API")],
        findings: [{ id: "f1", host: "shop.example.com", area: "ATHN", severity: "high", cvss_vector: null, title: "Sign-in has no lock-out", evidence: "Seen.", business_impact: "Accounts could be taken over.", remediation: "Limit attempts.", attack_refs: [], status: "confirmed", withdrawn_reason: null, found_at: started, confirmed_at: started, updated_at: started }],
        activity: [entry],
        defence,
      },
    }),
    [`POST /api/engagements/${ID}/activity`]: () => {
      Object.assign(entry, { response: "not_noticed", responded_at: started });
      Object.assign(defence, { answered: 1, scored: 1, missed: 1, noticedPercent: 0, gaps: [{ area: "ATHN", name: "Sign-in", count: 1, advice: "Alert on repeated failed sign-ins." }] });
      return { json: { ok: true } };
    },
  });
  await page.goto(`/dashboard/engagements/${ID}`);
  await expect(page.getByText(/1 of 2 areas done/)).toBeVisible();
  await expect(page.getByText("Sign-in has no lock-out")).toBeVisible();
  await page.getByRole("button", { name: /^Answer: Repeated failed sign-ins/ }).click();
  await page.getByLabel("What happened?").selectOption("not_noticed");
  await page.getByRole("button", { name: "Save answer" }).click();
  await expect(page.getByText(/Noticed 0 of 1 \(0%\)/)).toBeVisible();
  await expect(page.getByText("Where to improve first")).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/activity`)[0].body).toMatchObject({ activityId: "a1", response: "not_noticed" });
  // Nothing on the page is wider than the phone it is read on.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
});

test("after the report, the customer asks for a retest and creates a letter", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const day = (n: number) => new Date(Date.now() + n * 24 * HOUR).toISOString();
  const finding = { id: "i1", host: "a-long-system-name.shop.example.com", severity: "high", title: "Sign-in has no lock-out" };
  const terms = { included: 2, left: 2, askBefore: day(50), problem: null as string | null };
  const retests: object[] = [];
  const letters: object[] = [];
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    [`GET /api/engagements/${ID}`]: { json: view("reported") },
    [`GET /api/engagements/${ID}/report`]: { json: { report: { id: "r1", status: "acknowledged", summary: "One issue.", published_at: day(-1), acknowledged_at: day(-1) }, items: [{ ...finding, priority: 1, outcome: "confirmed", retest_status: "not_retested", business_impact: "" }] } },
    [`GET /api/engagements/${ID}/progress`]: { json: { coverage: [], findings: [], activity: [], defence: { shared: 0, answered: 0, scored: 0, noticed: 0, logged: 0, missed: 0, unsure: 0, noticedPercent: null, medianMinutesToNotice: null, gaps: [] } } },
    [`GET /api/engagements/${ID}/retests`]: () => ({ json: { terms, retests, items: [finding], until: day(30) } }),
    [`POST /api/engagements/${ID}/retests`]: () => {
      Object.assign(terms, { left: 1, problem: "A retest is already waiting." });
      retests.push({ id: "t1", status: "requested", customer_note: "", authorised_by_name: "A Person", authorised_by_role: "Director", authorised_text: "", authorised_until: day(30), requested_at: day(0), tested_at: null, answer: "", answered_at: null, items: [{ item_id: "i1", result: null, note: "", ...finding }] });
      return { status: 201, json: { id: "t1" } };
    },
    [`GET /api/engagements/${ID}/letters`]: () => ({ json: { enabled: true, problem: null, letters } }),
    [`POST /api/engagements/${ID}/letters`]: () => {
      letters.push({ id: "l1", code: "ABCDE-FGHJK-MNPQR-STVWX", details: {}, issued_at: day(0), withdrawn_at: null, url: "https://www.example.test/verify/ABCDE-FGHJK-MNPQR-STVWX" });
      return { status: 201, json: {} };
    },
  });
  await page.goto(`/dashboard/engagements/${ID}`);
  await page.getByRole("button", { name: "Ask for a retest" }).click();
  await page.getByRole("checkbox", { name: /Sign-in has no lock-out/ }).check();
  await page.getByLabel("Your full name").fill("A Person");
  await page.getByLabel("Your role").fill("Director");
  await page.getByRole("checkbox", { name: /I give Hebrides Cyber permission/ }).check();
  await page.getByRole("button", { name: "Give permission and ask" }).click();
  await expect(page.getByText(/A Person \(Director\) gave permission until/)).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/retests`)[0].body).toMatchObject({ action: "request", itemIds: ["i1"], agree: true });
  await page.getByRole("button", { name: "Create a letter" }).click();
  await expect(page.getByRole("link", { name: /verify\/ABCDE/ })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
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

test("a sign-in can be handed over on a phone, and is never shown back", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const api = await open(page, "in_window");
  await page.getByRole("button", { name: "Hand over a sign-in" }).click();
  await page.getByLabel("System", { exact: true }).selectOption("shop.example.com");
  await page.getByLabel("What is it for?").fill("Standard user");
  await page.getByLabel("Password or key").fill("Winter2026!");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.getByRole("button", { name: "Save it encrypted" }).click();

  await expect(page.getByText("Standard user")).toBeVisible();
  await expect(page.getByRole("button", { name: "Erase Standard user" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Show/ })).toHaveCount(0);
  expect(await page.content()).not.toContain("Winter2026!");
  const [post] = api.to("POST", `/api/engagements/${ID}/handling`);
  expect(post.body).toMatchObject({ action: "add", host: "shop.example.com", secret: "Winter2026!" });
});

test("a customer asks for a test, and messages the team, on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const fits = async () => expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  const requests: object[] = [];
  const messages: object[] = [];
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    "GET /api/engagements": { json: { engagements: [] } },
    "GET /api/engagement-requests": () => ({ json: { enabled: true, requests } }),
    "POST /api/engagement-requests": () => {
      requests.push({ id: "q1", status: "open", organisation: "Acme Ltd", systems: ["a-long-system-name.shop.example.com"], goal: "G", timing: "", answer: "", engagement_id: null, created_at: "2026-12-20T00:00:00Z" });
      return { status: 201, json: { id: "q1" } };
    },
    [`GET /api/engagements/${ID}`]: { json: view("in_window") },
    [`GET /api/engagements/${ID}/messages`]: () => ({ json: { messages, alerts: [{ event: "testing_started", sent_to: ["email"], created_at: "2026-12-20T09:00:00Z" }], chatAlerts: false } }),
    [`POST /api/engagements/${ID}/messages`]: () => {
      messages.push({ id: "m1", from_team: false, body: "The shop is slow", created_at: "2026-12-20T10:00:00Z", read_at: null });
      return { status: 201, json: { id: "m1" } };
    },
  });
  await page.goto("/dashboard/engagements");
  await page.getByRole("button", { name: "Ask for a test" }).click();
  await page.getByLabel("Organisation").fill("Acme Ltd");
  await page.getByLabel(/Websites or systems/).fill("a-long-system-name.shop.example.com");
  await page.getByLabel("What do you want to find out?").fill("Can one customer see another's orders?");
  await fits();
  await page.getByRole("button", { name: "Send request" }).click();
  await expect(page.getByText(/Waiting for our answer/)).toBeVisible();
  expect(api.to("POST", "/api/engagement-requests")[0].body).toMatchObject({ systems: ["a-long-system-name.shop.example.com"] });

  await page.goto(`/dashboard/engagements/${ID}`);
  await expect(page.getByText(/Testing started, .* by email/)).toBeVisible();
  await page.getByLabel("Message the testing team").fill("The shop is slow");
  await page.getByRole("button", { name: "Send message" }).click();
  await expect(page.getByRole("list", { name: "Messages" }).getByText("The shop is slow")).toBeVisible();
  await fits();
});

test("a customer accepts a quote for a test, on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const fits = async () => expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  const quote: Record<string, unknown> = { id: "k1", request_id: "q1", status: "sent", reference: "ENG-7", systems: ["a-long-system-name.shop.example.com"], includes: "Testing signed in as two customers, and a report", days: 3, price_pence: 400000, vat: "extra", valid_until: "2999-01-01", sent_at: "2026-12-21T00:00:00Z", answered_at: null, accepted_name: null, decline_reason: "" };
  const request = { id: "q1", status: "open", organisation: "Acme Ltd", systems: ["a-long-system-name.shop.example.com"], goal: "G", timing: "", answer: "", engagement_id: null, created_at: "2026-12-20T00:00:00Z", quote };
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    "GET /api/engagements": { json: { engagements: [] } },
    "GET /api/engagement-requests": () => ({ json: { enabled: true, requests: [request] } }),
    "POST /api/engagement-requests": () => {
      request.status = "booked";
      Object.assign(quote, { status: "accepted", accepted_name: "Sam Owner", answered_at: "2026-12-22T00:00:00Z" });
      return { status: 201, json: { engagementId: ID, notAdded: ["a-long-system-name.shop.example.com"] } };
    },
  });
  await page.goto("/dashboard/engagements");
  await expect(page.getByText("£4,000 plus VAT (£4,800 in all, at 20%)")).toBeVisible();
  await page.getByRole("button", { name: "Accept this quote" }).click();
  await expect(page.getByText(/doesn't give us permission to test/)).toBeVisible();
  await page.getByLabel("Your full name").fill("Sam Owner");
  await fits();
  await page.getByRole("button", { name: "Accept and book the test" }).click();
  await expect(page.getByText(/Your test is booked\. Nothing is tested yet\./)).toBeVisible();
  await expect(page.getByText(/Accepted by Sam Owner/)).toBeVisible();
  await fits();
  expect(api.to("POST", "/api/engagement-requests")[0].body).toEqual({ action: "accept_quote", quoteId: "k1", name: "Sam Owner" });
});
