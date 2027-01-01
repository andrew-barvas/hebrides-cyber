import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { readJpeg } from "../../src/lib/engagementScreenshots";
import { NESSUS } from "../../src/lib/toolImport/fixtures";

// The admin Engagements tab (Exploit, P-07): an analyst books an engagement for
// a customer found by email, sets its scope and record, is told in words why a
// move was refused, and stops it. The API is a small stateful mock, so what the
// page shows after a click is what it was told, not a hard-coded answer.

test.use({ timezoneId: "UTC" });

const ID = "e1000000-0000-4000-8000-000000000001";
const OWNER = "22222222-2222-4222-8222-222222222222";
const EMAIL = "it@acme.example";
// A second account whose lookup answers slowly, to race a later lookup.
const SLOW_OWNER = "33333333-3333-4333-8333-333333333333";
const SLOW_EMAIL = "slow@other.example";

/** A timestamp as PostgREST writes it ("+00:00"), not as the browser sent it (".000Z"). */
const pg = (iso: unknown) => String(iso).replace(/.000Z$/, "+00:00");

const METRICS = {
  totalCustomers: 1,
  activeSubscriptions: 1,
  totalScans: 0,
  scansLast30d: 0,
  scansByStatus: {},
  planBreakdown: [],
  mrrUsd: 0,
  revenue: { payingMrrGbp: 0, payingCount: 0, compedCount: 0, bespokeCount: 0, unknownPeriodCount: 0, byPlan: [], pastDueCount: 0, newSubs30d: 0, cancellations30d: 0, cancelReasons90d: [], churnRatePct: null },
  recentSignups: [],
  funnel: null,
  phoneUse: [
    { countedOn: "2027-01-11", people: 12, onPhone: 3, notKnown: 2, phoneAlerts: 1 },
    { countedOn: "2027-01-04", people: 2, onPhone: 0, notKnown: 2, phoneAlerts: 0 },
  ],
};

type Engagement = Record<string, unknown> & { state: string };

const PLAN_ITEM = {
  checkId: "exposure.exposed-file:/x",
  host: "shop.acme.example",
  title: "A settings file can be downloaded by anyone",
  assessment: { score: 70, band: "likely", confidence: "medium", nonIntrusive: false, modelVersion: "exp-v1" },
  gates: [{ id: "authorization_current", pass: false, reason: "There's no current authorisation for this system under this engagement." }],
  applicableValidator: "info_disclosure_recheck",
  wouldSettle: ["data.sensitive-in-response"],
  budget: { maxRequests: 1 },
  destructiveRisk: "none",
  outcomeClasses: [],
  blockedBy: "authorization_current",
  recommendation: "blocked",
};
const PLAN = {
  id: "51000000-0000-4000-8000-000000000001",
  status: "planned",
  createdAt: "2026-12-10T12:00:00Z",
  statusChangedAt: null,
  refused: [],
  plan: {
    engagementId: ID,
    generatedAt: "2026-12-10T12:00:00Z",
    items: [{ ...PLAN_ITEM, checkId: "exposure.exposed-file:/y", title: "A backup can be downloaded by anyone", gates: [], blockedBy: null, recommendation: "validate" }, PLAN_ITEM],
    totals: { validate: 1, noValidationNeeded: 0, cannotValidate: 0, blocked: 1, maxRequests: 1 },
    omitted: 0,
    modelVersion: "exp-v1",
  },
};

function newEngagement(reference: string, profile: string): Engagement {
  return {
    id: ID,
    owner: OWNER,
    reference,
    customer_name: null,
    state: "booked",
    scan_profile: profile,
    window_start: null,
    window_end: null,
    expires_at: null,
    contract_signed_at: null,
    contract_signed_by_name: null,
    contract_signed_by_role: null,
    contract_document_ref: null,
    roe_signed_at: null,
    roe_signed_by_name: null,
    roe_signed_by_role: null,
    roe_document_ref: null,
    roe_document_sha256: null,
    created_at: new Date().toISOString(),
    closed_at: null,
    aborted_at: null,
    abort_reason: null,
  };
}

/** `testing`: books an engagement whose window is already open, with one system in scope. */
async function open(page: Page, opts: { failReloadAfterStop?: boolean; testing?: boolean } = {}) {
  let engagement: Engagement | null = null;
  let scope: { host: string; included: boolean; takenOut?: { at: string; reason: string | null } }[] = opts.testing ? [{ host: "portal.example.com", included: true }] : [];
  const findings: Record<string, unknown>[] = [];
  let scopeRequests: Record<string, unknown>[] = [];
  let contacts: Record<string, unknown>[] = [];
  let windows: Record<string, unknown>[] = [];

  const row = () => (engagement ? [{ ...engagement, owner_email: EMAIL }] : []);
  const view = () => ({
    engagement,
    scope: scope.map((h) => ({ ...h, targetUrls: [], authorization: null, consentWording: null, takenOut: h.takenOut ?? null })),
    contacts,
    testingWindows: windows,
    detailsVersion: 2,
  });

  await mockSupabase(page, {});
  const api = await mockApi(page, {
    "GET /api/admin/metrics": { json: METRICS },
    "GET /api/admin/engagements": () => ({ json: { customer: null, engagements: row(), totals: { settingUp: 3, testing: 2, endingSoon: 1, overdue: 0, reporting: 0 } } }),
    "GET /api/admin/engagement-progress": () => ({ json: { coverage: [], lists: ["web"], findings, activity: [], defence: { shared: 0, answered: 0, noticedPercent: null } } }),
    "POST /api/admin/engagement-progress": (call) => {
      const { action, reason, note } = call.body as { action: string; reason?: string; note?: string };
      if (action === "rule_out_finding") {
        Object.assign(findings[0], { status: "ruled_out", updated_at: "2", rule_out: { stage: "done", reason, note, at: "2026-12-10T12:00:00Z", mine: true, suggestedBy: null, by: EMAIL, agreedBy: null } });
        return { json: { ok: true, stage: "done" } };
      }
      const { items } = call.body as { items: Record<string, unknown>[] };
      findings.push(...items.map((i, n) => ({ ...i, id: `f${n}`, check_id: i.checkId, source: "import", area: null, cvss_vector: null, business_impact: "", attack_refs: [], status: "draft", withdrawn_reason: null, updated_at: "1" })));
      return { json: { added: items.length, alreadyListed: 0, notInScope: 0, leftOut: 0 } };
    },
    "GET /api/admin/engagement-checklist": { json: { tests: [] } },
    "POST /api/admin/engagement-screenshots": (call) => {
      const { caption } = call.body as { caption: string };
      findings[0].screenshots = [{ id: "s1", caption, sha256: "a".repeat(64), width: 2000, height: 1000, created_at: "2026-12-10T12:00:00Z", deleted_at: null }];
      return { status: 201, json: { id: "s1" } };
    },
    "GET /api/admin/engagement-tester-access": { json: { testers: [] } },
    "GET /api/admin/finding-library": { json: { entries: [{ id: "l1", title: "Weak lock-out", severity: "medium", area: null, cvss_vector: null, business_impact: "", remediation: "Lock it." }] } },
    // The engagement's Report panel (EngagementReportPanel): no report yet.
    "GET /api/admin/engagement-reports": { json: { report: null, items: [] } },
    // Its Re-check plan panel (RecheckPlanPanel): no plan yet.
    "GET /api/admin/exploit-simulations": { json: { simulation: null } },
    "POST /api/admin/exploit-simulations": { status: 201, json: { simulation: PLAN, withoutFindings: [], incomplete: false } },
    "POST /api/engagements": (call) => {
      const { reference, scanProfile } = call.body as { reference: string; scanProfile: string };
      engagement = newEngagement(reference, scanProfile);
      if (opts.testing) engagement.state = "in_window";
      return { status: 201, json: { engagement } };
    },
    [`GET /api/engagements/${ID}`]: () =>
      opts.failReloadAfterStop && engagement?.state === "aborted" ? { status: 500, json: { error: "Could not complete the engagement request" } } : { json: view() },
    [`PATCH /api/engagements/${ID}`]: (call) => {
      const body = call.body as Record<string, unknown>;
      const e = engagement as Engagement;
      if (body.to === "authorised" && !contacts.some((c) => c.kind === "emergency")) {
        return { status: 409, json: { error: "The engagement can't move to that state.", reason: "no_emergency_contact", state: e.state } };
      }
      if (body.to) e.state = body.to as string;
      if (body.windowStart) e.window_start = pg(body.windowStart);
      if (body.windowEnd) e.window_end = pg(body.windowEnd);
      if (body.expiresAt) e.expires_at = pg(body.expiresAt);
      if (body.customerName) e.customer_name = body.customerName;
      const roe = body.roe as Record<string, string> | undefined;
      if (roe) Object.assign(e, { roe_document_ref: roe.documentRef, roe_document_sha256: roe.documentSha256 ?? null, roe_signed_at: pg(roe.signedAt), roe_signed_by_name: roe.signedByName, roe_signed_by_role: roe.signedByRole });
      return { json: { engagement: e } };
    },
    // The customer's own sites with a current ownership proof (ScopePicker).
    [`GET /api/engagements/${ID}/scope`]: { json: { choices: [{ host: "portal.example.com", name: "Customer portal" }, { host: "shop.example.com", name: null }] } },
    [`POST /api/engagements/${ID}/scope`]: (call) => {
      const body = call.body as { add?: { host: string; included: boolean }[]; remove?: string[] };
      const removed = (body.remove ?? []).filter((h) => scope.some((s) => s.host === h));
      scope = scope.filter((s) => !removed.includes(s.host));
      const added = (body.add ?? []).filter((a) => !a.host.startsWith("unverified."));
      const refused = (body.add ?? []).filter((a) => a.host.startsWith("unverified.")).map((a) => ({ host: a.host, reason: "domain_not_verified" }));
      scope = [...scope, ...added];
      return { json: { added, removed, refused } };
    },
    [`POST /api/engagements/${ID}/take-out`]: (call) => {
      const body = call.body as { host: string; reason?: string };
      scope = scope.map((h) => (h.host === body.host ? { host: h.host, included: false, takenOut: { at: "2026-12-10T12:00:00Z", reason: body.reason ?? null } } : h));
      return { json: { takenOut: body.host, authorisationsRevoked: 1, signInsErased: 0 } };
    },
    [`GET /api/engagements/${ID}/scope-requests`]: () => ({ json: { canAsk: true, choices: [{ host: "new.example.com", name: "New shop" }], requests: scopeRequests, versions: [] } }),
    [`POST /api/engagements/${ID}/scope-requests`]: (call) => {
      const body = call.body as { action: string; host?: string; reason?: string };
      if (body.action === "ask") {
        // The next look is by a second admin, after the customer has signed.
        scopeRequests = [{ id: "r1", host: body.host, putBack: false, reason: body.reason, status: "signed", askedByCustomer: false, askedAt: "2026-12-10T12:00:00Z", wording: `I own ${body.host}, or its owner has authorised me to commission this test. I give Hebrides Cyber permission to send real test traffic to it.`, signedAt: "2026-12-10T13:00:00Z", decidedAt: null, note: null, asker: "ada@example.test", approver: null, canApprove: true }];
      } else {
        scopeRequests = scopeRequests.map((r) => ({ ...r, status: "approved", canApprove: false, decidedAt: "2026-12-10T14:00:00Z", approver: "sam@example.test" }));
        scope = [...scope, { host: "new.example.com", included: true }];
      }
      return { json: { ok: true } };
    },
    [`PUT /api/engagements/${ID}/contacts`]: (call) => {
      contacts = (call.body as { contacts: Record<string, unknown>[] }).contacts.map((c, i) => ({ id: `c${i}`, role: null, email: null, phone: null, ...c }));
      return { json: { contacts } };
    },
    [`PUT /api/engagements/${ID}/windows`]: (call) => {
      windows = (call.body as { windows: { startsAt: string; endsAt: string }[] }).windows.map((w, i) => ({ id: `w${i}`, starts_at: pg(w.startsAt), ends_at: pg(w.endsAt) }));
      return { json: { windows } };
    },
    [`POST /api/engagements/${ID}/abort`]: (call) => {
      const e = engagement as Engagement;
      e.state = "aborted";
      e.aborted_at = new Date().toISOString();
      e.abort_reason = (call.body as { reason?: string }).reason ?? null;
      return { json: { state: "aborted", authorisationsRevoked: 0, simulationsWithdrawn: 0 } };
    },
  });
  // The customer lookup: the account for its email or id, refused in words for anything else.
  await page.route((url) => url.pathname === "/api/admin/engagements" && url.searchParams.has("customer"), async (route) => {
    const asked = new URL(route.request().url()).searchParams.get("customer");
    api.calls.push({ method: "GET", path: "/api/admin/engagements", query: asked === null ? {} : { customer: asked }, body: { customer: asked }, authorization: route.request().headers()["authorization"] });
    if (asked === SLOW_EMAIL) {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      return route.fulfill({ json: { customer: { id: SLOW_OWNER, email: SLOW_EMAIL }, engagements: [] } }).catch(() => undefined);
    }
    return asked === EMAIL || asked === OWNER ? route.fulfill({ json: { customer: { id: OWNER, email: EMAIL }, engagements: row() } }) : route.fulfill({ status: 404, json: { error: `No account uses ${asked}.` } });
  });

  await page.goto("/admin");
  await page.getByRole("button", { name: "Engagements", exact: true }).click();
  await expect(page.getByText("No engagements yet")).toBeVisible();
  return api;
}

async function bookFor(page: Page) {
  await page.getByLabel("Customer email or user id").fill(EMAIL);
  await page.getByRole("button", { name: "Find customer" }).click();
  await page.getByLabel("Reference", { exact: true }).fill("ENG-2026-001");
  await page.getByRole("button", { name: "Book engagement" }).click();
  await expect(page.getByRole("heading", { name: "Engagement ENG-2026-001" })).toBeVisible();
}

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("an analyst books an engagement, sets its scope, sees why authorising was refused, and stops it", async ({ page }) => {
  const api = await open(page);

  // An unknown email is refused in words, and nothing is booked.
  await page.getByLabel("Customer email or user id").fill("nobody@acme.example");
  await page.getByRole("button", { name: "Find customer" }).click();
  await expect(page.getByText("No account uses nobody@acme.example.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Book engagement" })).toHaveCount(0);

  // Create, under the account the email resolved to.
  await bookFor(page);
  await expect(page.getByText("Engagement booked.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "ENG-2026-001", exact: true })).toBeVisible();
  const [created] = api.to("POST", "/api/engagements");
  expect(created.authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
  expect(created.body).toEqual({ owner: OWNER, reference: "ENG-2026-001", scanProfile: "exposure" });

  // Scope: one host added, one refused per host with the reason, then one removed.
  await page.getByLabel("Hosts to add (one per line)").fill("shop.example.com\nwww.example.com\nunverified.example.com");
  await page.getByRole("button", { name: "Add hosts" }).click();
  await expect(page.getByText("Added shop.example.com, www.example.com. Refused unverified.example.com: the customer hasn't verified this domain")).toBeVisible();
  await page.getByRole("button", { name: "Remove www.example.com" }).click();
  await expect(page.getByText("Removed www.example.com.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove shop.example.com" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove www.example.com" })).toHaveCount(0);
  expect(api.to("POST", `/api/engagements/${ID}/scope`).map((c) => c.body)).toEqual([
    { add: [{ host: "shop.example.com", included: true }, { host: "www.example.com", included: true }, { host: "unverified.example.com", included: true }] },
    { remove: ["www.example.com"] },
  ]);

  // Or picked from the sites the customer has proved are theirs, less the ones already listed.
  const proved = page.getByRole("group", { name: "Sites the customer has proved are theirs" });
  await expect(proved.getByRole("checkbox")).toHaveCount(1);
  await proved.getByRole("checkbox", { name: "portal.example.com" }).check();
  await proved.getByRole("button", { name: "Add 1 selected" }).click();
  await expect(page.getByRole("button", { name: "Remove portal.example.com" })).toBeVisible();
  await expect(page.getByText("The customer hasn't proved it owns any other site on its asset list.")).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/scope`).at(-1)?.body).toEqual({ add: [{ host: "portal.example.com", included: true }] });

  // State: booked → scoped succeeds; scoped → authorised is refused, with the reason shown.
  await page.getByRole("button", { name: "Move to Scope agreed" }).click();
  await expect(page.getByText("Moved to Scope agreed.")).toBeVisible();
  await page.getByRole("button", { name: "Move to Authorised" }).click();
  await expect(page.getByText("Add at least one emergency stop contact first.")).toBeVisible();
  await expect(page.getByText(/^Scope agreed\. /)).toBeVisible();
  expect(api.to("PATCH", `/api/engagements/${ID}`).map((c) => c.body)).toEqual([{ to: "scoped" }, { to: "authorised", version: 2 }]);

  // Stop: asks once, sends the reason, and the engagement then shows stopped.
  await page.getByRole("button", { name: "Stop engagement" }).click();
  await page.getByLabel("Reason (optional)").fill("customer asked us to stop");
  await page.getByRole("button", { name: "Yes, stop this engagement" }).click();
  await expect(page.getByText(/^Engagement stopped\. 0 authorisations were withdrawn\./)).toBeVisible();
  await expect(page.getByText(/: customer asked us to stop$/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop engagement" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add hosts" })).toHaveCount(0);
  const [abort] = api.to("POST", `/api/engagements/${ID}/abort`);
  expect(abort.authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
  expect(abort.body).toEqual({ reason: "customer asked us to stop" });
});

test("the open engagements are counted above the list", async ({ page }) => {
  await open(page);
  await expect(page.getByText("Being set up")).toBeVisible();
  await expect(page.getByText("1 ending within 7 days")).toBeVisible();
  if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/totals.png` });
});

test("a re-check plan shows what is worth confirming and what is in the way, on a phone too", async ({ page }) => {
  const api = await open(page);
  await bookFor(page);
  const plan = page.getByRole("button", { name: "Plan re-checks" });
  await expect(plan).toBeDisabled();
  await page.getByRole("button", { name: "Move to Scope agreed" }).click();
  await plan.click();
  await expect(page.getByRole("heading", { name: "Worth re-checking (1)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Blocked for now (1)" })).toBeVisible();
  await expect(page.getByText("There's no current authorisation for this system under this engagement.")).toBeVisible();
  expect(api.to("POST", "/api/admin/exploit-simulations").map((call) => call.body)).toEqual([{ engagementId: ID }]);
  const panel = page.getByRole("heading", { name: "Re-check plan" }).locator("xpath=ancestor::section[1]");
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/plan-desk.png` });
  await page.setViewportSize({ width: 375, height: 812 });
  // The whole page, not only this panel: a wide box in any form makes all of it scroll sideways.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
});

test("another tool's results are previewed in the browser, and only the ticked ones are sent", async ({ page }) => {
  const api = await open(page, { testing: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Bring in another tool's results" }).click();
  await page.getByLabel(/Results file/).setInputFiles({ name: "scan.nessus", mimeType: "text/xml", buffer: Buffer.from(NESSUS) });
  await expect(page.getByRole("checkbox", { name: /TLS Version 1.0/ })).toBeChecked();
  await expect(page.getByText(/other\.example\.net \(1\)/)).toBeVisible();
  const panel = page.getByRole("heading", { name: "Findings", exact: true }).locator("xpath=ancestor::section[1]");
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/import-desk.png` });
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/import-phone.png` });
  await page.setViewportSize(desktop);
  await page.getByRole("button", { name: "Add 1 as a draft" }).click();
  await expect(page.getByText("1 finding brought in as drafts.")).toBeVisible();
  await expect(page.getByText(/· from Nessus/)).toBeVisible();
  const [sent] = api.to("POST", "/api/admin/engagement-progress").map((call) => call.body as { items: { evidence: string }[] });
  expect(sent.items).toHaveLength(1);
  expect(JSON.stringify(sent)).not.toMatch(/Winter2026|other\.example\.net/);

  await page.getByText(/TLS Version 1.0/).click();
  await page.getByRole("button", { name: "Save wording to the library" }).click();
  await expect(page.getByRole("button", { name: "Save to the library" })).toBeDisabled();
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/library-desk.png` });
});

test("a scanner's false alarm is ruled out with a reason, on a phone too", async ({ page }) => {
  const api = await open(page, { testing: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Bring in another tool's results" }).click();
  await page.getByLabel(/Results file/).setInputFiles({ name: "scan.nessus", mimeType: "text/xml", buffer: Buffer.from(NESSUS) });
  await page.getByRole("button", { name: "Add 1 as a draft" }).click();
  await page.getByText(/TLS Version 1.0/).click();
  await page.getByText("Rule out instead of confirming").click();
  await page.getByLabel("Reason", { exact: true }).selectOption("false_alarm");
  await page.getByLabel(/How it was checked/).fill("Tried it by hand; the old version is refused.");
  const panel = page.getByRole("heading", { name: "Findings", exact: true }).locator("xpath=ancestor::section[1]");
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/ruleout-phone.png` });
  await page.setViewportSize(desktop);
  await page.getByRole("button", { name: "Rule out", exact: true }).click();
  await expect(page.getByText("Ruled out.", { exact: true })).toBeVisible();
  expect(api.to("POST", "/api/admin/engagement-progress").at(-1)!.body).toMatchObject({ action: "rule_out_finding", reason: "false_alarm", seen: "1" });
  await page.getByText(/TLS Version 1.0/).click();
  await expect(page.getByText("Ruled out: False alarm")).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm and show the customer" })).toHaveCount(0);
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/ruleout-done.png` });
});

test("one system can be taken out of a running test, on a phone too", async ({ page }) => {
  const api = await open(page, { testing: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Take portal.example.com out of the test" }).click();
  const panel = page.getByRole("heading", { name: "Scope", exact: true }).locator("xpath=ancestor::section[1]");
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/takeout-desk.png` });
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/takeout-phone.png` });
  await page.setViewportSize(desktop);
  await page.getByLabel("Reason (optional)").fill("The customer rang");
  await page.getByRole("button", { name: "Yes, take it out" }).click();
  await expect(panel.getByText(/^Taken out .*: The customer rang$/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Take portal.example.com out of the test" })).toHaveCount(0);
  expect(api.to("POST", `/api/engagements/${ID}/take-out`).map((c) => c.body)).toEqual([{ host: "portal.example.com", reason: "The customer rang" }]);
});

test("a system joins a running test only after someone approves what the customer signed, on a phone too", async ({ page }) => {
  const api = await open(page, { testing: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Add a system" }).click();
  await page.getByLabel("System", { exact: true }).fill("new.example.com");
  await page.getByLabel("Why add it?").fill("It was left off the list");
  await page.getByRole("button", { name: "Ask for it to be added" }).click();
  await page.getByRole("button", { name: "Approve new.example.com" }).click();
  const panel = page.getByRole("heading", { name: "Scope", exact: true }).locator("xpath=ancestor::section[1]");
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/add-admin-desk.png` });
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/add-admin-phone.png` });
  await page.setViewportSize(desktop);
  await expect(page.getByRole("button", { name: "Take new.example.com out of the test" })).toHaveCount(0);
  await page.getByRole("button", { name: "Yes, add it to the test" }).click();
  await expect(page.getByRole("button", { name: "Take new.example.com out of the test" })).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/scope-requests`).map((c) => c.body)).toEqual([{ action: "ask", host: "new.example.com", reason: "It was left off the list" }, { action: "approve", requestId: "r1" }]);
});

test("a screenshot is redrawn in the browser, checked by a person, and opens again", async ({ page }) => {
  const api = await open(page, { testing: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Bring in another tool's results" }).click();
  await page.getByLabel(/Results file/).setInputFiles({ name: "scan.nessus", mimeType: "text/xml", buffer: Buffer.from(NESSUS) });
  await page.getByRole("button", { name: "Add 1 as a draft" }).click();
  await page.getByText(/TLS Version 1.0/).click();

  // A real PNG, wider than we keep, with something hidden in it.
  const png = await page.evaluate(() => {
    const canvas = Object.assign(document.createElement("canvas"), { width: 2400, height: 1200 });
    const draw = canvas.getContext("2d")!;
    draw.fillStyle = "#0b3d5b";
    draw.fillRect(200, 200, 2000, 800);
    // Fine detail, so the JPEG holds every kind of byte a real one does.
    const noise = draw.createImageData(400, 400);
    for (let i = 0; i < noise.data.length; i++) noise.data[i] = i % 4 === 3 ? 255 : (i * 7919) % 251;
    draw.putImageData(noise, 300, 300);
    return canvas.toDataURL("image/png").split(",")[1];
  });
  await page.getByLabel("Add a screenshot").setInputFiles({ name: "order.png", mimeType: "image/png", buffer: Buffer.concat([Buffer.from(png, "base64"), Buffer.from("hidden-after-the-end")]) });
  const preview = page.getByRole("img", { name: "The screenshot you chose" });
  await expect(preview).toBeVisible();
  const add = page.getByRole("button", { name: "Add screenshot" });
  await page.getByLabel("What it shows").fill("The order page");
  await expect(add).toBeDisabled();
  await page.getByRole("checkbox", { name: /no password, key or person's details/ }).check();
  const panel = page.getByRole("heading", { name: "Findings", exact: true }).locator("xpath=ancestor::section[1]");
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/shot-desk.png` });
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  const rightEdge = (label: string) => panel.getByLabel(label, { exact: true }).evaluate((el) => el.getBoundingClientRect().right);
  expect(await rightEdge("Test area")).toBeLessThanOrEqual(await rightEdge("Title"));
  if (process.env.SHOT_DIR) await panel.screenshot({ path: `${process.env.SHOT_DIR}/shot-phone.png` });
  await page.setViewportSize(desktop);
  await add.click();
  await expect(page.getByText("Screenshot added.")).toBeVisible();

  // What was sent is what the server takes: a plain JPEG, no wider than 2,000.
  const [sent] = api.to("POST", "/api/admin/engagement-screenshots").map((call) => call.body as { dataUrl: string });
  const bytes = Buffer.from(sent.dataUrl.split(",")[1], "base64");
  expect(readJpeg(bytes)).toMatchObject({ ok: true, picture: { width: 2000, height: 1000 } });
  expect(bytes.includes("hidden-after-the-end")).toBe(false);

  await page.route((url) => url.pathname === "/api/admin/engagement-screenshots" && url.searchParams.get("screenshot") === "s1", (route) => route.fulfill({ contentType: "image/jpeg", body: bytes }));
  await page.getByRole("button", { name: "Show screenshot: The order page" }).click();
  const shown = page.getByRole("img", { name: "The order page" });
  await expect.poll(() => shown.evaluate((el: HTMLImageElement) => el.naturalWidth)).toBe(2000);
});

test("an active-testing engagement says our scans are passive, before and after booking", async ({ page }) => {
  await open(page);
  const warning = page.getByText("Active testing is switched off for the whole platform");
  await page.getByLabel("Customer email or user id").fill(EMAIL);
  await page.getByRole("button", { name: "Find customer" }).click();
  await page.getByLabel("Reference", { exact: true }).fill("ENG-2026-001");
  await expect(warning).toHaveCount(0);
  await page.getByLabel("Testing profile").selectOption("offensive");
  await expect(warning).toHaveCount(1);
  await page.getByRole("button", { name: "Book engagement" }).click();
  await expect(page.getByRole("heading", { name: "Engagement ENG-2026-001" })).toBeVisible();
  await expect(warning.last()).toBeVisible();
});

test("cancelling the stop sends nothing", async ({ page }) => {
  const api = await open(page);
  await bookFor(page);
  await page.getByRole("button", { name: "Stop engagement" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Stop engagement" })).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/abort`)).toHaveLength(0);
});

test("a failed lookup clears the last search's rows rather than leaving them under the error", async ({ page }) => {
  await open(page);
  await bookFor(page);
  await expect(page.getByRole("cell", { name: "ENG-2026-001", exact: true })).toBeVisible();
  await page.getByLabel("Customer email or user id").fill("nobody@acme.example");
  await page.getByRole("button", { name: "Find customer" }).click();
  await expect(page.getByText("No account uses nobody@acme.example.")).toBeVisible();
  await expect(page.getByRole("cell", { name: "ENG-2026-001", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Book engagement" })).toHaveCount(0);
});

test("a slow lookup answering after a newer one never replaces the customer being booked for", async ({ page }) => {
  await open(page);
  const lookup = page.getByLabel("Customer email or user id");
  await lookup.fill(SLOW_EMAIL);
  await page.getByRole("button", { name: "Find customer" }).click();
  await lookup.fill(EMAIL);
  await page.getByRole("button", { name: "Find customer" }).click();
  await expect(page.getByText(`Book a new engagement for ${EMAIL}`)).toBeVisible();
  // The slow answer lands about 1.5 s later and must be ignored.
  await page.waitForTimeout(2_000);
  await expect(page.getByText(`Book a new engagement for ${EMAIL}`)).toBeVisible();
  await expect(page.getByText(SLOW_EMAIL)).toHaveCount(0);
});

test("a stop that went through is reported as done even when the reload after it fails", async ({ page }) => {
  const api = await open(page, { failReloadAfterStop: true });
  await bookFor(page);
  await page.getByRole("button", { name: "Stop engagement" }).click();
  await page.getByRole("button", { name: "Yes, stop this engagement" }).click();
  await expect(page.getByText(/^Engagement stopped\. .*The page couldn't reload the engagement/)).toBeVisible();
  await expect(page.getByText("Could not complete the engagement request")).toHaveCount(0);
  expect(api.to("POST", `/api/engagements/${ID}/abort`)).toHaveLength(1);
});

test("contacts, testing windows, the window, expiry and the signed rules of engagement are sent as the routes expect", async ({ page }) => {
  const api = await open(page);
  await bookFor(page);

  await page.getByLabel("Window opens").fill("2026-12-01T09:00");
  await page.getByLabel("Window closes").fill("2026-12-05T17:00");
  await page.getByLabel("Expires").fill("2026-12-06T00:00");
  const saveDates = page.getByRole("button", { name: "Save window and expiry" });
  await saveDates.click();
  await expect(page.getByText("Window and expiry saved.")).toBeVisible();
  // Reloaded in the database's own format ("+00:00"), the dates still count as unchanged.
  await expect(saveDates).toBeDisabled();

  // An emptied date is flagged, never sent, and can be put back.
  await page.getByLabel("Expires").fill("");
  await expect(page.getByText("Expires: once set, a date can be changed but not removed.")).toBeVisible();
  await expect(saveDates).toBeDisabled();
  await page.getByRole("button", { name: "Put it back" }).click();
  await expect(page.getByText("once set, a date can be changed but not removed")).toHaveCount(0);

  await page.getByRole("button", { name: "Add contact" }).click();
  await page.getByLabel("Contact 1 name").fill("On-call engineer");
  await page.getByLabel("Contact 1 phone").fill("+44 1851 000000");
  await expect(page.getByText(/^Unsaved changes in Contacts\. Moving on checks only what is saved/)).toBeVisible();
  await page.getByRole("button", { name: "Save contacts" }).click();
  await expect(page.getByText("Contacts saved.")).toBeVisible();
  await expect(page.getByText(/^Unsaved changes in/)).toHaveCount(0);

  await page.getByRole("button", { name: "Add testing window" }).click();
  await page.getByLabel("Testing window 1 starts").fill("2026-12-01T09:00");
  await page.getByLabel("Testing window 1 ends").fill("2026-12-01T17:00");
  await page.getByRole("button", { name: "Save testing windows" }).click();
  await expect(page.getByText("Testing windows saved.")).toBeVisible();

  const save = page.getByRole("button", { name: "Save rules of engagement" });
  await page.getByLabel("Document reference and version").fill("ROE ENG-2026-001 v1");
  await page.getByLabel("Rules signed", { exact: true }).fill("2026-11-20T10:00");
  await page.getByLabel("Rules signed by").fill("A Person");
  await page.getByLabel("Rules signer's role").fill("Director");
  await page.getByLabel("SHA-256 of the signed file (optional)").fill("not-a-hash");
  await expect(page.getByText("A SHA-256 is 64 hexadecimal characters.")).toBeVisible();
  await expect(save).toBeDisabled();
  await page.getByLabel("SHA-256 of the signed file (optional)").fill("A".repeat(64));
  await save.click();
  await expect(page.getByText("Rules of engagement recorded.")).toBeVisible();

  // Changing only the organisation name sends only that, not the stored dates again.
  await page.getByLabel("Organisation name", { exact: true }).fill("Acme Ltd");
  await saveDates.click();
  await expect(page.getByText("Window and expiry saved.")).toBeVisible();

  expect(api.to("PATCH", `/api/engagements/${ID}`).map((c) => c.body)).toEqual([
    { windowStart: "2026-12-01T09:00:00.000Z", windowEnd: "2026-12-05T17:00:00.000Z", expiresAt: "2026-12-06T00:00:00.000Z" },
    { roe: { documentRef: "ROE ENG-2026-001 v1", signedAt: "2026-11-20T10:00:00.000Z", signedByName: "A Person", signedByRole: "Director", documentSha256: "a".repeat(64) } },
    { customerName: "Acme Ltd" },
  ]);
  expect(api.to("PUT", `/api/engagements/${ID}/contacts`)[0].body).toEqual({ contacts: [{ kind: "emergency", name: "On-call engineer", phone: "+44 1851 000000" }] });
  expect(api.to("PUT", `/api/engagements/${ID}/windows`)[0].body).toEqual({ windows: [{ startsAt: "2026-12-01T09:00:00.000Z", endsAt: "2026-12-01T17:00:00.000Z" }] });
});

test("the overview shows phone use as weekly totals, and fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await open(page);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  const text = page.getByText("3 of 12 people used it on a phone (30% of those we could tell). 1 has phone alerts on.");
  await text.scrollIntoViewIfNeeded();
  await expect(text).toBeVisible();
  await expect(page.getByText("Not known", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/admin-phone-use.png` });
});
