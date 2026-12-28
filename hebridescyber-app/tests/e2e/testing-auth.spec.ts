import { test, expect, type Page } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";

// The Testing page (src/app/testing), signed in as a tester assigned to one
// engagement. The API is a small stateful mock. What the server allows is in
// src/__tests__/api/tester-access.test.ts.

test.use({ timezoneId: "UTC" });

const ID = "e1000000-0000-4000-8000-000000000001";
const HOST = "portal-with-a-long-name.customer-systems.example.com";
const ENGAGEMENT = { id: ID, reference: "ENG-2026-001", customer_name: "Acme Ltd", state: "in_window", scan_profile: "exposure", window_start: "2026-12-20T09:00:00Z", window_end: "2027-01-05T17:00:00Z", yourAccessEnds: "2027-01-04T23:59:59Z", mayOpenSecrets: false };

async function open(page: Page) {
  let stopped = false;
  const findings: Record<string, unknown>[] = [];
  await mockSupabase(page, {});
  const api = await mockApi(page, {
    "GET /api/testing": () => ({ json: { engagements: stopped ? [] : [ENGAGEMENT] } }),
    [`GET /api/testing/${ID}`]: { json: { engagement: ENGAGEMENT, scope: [{ host: HOST, included: true }, { host: "mail.example.com", included: false }], contacts: [{ kind: "emergency", name: "Night Desk", role: null, email: null, phone: "01851 000000" }], testingWindows: [], notNow: null } },
    "GET /api/admin/engagement-handling": { json: { secrets: [], ended: false, mayOpen: false } },
    "GET /api/admin/engagement-progress": () => ({ json: { coverage: [], lists: ["web"], findings, activity: [], defence: { shared: 0, answered: 0, noticedPercent: null } } }),
    "GET /api/admin/finding-library": { json: { entries: [] } },
    "POST /api/admin/engagement-progress": (call) => {
      const { finding } = call.body as { finding: Record<string, unknown> };
      findings.push({ ...finding, id: "f1", check_id: "manual:1", source: "manual", area: null, cvss_vector: null, business_impact: "", attack_refs: [], status: "draft", withdrawn_reason: null, updated_at: "1" });
      return { status: 201, json: { id: "f1" } };
    },
    [`POST /api/engagements/${ID}/abort`]: () => {
      stopped = true;
      return { json: { state: "aborted" } };
    },
  });
  await signIn(page.context());
  await page.goto("/testing");
  await page.getByRole("button", { name: "Open ENG-2026-001" }).click();
  await expect(page.getByText("mail.example.com")).toBeVisible();
  return api;
}

test("a tester sees the limits, drafts a finding, and can stop the test", async ({ page }) => {
  const api = await open(page);
  await page.getByRole("button", { name: "Add a finding by hand" }).click();
  await page.locator("#new-finding-host").selectOption(HOST);
  await page.locator("#new-finding-title").fill("Weak lock-out");
  await page.getByRole("button", { name: "Add as draft" }).click();
  await expect(page.getByText("Weak lock-out").first()).toBeVisible();
  await expect(page.getByRole("button", { name: /confirm/i })).toHaveCount(0);

  const desktop = page.viewportSize()!;
  if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/testing-desk.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 812 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/testing-phone.png`, fullPage: true });
  await page.setViewportSize(desktop);

  await page.getByRole("button", { name: "Stop testing" }).click();
  await page.getByLabel(/What happened/).fill("The site went down");
  await page.getByRole("button", { name: "Yes, stop testing" }).click();
  await expect(page.getByText(/has been stopped/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "No engagements to test" })).toBeVisible();
  expect(api.to("POST", `/api/engagements/${ID}/abort`).map((c) => c.body)).toEqual([{ reason: "The site went down" }]);
});

test("the page needs a sign-in, and stays out of search engines", async ({ page }) => {
  await page.goto("/testing");
  await expect(page).toHaveURL(/\/login/);
  const robots = await page.request.get("/robots.txt");
  expect(await robots.text()).toContain("Disallow: /testing");
});
