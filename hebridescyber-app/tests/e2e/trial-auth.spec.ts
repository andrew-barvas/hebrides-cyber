import { test, expect } from "@playwright/test";
import { SCAN_ROWS } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// The free trial of Pro (CO-02): offered on /pricing, started from the Overview.

const LONG = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("someone without a plan starts a trial from the pricing page", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [], scans: SCAN_ROWS });
  const api = await mockApi(page, {
    "GET /api/account/trial": { json: { available: true, days: 14, sites: ["example.com", LONG] } },
    "POST /api/account/trial": { json: { endsOn: "2027-01-24", monitored: true } },
  });

  await page.goto("/pricing");
  await page.getByRole("button", { name: "Start a free trial" }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByText("Try Pro free for 14 days")).toBeVisible();
  await page.getByLabel("Website", { exact: true }).selectOption(LONG);

  // From here on the account has the trial's plan.
  await mockSupabase(page, { subscriptions: [{ plan: "pro", status: "active", source: "trial", plan_ends_on: "2027-01-24" }], scans: SCAN_ROWS });
  await page.getByRole("button", { name: "Start free trial" }).click();
  await expect(page.getByText("You're on a free trial of Pro")).toBeVisible();
  await expect(page.getByText(/24 January 2027/)).toBeVisible();
  expect(api.to("POST", "/api/account/trial")).toHaveLength(1);
});

test("the account page offers a plan, not billing, during a trial", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ plan: "pro", status: "active", source: "trial", plan_ends_on: "2027-01-24" }], scans: [] });
  await mockApi(page, {});
  await page.goto("/account");
  await expect(page.getByText("(free trial)")).toBeVisible();
  await expect(page.getByRole("link", { name: "Choose a plan" })).toHaveAttribute("href", "/pricing");
  await expect(page.getByRole("button", { name: "Manage billing" })).toHaveCount(0);
});
