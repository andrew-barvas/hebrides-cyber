import { test, expect } from "@playwright/test";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// The free trial offer (CO-02) on a phone, with a long web address.
const LONG = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";

test("the trial offer fits a phone", async ({ page, context }) => {
  await signIn(context);
  await page.setViewportSize({ width: 360, height: 740 });
  await mockSupabase(page, { subscriptions: [], scans: [] });
  await mockApi(page, { "GET /api/account/trial": { json: { available: true, days: 14, sites: [LONG] } } });
  await page.goto("/dashboard");
  await expect(page.getByRole("button", { name: "Start free trial" })).toBeVisible();
  // By now the whole page has settled, the offer included.
  await expect(page.getByRole("heading", { name: "No completed scans yet" })).toBeVisible();
  expect(await phoneProblems(page, "main")).toEqual([]);
});
