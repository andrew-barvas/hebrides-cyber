import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

for (const width of [1280, 360]) {
  test(`the alerts page shows what is on and leads to the switches at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 800 });
    await signIn(context);
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: [], scan_results: [] });
    await mockApi(page, {
      "GET /api/engagements": { json: { engagements: [] } },
      "GET /api/account/notification-prefs": { json: { notify_email: true, notify_weekly_fix: false, notify_score_threshold: null, notify_severity_min: null, alerts_off: [] } },
    });
    await page.goto("/dashboard/alerts");
    await expect(page.getByRole("heading", { level: 1, name: "Alerts" })).toBeVisible();
    await expect(page.getByRole("listitem").filter({ hasText: "One thing to fix" }).getByText("Off", { exact: true })).toBeVisible();
    await expect(page.getByRole("listitem").filter({ hasText: "Scan failed" }).getByText("On", { exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    await page.getByRole("link", { name: "Change: One thing to fix" }).click();
    await expect(page).toHaveURL(/\/dashboard\/integrations#alerts$/);
  });
}
