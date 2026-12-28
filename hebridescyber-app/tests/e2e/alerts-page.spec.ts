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

for (const [width, colorScheme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`urgent alerts on devices: a test, and turning one off, at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.emulateMedia({ colorScheme });
    await page.addInitScript((theme) => localStorage.setItem("hc-theme", theme), colorScheme);
    await signIn(context);
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: [], scan_results: [] });
    let devices = [
      { id: "a", device: "Safari on iPhone", added: "2026-12-01T00:00:00Z", current: false },
      { id: "b", device: "Chrome on Android", added: "2026-12-02T00:00:00Z", current: false },
    ];
    await mockApi(page, {
      "GET /api/engagements": { json: { engagements: [] } },
      "GET /api/account/notification-prefs": { json: { notify_email: true, notify_weekly_fix: true, notify_score_threshold: null, notify_severity_min: null, alerts_off: [] } },
    });
    await page.route("**/api/account/push", async (route) => {
      const method = route.request().method();
      if (method === "DELETE") devices = devices.filter((d) => d.id !== route.request().postDataJSON().id);
      await route.fulfill({ json: method === "GET" ? { available: true, public_key: "x", devices } : { ok: true } });
    });
    await page.goto("/dashboard/alerts");
    await page.getByRole("button", { name: "Send a test to Safari on iPhone" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Test sent" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Turn on for this device" })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/push-${width}-${colorScheme}.png` });
    await page.getByRole("button", { name: "Turn off alerts on Chrome on Android" }).click();
    await expect(page.getByText("Chrome on Android")).toHaveCount(0);
  });
}
