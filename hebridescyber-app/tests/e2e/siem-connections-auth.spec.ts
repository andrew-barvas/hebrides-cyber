import { expect, test } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Connecting a monitoring system, choosing what it gets, and seeing when it fails.
const failing = { id: "a", name: "Security operations centre", endpoint: "https://collector.security-operations.example-holdings-group.co.uk/services/collector/raw", format: "cef", event_types: ["scan.completed"], enabled: true, last_sent: "2026-12-29T09:00:00Z", last_error: "HTTP 503", failing_since: "2026-12-30T10:00:00Z", activity_from: "2026-12-01T00:00:00Z", waiting: 3 };

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`a monitoring system can be connected at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
    await signIn(context);
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency", status: "active" }], scans: [] });
    let list: object[] = [failing];
    const sent: unknown[] = [];
    await mockApi(page, {
      "GET /api/account/siem-integration": () => ({ json: { integrations: list } }),
      "PATCH /api/account/siem-integration": (call) => (sent.push(call.body), { json: { ok: true } }),
      "POST /api/account/siem-integration": (call) => {
        sent.push(call.body);
        list = [...list, { ...failing, id: "b", name: "Backup", last_error: null, failing_since: null, last_sent: null, waiting: 0 }];
        return { status: 201, json: { id: "b" } };
      },
    });
    await page.goto("/dashboard/integrations");
    await expect(page.getByText(/Last problem: HTTP 503/)).toBeVisible();
    await expect(page.getByText("3 scans and alerts are waiting to be sent. We keep each for 7 days.")).toBeVisible();
    await page.getByRole("button", { name: "Change address" }).click();
    await page.getByLabel("New authorization header").fill("Bearer new");
    await page.getByLabel("New address").scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/siem-change-${width}-${theme}.png` });
    await page.getByRole("button", { name: "Test and save" }).click();
    await expect(page.getByText("Security operations centre is changed. A test event reached it.")).toBeVisible();
    expect(sent.splice(0)).toEqual([{ id: "a", endpoint: failing.endpoint, authHeader: "Bearer new" }]);
    await page.getByRole("button", { name: "Add a connection" }).click();
    await page.getByLabel("Name", { exact: true }).fill("Backup");
    await page.getByLabel("Address", { exact: true }).fill("https://siem.example.com/in");
    await page.getByLabel("Authorization header (optional)").fill("Bearer example");
    const form = page.locator("form").filter({ has: page.getByLabel("Authorization header (optional)") });
    await form.getByLabel(/Your activity log/).check();
    await form.scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/siem-${width}-${theme}.png` });
    await page.getByRole("button", { name: "Test and connect" }).click();
    await expect(page.getByText("Backup is connected. A test event reached it.")).toBeVisible();
    expect(sent).toEqual([expect.objectContaining({ name: "Backup", authHeader: "Bearer example", activity: true })]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
}
