import { expect, test } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Seeing that paging has stopped working, and putting it right without disconnecting.
const connection = { provider: "pagerduty", region: null, created_at: "2026-12-01T00:00:00Z", last_error: "PagerDuty returned 400", failing_since: "2026-12-31T10:00:00Z" };

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`a paging key that stopped working can be changed at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
    await signIn(context);
    const connections: Array<Record<string, unknown>> = [connection];
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro", status: "active" }], scans: [], ticket_integrations: connections });
    const sent: unknown[] = [];
    await mockApi(page, {
      "POST /api/account/oncall-integration": (call) => (sent.push(call.body), { json: { ok: true } }),
      "PATCH /api/account/oncall-integration": (call) => (sent.push(call.body), { json: { ok: true, closed: true } }),
    });
    await page.goto("/dashboard/integrations");
    const card = page.locator("details").filter({ hasText: "On-call alerting" });
    await expect(card.getByText(/Last problem: PagerDuty returned 400/)).toBeVisible();
    await card.getByRole("button", { name: "Change key" }).click();
    await card.getByLabel("PagerDuty integration key (Events API v2)").fill("example-key");
    await card.scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/oncall-${width}-${theme}.png` });
    await card.getByRole("button", { name: "Check and save" }).click();
    await expect(card.getByText(/PagerDuty is connected/)).toBeVisible();
    await card.getByRole("button", { name: "Send a test" }).click();
    await expect(card.getByText(/accepted a test page and closed it again/)).toBeVisible();
    expect(sent).toEqual([{ provider: "pagerduty", routingKey: "example-key" }, { provider: "pagerduty", test: true }]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
}
