import { test, expect, type Page } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Taking a Teams channel away, and turning a switched-off webhook back on.
const TEAMS = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
const hook = (id: string, name: string, over = {}) => ({ id, name, kind: "teams", url: "https://env1.aa.environment.api.powerplatform.com/…", events: ["scan.completed"], failure_count: 0, last_success_at: null, last_failure_at: null, last_error: null, disabled_at: null, created_at: "2026-12-01T00:00:00Z", ...over });
const off = { failure_count: 20, last_failure_at: "2026-12-27T00:00:00Z", disabled_at: "2026-12-27T00:00:00Z", last_error: "HTTP 400" };
const overflow = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`channels can be tested, turned back on and removed at ${width}px`, async ({ page, context }) => {
    await signIn(context);
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro", status: "active", ms_teams_webhook_url: TEAMS }], scans: [] });
    let hooks = [hook("a", "General Team", off), hook("b", "Web Dev Channel", off)];
    const cleared: unknown[] = [];
    await mockApi(page, {
      "GET /api/webhooks": () => ({ json: { webhooks: hooks } }),
      "DELETE /api/webhooks": (call) => {
        hooks = hooks.filter((h) => h.id !== call.query.id);
        return { json: { ok: true } };
      },
      "POST /api/webhooks/test": () => {
        hooks = hooks.map((h) => (h.id === "b" ? hook("b", "Web Dev Channel", { last_success_at: "2026-12-28T00:00:00Z" }) : h));
        return { json: { ok: true, turned_on: true } };
      },
      "GET /api/account/notification-webhooks": () => ({ json: { failures: [{ channel: "teams", last_failed_at: "2026-12-27T00:00:00Z" }], waiting: { slack: 0, teams: 2 } } }),
      "POST /api/account/notification-webhooks": (call) => {
        cleared.push(call.body);
        return { json: { ok: true } };
      },
    });
    await page.setViewportSize({ width, height: 800 });
    await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
    await page.goto("/dashboard/integrations");

    const row = (name: string) => page.getByRole("listitem").filter({ hasText: name });
    await expect(row("General Team").getByText("Last problem: HTTP 400")).toBeVisible();
    await row("General Team").getByRole("button", { name: "Remove" }).click();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/channels-${width}.png`, fullPage: true });
    await row("General Team").getByRole("button", { name: "Yes, remove" }).click();
    await expect(page.getByText("Removed General Team.")).toBeVisible();
    await expect(row("General Team")).toHaveCount(0);

    await row("Web Dev Channel").getByRole("button", { name: "Test and turn back on" }).click();
    await expect(row("Web Dev Channel").getByText(/it's back on\. Check that the message appears in the channel/)).toBeVisible();
    await expect(row("Web Dev Channel").getByRole("button", { name: "Send test" })).toBeVisible();

    await expect(page.getByText(/2 alerts are waiting/)).toBeVisible();
    const card = page.locator("form").filter({ has: page.getByLabel("Microsoft Teams webhook URL") });
    await card.getByRole("button", { name: "Remove" }).click();
    await card.getByRole("button", { name: "Yes, remove" }).click();
    await expect(page.getByText(/Removed — this channel won't receive alerts/)).toBeVisible();
    await expect(page.getByText(/2 alerts are waiting/)).toHaveCount(0);
    await expect(page.getByLabel("Microsoft Teams webhook URL")).toHaveValue("");
    expect(cleared).toEqual([{ msTeamsWebhookUrl: null }]);
    expect(await overflow(page)).toBeLessThanOrEqual(0);
  });
}
