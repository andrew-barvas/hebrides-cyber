import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

for (const width of [1280, 360]) {
  test(`notices: the menu's count, reading one, and marking the rest, at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 800 });
    await signIn(context);
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: [], scan_results: [] });
    const notices = [
      { id: "1", kind: "site-down", title: "shop.example.co.uk is down", path: "/dashboard/integrations", created_at: "2026-12-24T09:00:00Z", read: false, account: null },
      { id: "2", kind: "billing", title: "Your payment didn't go through", path: "/account", created_at: "2026-12-23T09:00:00Z", read: false, account: null },
    ];
    const sent: unknown[] = [];
    await page.route("**/api/notices*", async (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as { ids?: string[] };
        sent.push(body);
        notices.forEach((n) => (n.read = n.read || !body.ids || body.ids.includes(n.id)));
        return route.fulfill({ json: { ok: true } });
      }
      const unread = notices.filter((n) => !n.read).length;
      return route.fulfill({ json: route.request().url().includes("count=1") ? { unread } : { notices, unread, more: false, as_of: "2026-12-24T10:00:00Z" } });
    });
    await page.route("**/api/engagements", (route) => route.fulfill({ json: { engagements: [] } }));

    await page.goto("/dashboard/notices");
    const menu = (name: string) => page.getByRole("link", { name, exact: true }).filter({ visible: true });
    await expect(menu("Notices 2 unread")).toBeVisible();
    await page.getByRole("button", { name: "Mark as read: shop.example.co.uk is down" }).click();
    await expect(menu("Notices 1 unread")).toBeVisible();
    await page.getByRole("button", { name: "Mark all 1 as read" }).click();
    await expect(menu("Notices")).toBeVisible();
    expect(sent).toEqual([{ ids: ["1"] }, { upTo: "2026-12-24T10:00:00Z" }]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    await page.getByRole("link", { name: "shop.example.co.uk is down" }).click();
    await expect(page).toHaveURL(/\/dashboard\/integrations$/);
  });
}
