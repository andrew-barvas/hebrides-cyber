import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// When an API key stops working (ApiKeys.tsx): chosen for a new key, shown on each, changed on one.

const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
const key = (id: string, name: string, expires_at: string | null) => ({ id, name, key_prefix: "hc_live_abcdefgh", last_used_at: null, revoked_at: null, created_at: "2026-09-01T00:00:00Z", allowed_cidrs: [], last_blocked_ip: null, last_blocked_at: null, scopes: ["scans:read", "scans:write"], expires_at });

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`API keys show and change when they end at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
      const api = await mockApi(page, {
        "GET /api/keys": { json: { keys: [key("k1", "GitHub Actions", inDays(5)), key("k2", "Reports for the finance team in the Edinburgh office", null), key("k3", "Old build", inDays(-5))] } },
        "PATCH /api/keys": { json: { id: "k1", expires_at: inDays(180) } },
      });
      await page.goto("/dashboard/integrations");
      const section = page.locator("section").filter({ has: page.getByRole("heading", { name: "// api keys" }) }).last();
      await expect(section.getByLabel("Stops working after")).toHaveValue("365");
      await expect(section.getByText(/^Stopped working on /)).toBeVisible();

      const item = section.locator("li").filter({ hasText: "GitHub Actions" });
      await item.getByRole("button", { name: "End date" }).click();
      await item.getByLabel("Stops working, counted from today").selectOption({ label: "180 days" });
      if (width === 360) expect(await phoneProblems(page, "li:has(select)")).toEqual([]);
      await item.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/key-ends-${width}-${theme}.png` });
      await item.getByRole("button", { name: "Save end date" }).click();
      await expect.poll(() => api.to("PATCH", "/api/keys").map((c) => c.body)).toEqual([{ id: "k1", expires_in_days: 180 }]);
    });
  }
}
