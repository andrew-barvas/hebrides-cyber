import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// Replacing a webhook's signing secret (Webhooks.tsx): made, tested, then switched to.

const hook = (id: string, url: string, next_secret_at: string | null) => ({ id, name: null, url, kind: null, events: ["scan.completed"], failure_count: 0, last_success_at: "2026-12-10T00:00:00Z", last_failure_at: null, last_error: null, disabled_at: null, created_at: "2026-12-01T00:00:00Z", next_secret_at });
const WAITING = "11111111-1111-4111-8111-111111111111";
const PLAIN = "22222222-2222-4222-8222-222222222222";

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`a webhook's secret is replaced at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
      const api = await mockApi(page, {
        "GET /api/webhooks": { json: { webhooks: [hook(WAITING, "https://events.security-operations.example-holdings-group.co.uk/hebrides", "2026-12-30T00:00:00Z"), hook(PLAIN, "https://hooks.example.com/b", null)] } },
        "POST /api/webhooks/test": { json: { ok: true, turned_on: false } },
        "POST /api/webhooks/secret": { json: { secret: "whsec_made-up-for-this-test" } },
      });
      await page.goto("/dashboard/integrations");
      const item = page.locator("li").filter({ hasText: "security-operations" });
      await item.getByRole("button", { name: "Send test with the new secret" }).click();
      await expect(item.getByText("Test sent, signed with the new secret, and your endpoint accepted it.")).toBeVisible();
      if (width === 360) expect(await phoneProblems(page, "li:has(.space-y-2 button)")).toEqual([]);
      await item.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/new-secret-${width}-${theme}.png` });

      await page.locator("li").filter({ hasText: "hooks.example.com/b" }).getByRole("button", { name: "New secret" }).click();
      await expect(page.getByText("whsec_made-up-for-this-test")).toBeVisible();
      expect(api.to("POST", "/api/webhooks/secret").map((c) => c.body)).toEqual([{ id: PLAIN, step: "prepare" }]);
    });
  }
}
