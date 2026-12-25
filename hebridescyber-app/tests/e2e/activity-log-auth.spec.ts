import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// Account > Activity log, at a desktop and a phone width.

const EVENTS = [
  { id: "1", created_at: "2026-12-24T09:30:00Z", action: "team_member.role_changed", area: "team", what: "Team role changed", who: "owner@example.test", actor: null, actor_email: null, resource_type: "team", resource_id: null, metadata: { email: "a-person-with-a-rather-long-address@subsidiary.example.test", from: "member", new_role: "auditor" } },
  { id: "2", created_at: "2026-12-23T09:30:00Z", action: "scan.completed", area: "sites", what: "Scan finished", who: "Hebrides Cyber (automatic)", actor: null, actor_email: null, resource_type: "scan", resource_id: null, metadata: { target_url: "https://shop.example.com", score: 82 } },
];

for (const width of [1280, 375]) {
  test.describe(`at ${width}px`, () => {
    test.use({ viewport: { width, height: 900 } });

    test("the account page leads to a log of who changed what, which can be downloaded", async ({ page, context }) => {
      await signIn(context);
      await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
      await mockApi(page, {
        "GET /api/account/activity": { json: { events: EVENTS, next_cursor: null } },
        "GET /api/account/audit-export": { json: { events: EVENTS, next_cursor: null } },
        "GET /api/findings/accounts": { json: { accounts: [{ ownerId: "me", email: null, role: "owner", own: true }, { ownerId: "t1", email: "client@example.test", role: "auditor", own: false }, { ownerId: "t2", email: "other@example.test", role: "member", own: false }] } },
      });
      await page.goto("/account");
      await page.getByRole("link", { name: "Open the activity log" }).click();
      await expect(page.getByRole("heading", { level: 1, name: "Activity log" })).toBeVisible();
      await expect(page.getByText("Team role changed")).toBeVisible();
      await expect(page.getByText(/from: member · to: auditor/)).toBeVisible();
      // Only the teams whose log this person may read.
      await expect(page.getByLabel("Account").locator("option")).toHaveText(["Yours", "client@example.test"]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
      if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/activity-${width}.png`, fullPage: true });

      const saved = page.waitForEvent("download");
      await page.getByRole("button", { name: "Download JSON" }).click();
      expect((await saved).suggestedFilename()).toMatch(/^activity-all-\d{4}-\d{2}-\d{2}\.json$/);
    });
  });
}
