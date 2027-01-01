import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// The owner lists the email domains the team takes people from (TeamInviteDomains.tsx).

const member = (user_id: string, email: string) => ({ user_id, email, role: "member", joined_at: "2026-01-05T00:00:00Z", two_step: true });
const DOMAINS = ["security-operations.example-holdings-group.co.uk", "example.com"];

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`a team's email domains are chosen at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
      const api = await mockApi(page, {
        "GET /api/team": { json: { owned_team: { id: "t1", name: "Harbour", created_at: "2026-01-01T00:00:00Z", two_step_required_from: null, members: [member("m1", "sam@example.com"), member("m2", "jo@elsewhere.test")] }, memberships: [] } },
        "GET /api/team/invites": { json: { invites: [] } },
        "GET /api/team/access-review": { status: 503, json: { error: "not here" } },
        "GET /api/team/invite-domains": { json: { domains: [] } },
        "PUT /api/team/invite-domains": { json: { domains: DOMAINS } },
      });
      await page.goto("/account");
      await page.getByLabel("Email domains").fill(DOMAINS.join(", "));
      await page.getByRole("button", { name: "Save domains" }).click();
      await expect(page.getByText(/^Saved\. Only people at/)).toBeVisible();
      await expect(page.getByText("1 person already on the team has another address.")).toBeVisible();
      expect(api.to("PUT", "/api/team/invite-domains").map((c) => c.body)).toEqual([{ domains: DOMAINS }]);
      if (width === 360) expect(await phoneProblems(page, "form:has(#invite-domains)")).toEqual([]);
      await page.getByLabel("Email domains").evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/invite-domains-${width}-${theme}.png` });
    });
  }
}
