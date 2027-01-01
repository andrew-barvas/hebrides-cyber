import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// The owner confirms who still needs access (TeamAccessReview.tsx).

const person = (user_id: string, email: string, role: string, two_step: boolean, last_active: string | null) => ({ user_id, email, role, joined_at: "2026-01-05T00:00:00Z", two_step, last_active });
const PEOPLE = [
  person("m1", "sam.macdonald@security-operations.example-holdings-group.co.uk", "admin", true, new Date().toISOString()),
  person("m2", "jo@example.com", "member", false, "2026-02-01T00:00:00Z"),
  person("m3", "new.starter@example.com", "auditor", false, null),
];

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`team access is reviewed at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
      const api = await mockApi(page, {
        "GET /api/team": { json: { owned_team: { id: "t1", name: "Harbour", created_at: "2026-01-01T00:00:00Z", two_step_required_from: null, members: PEOPLE }, memberships: [] } },
        "GET /api/team/invites": { json: { invites: [] } },
        "GET /api/team/access-review": { json: { reviewed_at: "2026-06-01T00:00:00Z", every_months: 6, due_on: "2026-12-01", people: PEOPLE } },
        "POST /api/team/access-review": { json: { reviewed_at: "2026-12-31T00:00:00Z", due_on: "2027-06-30" } },
      });
      await page.goto("/account");
      await expect(page.getByText("The next review was due on 1 December 2026.")).toBeVisible();
      await page.getByRole("button", { name: "Start a review" }).click();
      const confirm = page.getByRole("button", { name: "Confirm the review" });
      for (const p of PEOPLE) {
        await expect(confirm).toBeDisabled();
        await page.getByLabel(`${p.email} still needs access`).check();
      }
      if (width === 360) expect(await phoneProblems(page, "div:has(> div > #review-every)")).toEqual([]);
      await page.getByLabel(`${PEOPLE[1].email} still needs access`).evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/access-review-${width}-${theme}.png` });
      await confirm.click();
      await expect(confirm).toBeHidden();
      expect(api.to("POST", "/api/team/access-review").map((c) => c.body)).toEqual([{ people: PEOPLE.map(({ user_id, role }) => ({ user_id, role })) }]);
    });
  }
}
