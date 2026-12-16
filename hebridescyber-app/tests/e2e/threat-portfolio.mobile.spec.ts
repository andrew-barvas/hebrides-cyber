import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { PORTFOLIO, PORTFOLIO_METRICS } from "./helpers/threatPortfolio";

// The portfolio on a phone: the tables stack into cards with their labels, and
// nothing, a long client email included, makes the page scroll sideways.
test("the portfolio stacks into cards on a phone", async ({ page, context }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
  await mockApi(page, {
    "GET /api/threats/portfolio": { json: { portfolio: PORTFOLIO } },
    "GET /api/threats/portfolio/metrics": { json: { metrics: PORTFOLIO_METRICS } },
  });
  await page.goto("/dashboard/threats/portfolio");
  await expect(page.getByText("office@acme.test").first()).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Possibly exposed" })).toBeHidden();
  const label = await page.locator('td[data-label="Overdue"]').first().evaluate((el) => getComputedStyle(el, "::before").content);
  expect(label).toBe('"Overdue"');
  await page.getByRole("button", { name: "Accounts for NemesIIS" }).click();
  await expect(page.getByRole("link", { name: "NemesIIS for office@acme.test" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
});
