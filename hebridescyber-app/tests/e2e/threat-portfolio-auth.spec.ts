import { test, expect } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { CLIENT_ID, PORTFOLIO, PORTFOLIO_METRICS } from "./helpers/threatPortfolio";

// Threat Watch phase 6 (docs/THREAT-WATCH.md §18): every client on one page,
// from the board to one client's own threat page by keyboard alone, the CSV,
// and the plan gate. Every API call is mocked; no real Supabase.

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("an agency goes from the board to one client's threat by keyboard alone", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
  const api = await mockApi(page, {
    "GET /api/threats": { json: { threats: [] } },
    "GET /api/threats/portfolio": { json: { portfolio: PORTFOLIO } },
    "GET /api/threats/portfolio/metrics": { json: { metrics: PORTFOLIO_METRICS } },
  });
  await page.goto("/dashboard/threats");
  await page.getByRole("link", { name: "All clients" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/dashboard\/threats\/portfolio$/);
  await expect(page.getByRole("heading", { level: 1, name: "Threats across your clients" })).toBeVisible();

  const accounts = page.getByRole("table", { name: /Each account you can see/ });
  const acme = accounts.getByRole("row").filter({ hasText: "office@acme.test" });
  await expect(acme).toContainText("Read only");
  await expect(acme.getByRole("cell").nth(1)).toHaveText("3");
  await expect(acme.getByRole("cell").nth(4)).toHaveText("2");
  // No number is made up for what the plan leaves out, or what couldn't be read.
  await expect(accounts.getByRole("row").filter({ hasText: "basic-plan-client" }).getByRole("cell").nth(4)).toHaveText("On Pro and above");
  for (const i of [1, 2, 3, 4]) await expect(accounts.getByRole("row").filter({ hasText: "unread@client.test" }).getByRole("cell").nth(i)).toHaveText("Couldn't check");
  await expect(page.getByRole("table", { name: "Alert and fix times for each account" })).toContainText("2 of 4");
  expect(api.to("GET", "/api/threats/portfolio")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  const disclosure = page.getByRole("button", { name: "Accounts for NemesIIS" });
  await disclosure.focus();
  await page.keyboard.press("Enter");
  await expect(disclosure).toHaveAttribute("aria-expanded", "true");
  // The client's own page, for their account: read only is decided there.
  const details = page.getByRole("link", { name: "NemesIIS for office@acme.test" });
  await expect(details).toHaveAttribute("href", `/dashboard/threats/nemesiis?account=${CLIENT_ID}`);
  await details.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/dashboard/threats/nemesiis\\?account=${CLIENT_ID}$`));
});

test("the CSV downloads", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
  await mockApi(page, {
    "GET /api/threats/portfolio": { json: { portfolio: PORTFOLIO } },
    "GET /api/threats/portfolio/metrics": { json: { metrics: PORTFOLIO_METRICS } },
  });
  await page.goto("/dashboard/threats/portfolio");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download CSV" }).click();
  expect((await download).suggestedFilename()).toMatch(/^threat-watch-clients-\d{4}-\d{2}-\d{2}\.csv$/);
});

test("below Agency the page explains the plan and asks for nothing", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
  const api = await mockApi(page, { "GET /api/threats": { json: { threats: [] } } });
  await page.goto("/dashboard/threats");
  await expect(page.getByRole("heading", { level: 1, name: "Threat Watch" })).toBeVisible();
  await expect(page.getByRole("link", { name: "All clients" })).toHaveCount(0);
  await page.goto("/dashboard/threats/portfolio");
  await expect(page.getByText("Every client on one page is part of the Agency plan")).toBeVisible();
  expect(api.to("GET", "/api/threats/portfolio")).toHaveLength(0);
});
