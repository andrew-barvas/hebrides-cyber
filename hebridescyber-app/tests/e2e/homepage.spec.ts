import { test, expect } from "@playwright/test";

// Homepage renders with no Supabase/Azure configuration required — it's
// static marketing content. This is the cheapest possible smoke test that
// the app builds and serves correctly.
test("homepage shows the hero, every live product and a link to pricing", async ({ page }) => {
  await page.goto("/");

  await expect(
    page.getByRole("heading", { name: /Find the weak spots in your website/i })
  ).toBeVisible();

  const products = page.getByRole("region", { name: "Choose where to start" });
  for (const name of ["Scanner", "Threat Watch", "Lookout"]) {
    await expect(products.getByRole("heading", { name, exact: true })).toBeVisible();
  }
  await expect(page.getByRole("link", { name: "See pricing" })).toHaveAttribute("href", "/pricing");
});

test("pricing is reachable from the homepage", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "See pricing" }).click();
  await expect(page).toHaveURL(/\/pricing$/);
});

test("the hero's website box opens the free check for that address", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Your website address").fill("example.com");
  await page.getByRole("button", { name: "Check my site free" }).click();
  await expect(page).toHaveURL(/\/check\?url=example\.com$/);
  await expect(page.getByLabel("Website address")).toHaveValue("example.com");
});
