import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

for (const [width, colorScheme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`an agency's own logo shows, and can be taken off, at ${width}px`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.emulateMedia({ colorScheme });
    await page.addInitScript((theme) => localStorage.setItem("hc-theme", theme), colorScheme);
    await signIn(context);
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency", brand_logo_url: "https://files.example.org/a.png", brand_name: "Harbour IT" }], scans: [], scan_results: [] });
    await mockApi(page, {});
    // Through our own API: the page's rules don't let it load a picture from file storage.
    await page.route("**/api/account/branding-logo", (r) =>
      r.request().method() === "GET" ? r.fulfill({ contentType: "image/png", body: readFileSync("public/icon-192.png") }) : r.fulfill({ json: { brand_logo_url: null, brand_name: "Harbour IT" } })
    );
    await page.goto("/account");
    const logo = page.getByRole("img", { name: "Your logo" });
    await expect.poll(() => logo.evaluate((el: HTMLImageElement) => el.naturalWidth)).toBeGreaterThan(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    await logo.scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/branding-${width}-${colorScheme}.png` });
    await page.getByRole("button", { name: "Remove logo" }).click();
    await expect(logo).toHaveCount(0);
    await expect(page.getByLabel("Name on reports")).toHaveValue("Harbour IT");
  });
}
