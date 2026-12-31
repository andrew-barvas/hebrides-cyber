import { test, expect } from "@playwright/test";
import { SITE_PAGES } from "../../src/lib/sitePages";
import { accessibilityProblems } from "./helpers/accessibility";

// Every public page, in both themes (G-28). The signed-in screens are checked
// where they're already opened: screens.mobile.spec.ts and threats.mobile.spec.ts.

const OTHERS = ["/threat-watch", "/threats", "/login", "/signup", "/churches", "/tourism", "/local-trades", "/no-such-page"];

for (const path of [...SITE_PAGES.map((p) => p.path || "/"), ...OTHERS]) {
  test(`${path} has no accessibility faults`, async ({ page }) => {
    await page.goto(path);
    // The banner appears once the page is running.
    await expect(page.getByRole("button", { name: "Decline" })).toBeVisible();
    expect(await accessibilityProblems(page)).toEqual([]);
  });
}
