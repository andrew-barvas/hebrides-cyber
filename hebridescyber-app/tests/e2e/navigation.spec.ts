import { test, expect } from "@playwright/test";

// The header menus on the public site, by mouse, keyboard and on a phone.
test("the Products menu reaches a product page and marks it current", async ({ page }) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Main navigation" });
  await nav.getByRole("button", { name: "Products" }).click();
  await nav.getByRole("link", { name: /^Scanner/ }).click();
  await expect(page).toHaveURL(/\/scanner$/);
  await nav.getByRole("button", { name: "Products" }).click();
  await expect(nav.getByRole("link", { name: /^Scanner/ })).toHaveAttribute("aria-current", "page");
});

test("a menu works from the keyboard, and Escape returns to its button", async ({ page }) => {
  await page.goto("/pricing");
  const button = page.getByRole("navigation", { name: "Main navigation" }).getByRole("button", { name: "Solutions" });
  await button.focus();
  await page.keyboard.press("Enter");
  await expect(button).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Tab");
  await expect(page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /^Build pipeline security/ })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(button).toHaveAttribute("aria-expanded", "false");
  await expect(button).toBeFocused();
});

test("on a phone the menu lists the products and reaches one", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/");
  await page.getByRole("button", { name: "Open navigation menu" }).click();
  const drawer = page.getByRole("navigation", { name: "Mobile navigation" });
  await drawer.getByRole("link", { name: "Threat Watch" }).click();
  await expect(page).toHaveURL(/\/threat-watch$/);
  await expect(drawer).toBeHidden();
});

for (const path of ["/", "/scanner", "/threat-watch", "/lookout", "/pricing", "/services"]) {
  test(`${path} fits a 320px screen, has one h1 and logs no errors`, async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    page.on("pageerror", (e) => errors.push(e.message));
    await page.setViewportSize({ width: 320, height: 640 });
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    expect(errors).toEqual([]);
  });
}
