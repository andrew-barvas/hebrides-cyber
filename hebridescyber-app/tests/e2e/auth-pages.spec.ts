import { test, expect } from "@playwright/test";

// Sign-in pages after #247 (own page titles) and #273 ("Continue with Google",
// hidden until NEXT_PUBLIC_GOOGLE_SIGNIN is "true", which the e2e build leaves unset).

test("login and signup have their own titles and no Google button until it's switched on", async ({ page }) => {
  await page.goto("/login");
  await expect(page).toHaveTitle("Sign in | Hebrides Cyber");
  await expect(page.getByRole("button", { name: "Send magic link" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with Google" })).toHaveCount(0);

  await page.goto("/signup");
  await expect(page).toHaveTitle("Create your account | Hebrides Cyber");
  await expect(page.getByRole("button", { name: "Create account" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with Google" })).toHaveCount(0);
});

test("an account can't be created until the terms are ticked", async ({ page }) => {
  let sent = 0;
  await page.route("https://example-project.supabase.co/auth/v1/otp**", async (route) => {
    sent += 1;
    await route.fulfill({ status: 200, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*" }, json: {} });
  });
  await page.goto("/signup");
  await page.getByLabel("Email address").fill("new@example.test");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Check new@example.test")).toHaveCount(0);
  expect(sent).toBe(0);

  await page.getByRole("checkbox", { name: /I accept the Terms of Service/ }).check();
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Check new@example.test")).toBeVisible();
});

test("password reset pages have their own titles", async ({ page }) => {
  await page.goto("/forgot-password");
  await expect(page).toHaveTitle("Reset your password | Hebrides Cyber");
});
