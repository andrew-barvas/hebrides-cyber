import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";

// CM-06: a site checked before signing up is waiting, unproved, in the new account.
test("the site checked before signing up is filled in, ready to verify", async ({ page, context }) => {
  await mockSupabase(page, { subscriptions: [], verifications: [], scans: [] });
  const api = await mockApi(page, {
    "POST /api/instant-check": {
      json: { target: "https://example.com", score: 90, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, total: 0, findings: [], hidden: 0, checkedAt: "2026-12-26T00:00:00Z" },
    },
  });

  await page.goto("/check?url=example.com");
  await page.getByRole("link", { name: "Create a free account" }).click();
  await expect(page.getByRole("heading", { name: "Create your account" })).toBeVisible();
  // Not in the address bar.
  expect(new URL(page.url()).search).toBe("");

  await signIn(context);
  await page.goto("/dashboard");
  await page.getByRole("link", { name: "Verify example.com" }).click();
  await expect(page.getByLabel("Website to verify")).toHaveValue("https://example.com");
  // Filled in, not acted on: nothing starts until they ask.
  expect(api.to("POST", "/api/verify-ownership")).toEqual([]);
});
