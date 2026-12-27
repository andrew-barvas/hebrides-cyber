import { test, expect } from "@playwright/test";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn, TEST_USER } from "./helpers/session";

// MB-08: the dashboard hides itself when nobody is using it, and a sign-in ends
// 30 days after it began. The server's own refusals are tested in
// src/lib/signInAge.test.ts and tests/db/sessionsAndTeamTwoStep.db.test.ts.

test("an unused dashboard is hidden, and shown again where it was left", async ({ page, context }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [], scans: [] });
  await mockApi(page, {});
  await page.clock.install();
  await page.goto("/dashboard/scans");
  const heading = page.getByRole("heading", { name: "Scans", level: 1 });
  await expect(heading).toBeVisible();
  const cover = page.getByRole("dialog", { name: "Dashboard hidden" });

  await page.clock.runFor(14 * 60_000);
  await expect(cover).toHaveCount(0);
  await page.clock.runFor(2 * 60_000);
  await expect(cover).toBeVisible();
  // It covers the whole page: what was there can't be clicked through it.
  expect(await page.evaluate(() => document.elementFromPoint(5, 5)?.closest('[aria-label="Dashboard hidden"]') !== null)).toBe(true);
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/idle-cover.png` });

  await page.keyboard.press("Enter");
  await expect(cover).toHaveCount(0);
  await expect(heading).toBeVisible();
  await expect(page).toHaveURL(/\/dashboard\/scans$/);
});

test("a sign-in from 31 days ago is ended, and says why", async ({ page, context }) => {
  const b64url = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: "e2e-test", sub: TEST_USER.id, aal: "aal1", exp: now + 24 * 3600, amr: [{ method: "otp", timestamp: now - 31 * 86_400 }] };
  await signIn(context);
  const [cookie] = (await context.cookies()).filter((c) => c.name.startsWith("sb-example-project-auth-token"));
  const session = JSON.parse(Buffer.from(cookie.value.replace(/^base64-/, ""), "base64url").toString()) as Record<string, unknown>;
  session.access_token = `${b64url({ alg: "none", typ: "JWT" })}.${b64url(claims)}.e2e-signature`;
  await context.addCookies([{ ...cookie, value: `base64-${b64url(session)}` }]);
  await mockSupabase(page, { subscriptions: [], scans: [] });
  await mockApi(page, {});

  await page.goto("/dashboard/scans");
  await expect(page.getByText("It has been 30 days since you signed in. Sign in again to pick up where you left off.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Scans", level: 1 })).toHaveCount(0);
  expect((await context.cookies()).filter((c) => c.name.startsWith("sb-example-project-auth-token") && c.value)).toEqual([]);
});
