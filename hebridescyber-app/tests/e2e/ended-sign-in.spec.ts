import { test, expect } from "@playwright/test";
import { ACCESS_TOKEN, TEST_USER } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";

// Someone whose sign-in was ended from another device (/api/account/sessions)
// still has its cookie. They are sent to /login, and signing in there must take
// them on: it used to succeed and leave them on the form until they refreshed.

const b64url = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const expires_at = Math.floor(Date.now() / 1000) + 24 * 3600;
const user = { ...TEST_USER, aud: "authenticated", role: "authenticated", app_metadata: {}, user_metadata: {}, created_at: "2026-01-01T00:00:00Z" };
const session = (access_token: string) => ({ access_token, refresh_token: "e2e-refresh-token", token_type: "bearer", expires_in: 24 * 3600, expires_at, user });

// The server-side check (supabase-auth-preload.cjs) refuses any other issuer.
const ENDED_TOKEN = `${b64url({ alg: "none", typ: "JWT" })}.${b64url({ iss: "ended", sub: TEST_USER.id, aal: "aal1", exp: expires_at })}.e2e-signature`;

for (const [from, start, end, heading] of [
  ["a protected page", "/dashboard/scans", /\/dashboard\/scans$/, "Scans"],
  ["the sign-in page itself", "/login", /\/dashboard$/, "Overview"],
] as const) test(`signing in again after a sign-in was ended works, starting from ${from}`, async ({ page, context }) => {
  await context.addCookies([
    { name: "sb-example-project-auth-token", value: `base64-${b64url(session(ENDED_TOKEN))}`, domain: "localhost", path: "/", httpOnly: false, secure: false, sameSite: "Lax" },
  ]);
  await mockSupabase(page, { subscriptions: [], scans: [] });
  await mockApi(page, {});
  const headers = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" };
  await page.route("https://example-project.supabase.co/auth/v1/**", async (route) => {
    const request = route.request();
    if (request.method() === "OPTIONS") return route.fulfill({ status: 204, headers });
    if (request.url().includes("/token?grant_type=password")) return route.fulfill({ status: 200, headers, json: session(ACCESS_TOKEN) });
    if (request.url().endsWith("/user") && request.headers().authorization === `Bearer ${ACCESS_TOKEN}`) return route.fulfill({ status: 200, headers, json: user });
    return route.fulfill({ status: 403, headers, json: { code: 403, error_code: "session_not_found", msg: "Session from session_id claim in JWT does not exist" } });
  });

  await page.goto(start);
  await expect(page).toHaveURL(/\/login/);
  await page.getByRole("button", { name: /Have a password/ }).click();
  await page.getByLabel("Email address").fill(TEST_USER.email);
  await page.getByLabel("Password", { exact: true }).fill("example-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();

  await expect(page).toHaveURL(end);
  await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
});
