import { test, expect, type APIRequestContext } from "@playwright/test";
import { ACCESS_TOKEN } from "./helpers/session";

// Who the server lets into Threat Watch. Nothing is mocked here: these calls
// reach the real route handlers in the built app (in CI, the same package that
// is deployed), so a route that was left out, can't load, or lost its check
// fails. The fake project has no database behind it, only the test user's
// sign-in (helpers/supabase-auth-preload.cjs).

const ID = "eeeeeeee-0000-4000-8000-000000000001";
const CUSTOMER = [
  ["GET", "/api/threats"],
  ["GET", "/api/threats/portfolio"],
  ["GET", "/api/threats/portfolio?format=csv"],
  ["GET", "/api/threats/portfolio/metrics"],
  ["GET", "/api/threats/nemesiis"],
  ["GET", "/api/threats/nemesiis/exposures"],
  ["GET", "/api/threats/nemesiis/timeline"],
  ["GET", "/api/threats/alert-routes"],
  ["PUT", "/api/threats/alert-routes"],
  ["GET", "/api/threats/ce-evidence"],
  ["GET", `/api/threats/exposures/${ID}`],
  ["PATCH", `/api/threats/exposures/${ID}`],
  ["PUT", `/api/threats/exposures/${ID}/checklist`],
  ["POST", `/api/threats/exposures/${ID}/recheck`],
  ["POST", `/api/threats/exposures/${ID}/risk`],
  ["POST", `/api/threats/exposures/${ID}/mitigations`],
  ["DELETE", `/api/threats/exposures/${ID}/mitigations`],
  ["GET", "/api/threats/exposures"],
  ["GET", "/api/threats/exposures/options"],
  ["POST", "/api/threats/exposures/bulk"],
  ["GET", "/api/threats/coverage"],
  ["GET", "/api/threats/listed"],
  ["PATCH", `/api/threats/assets/${ID}`],
  ["POST", "/api/threats/tags"],
  ["DELETE", `/api/threats/tags/${ID}`],
  ["GET", "/api/threats/views"],
  ["POST", "/api/threats/views"],
  ["PATCH", `/api/threats/views/${ID}`],
  ["DELETE", `/api/threats/views/${ID}`],
  ["GET", "/api/v1/threats"],
  ["GET", "/api/v1/threats/nemesiis"],
  ["GET", "/api/v1/threats/nemesiis/exposures"],
  ["GET", "/api/v1/threats/exposures"],
  ["PATCH", `/api/v1/threats/nemesiis/exposures/${ID}`],
] as const;
const ADMIN = [
  ["GET", "/api/admin/threats"],
  ["POST", "/api/admin/threats"],
  ["GET", `/api/admin/threats/${ID}`],
  ["PUT", `/api/admin/threats/${ID}`],
  ["GET", `/api/admin/threats/${ID}/dry-run`],
  ["POST", `/api/admin/threats/${ID}/publish`],
  ["POST", `/api/admin/threats/${ID}/retire`],
  ["PATCH", "/api/admin/threats/switches"],
] as const;

const call = (request: APIRequestContext, method: string, path: string, token?: string) =>
  request.fetch(path, { method, headers: token ? { Authorization: `Bearer ${token}` } : {}, ...(method === "GET" ? {} : { data: {} }) });

for (const [method, path] of CUSTOMER) {
  test(`signed out: ${method} ${path} is refused`, async ({ request }) => {
    expect((await call(request, method, path)).status()).toBe(401);
  });
}

for (const [method, path] of ADMIN) {
  test(`not an admin: ${method} ${path} is refused, signed in or out`, async ({ request }) => {
    expect((await call(request, method, path)).status()).toBe(403);
    expect((await call(request, method, path, ACCESS_TOKEN)).status()).toBe(403);
  });
}

for (const path of ["/api/threats", "/api/threats/portfolio", "/api/threats/portfolio?format=csv", "/api/threats/portfolio/metrics"]) {
  test(`when the plan can't be checked, GET ${path} is refused without naming the database`, async ({ request }) => {
    const res = await call(request, "GET", path, ACCESS_TOKEN);
    expect(res.status()).toBe(500);
    expect(await res.json()).toEqual({ error: "Could not check your plan. Try again." });
  });
}

// The agency pages only read; a change is made on the client's own threat page.
for (const path of ["/api/threats/portfolio", "/api/threats/portfolio/metrics"]) {
  test(`POST ${path} is refused before anything else`, async ({ request }) => {
    const res = await call(request, "POST", path, ACCESS_TOKEN);
    expect(res.status()).toBe(405);
    expect(res.headers()["allow"]).toBe("GET");
  });
}

test("signed out, the board, the agency page, the exposure list and a threat's page lead to the sign-in page", async ({ page }) => {
  for (const path of ["/dashboard/threats", "/dashboard/threats/portfolio", "/dashboard/threats/exposures", "/dashboard/threats/nemesiis"]) {
    await page.goto(path);
    await expect(page).toHaveURL(/\/login/);
  }
});
