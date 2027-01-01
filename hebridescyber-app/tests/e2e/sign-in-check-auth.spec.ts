import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Each sign-in says once which browser it is in (browserMark.ts), from the
// dashboard or from a public page, whichever opens first.

for (const first of ["/account", "/pricing"]) {
  test(`a sign-in that opens ${first} first is reported once, and the next one from the same browser`, async ({ page, context }) => {
    await signIn(context, "22222222-0000-4000-8000-000000000001");
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
    const api = await mockApi(page, { "POST /api/account/sign-in-check": { json: { ok: true } } });
    const reports = () => api.to("POST", "/api/account/sign-in-check");
    await page.goto(first);
    await expect.poll(() => reports().length).toBe(1);
    expect(reports()[0].body).toEqual({ browser: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
    await page.waitForFunction(() => JSON.parse(localStorage.getItem("hc-browser") ?? "{}").session);
    await page.goto("/account");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect(reports()).toHaveLength(1);

    await signIn(context, "22222222-0000-4000-8000-000000000002");
    await page.goto("/account");
    await expect.poll(() => reports().length).toBe(2);
    expect(reports()[1].body).toEqual(reports()[0].body);
  });
}
