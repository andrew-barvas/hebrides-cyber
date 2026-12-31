import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn, TEST_USER } from "./helpers/session";

// Giving a site a sign-in for its scans (SiteSignIn.tsx), and what is said about a saved one.

const SITE = "https://remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";
const target = (id: string, url: string) => ({ id, owner: TEST_USER.id, target_url: url, created_at: "2026-12-01T00:00:00Z", scan_profile: "full" });

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`a site is given an OAuth2 sign-in at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, {
        subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }],
        monitored_targets: [target("t1", SITE), target("t2", "https://api.example.com")],
        target_auth_credentials: [{ monitored_target_id: "t2", auth_type: "bearer", token_expires_at: "2026-01-10T00:00:00Z" }],
      });
      const api = await mockApi(page, { "POST /api/account/target-auth": { status: 422, json: { error: "Nothing was saved. The token service didn't accept the client ID or secret." } } });
      await page.goto("/dashboard/assets");
      await expect(page.getByText("It ran out on 10 January 2026.")).toBeVisible();

      await page.getByRole("button", { name: "Add a sign-in for scans" }).click();
      await page.getByLabel("How should we sign in?").selectOption({ label: "OAuth2 client" });
      await page.getByLabel("Token address").fill("https://login.example.com/oauth2/token");
      await page.getByLabel("Client ID", { exact: true }).fill("scanner");
      await page.getByLabel("Client secret", { exact: true }).fill("not-a-real-secret");
      await page.getByRole("button", { name: "Try and save" }).click();
      const problem = page.getByText("Nothing was saved.");
      await expect(problem).toBeVisible();
      expect(api.to("POST", "/api/account/target-auth").map((c) => c.body)).toEqual([{ monitoredTargetId: "t1", authType: "oauth2", tokenUrl: "https://login.example.com/oauth2/token", clientId: "scanner", clientSecret: "not-a-real-secret", clientAuth: "basic" }]);
      if (width === 360) expect(await phoneProblems(page, "form:has(#sign-in-t1-kind)")).toEqual([]);
      await page.getByLabel("Client ID", { exact: true }).evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/sign-in-${width}-${theme}.png` });
    });
  }
}
