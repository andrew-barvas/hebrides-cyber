import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// The Cyber Essentials page's cloud services and certificate date (CeScopeCards.tsx).
// A small stateful mock: what the page shows after a save is what it was told.

type Profile = { cloudServices: Array<{ name: string; mfa: string }>; certificateExpiresOn: string | null };

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`cloud services without MFA count against the answer at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 1000 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      const profile: Profile = { cloudServices: [{ name: "Microsoft 365", mfa: "everyone" }], certificateExpiresOn: null };
      await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
      const api = await mockApi(page, {
        "GET /api/account/ce-assessment": { json: { available: true, answers: [{ questionKey: "user-access.mfa", answer: "yes" }] } },
        "GET /api/account/ce-profile": () => ({ json: { available: true, ...profile } }),
        "PUT /api/account/ce-profile": ({ body }) => {
          Object.assign(profile, body);
          return { json: { saved: true } };
        },
      });
      await page.goto("/dashboard/cyber-essentials");
      const services = page.getByRole("list", { name: "Cloud services" });
      await expect(services.getByText("Microsoft 365")).toBeVisible();
      await expect(page.getByText(/would fail the whole assessment/)).toHaveCount(0);

      await page.getByLabel("Service", { exact: true }).fill("The payroll service our accountants in Inverness set up");
      await page.locator("#cloud-mfa").selectOption("off");
      await page.getByRole("button", { name: "Add service" }).click();
      await expect(services.getByRole("listitem")).toHaveCount(2);
      await expect(page.getByText(/would fail the whole assessment/).first()).toBeVisible();

      await page.getByLabel("Runs out on").fill("2099-03-01");
      await page.getByRole("button", { name: "Save date" }).click();
      await expect(page.getByText(/^Runs out on 1 March 2099/)).toBeVisible();
      expect(api.to("PUT", "/api/account/ce-profile").map((c) => Object.keys(c.body as object))).toEqual([["cloudServices"], ["certificateExpiresOn"]]);

      if (width === 360) for (const scope of ["div:has(> ul[aria-label='Cloud services'])", "div:has(> form #ce-expiry)"]) expect(await phoneProblems(page, scope)).toEqual([]);
      await services.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/ce-scope-${width}-${theme}.png` });
    });
  }
}
