import { test, expect } from "@playwright/test";
import type { ClientsPage } from "../../src/lib/clientReports";
import type { SiteSummary } from "../../src/lib/clients";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";

// An agency's clients: the list, editing one, and how it fits a phone. Every
// name and number is made up.

const LONG = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";
const none = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const site = (host: string, over: Partial<SiteSummary> = {}): SiteSummary => ({ host, scanId: "s1", completedAt: "2026-12-20T09:00:00Z", score: 84, counts: none, exploited: 0, stale: false, ...over });
const ANSWER: ClientsPage = {
  clients: [
    { report: { frequency: "monthly", recipients: ["a@example.org", "b@example.org"], lastSent: null, nextDue: "2099-02-04T09:00:00Z" }, id: "c1", name: "Example Holdings Group and Partners (Accounts Department)", score: 46, counts: { ...none, critical: 2, high: 5, medium: 9 }, exploited: 1, notScanned: 1, outOfDate: 1, sites: [site(LONG, { score: 46, stale: true }), site("new.example.org", { scanId: null, score: null, completedAt: null, stale: true })] },
    { report: null, id: "c2", name: "Bakery", score: 84, counts: { ...none, medium: 2 }, exploited: 0, notScanned: 0, outOfDate: 0, sites: [site("bakery.example.com")] },
    { report: null, id: "c3", name: "Florist", score: null, counts: none, exploited: 0, notScanned: 0, outOfDate: 0, sites: [] },
  ],
  archived: [{ id: "c4", name: "Old customer" }],
  unassigned: [site("spare.example.net")],
};

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`clients fit ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
      const api = await mockApi(page, { "GET /api/clients": { json: ANSWER }, "PATCH /api/clients/c2": { json: { ok: true } }, "PUT /api/clients/c2/report": { json: { ok: true } } });
      await page.goto("/dashboard/clients");
      await expect(page.getByRole("heading", { level: 3 })).toHaveText([/Example Holdings/, "Bakery", "Florist"]);
      await expect(page.getByText("1 of 2 sites not scanned yet")).toBeVisible();
      await page.getByRole("button", { name: "Edit Bakery" }).click();
      const form = page.getByRole("form", { name: "Edit Bakery" });
      await form.getByRole("checkbox", { name: "spare.example.net" }).check();
      // Otherwise an unticked box is drawn dark on a light page, and looks ticked.
      expect(await form.getByRole("checkbox").first().evaluate((el) => getComputedStyle(el).colorScheme)).toBe(theme);
      if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/clients-${width}-${theme}.png`, fullPage: true });
      await form.getByRole("button", { name: "Save" }).click();
      await expect(form).toHaveCount(0);
      expect(api.to("PATCH", "/api/clients/c2")).toHaveLength(1);

      await expect(page.getByText("Report emailed every month to 2 people. Next: 4 Feb 2099")).toBeVisible();
      await page.getByRole("button", { name: "Schedule report for Bakery" }).click();
      const schedule = page.getByRole("form", { name: "Schedule report for Bakery" });
      await schedule.getByLabel("Who gets it").fill(`owner@${LONG}`);
      if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/client-report-${width}-${theme}.png`, fullPage: true });
      await schedule.getByRole("button", { name: "Start sending" }).click();
      await expect(schedule).toHaveCount(0);
      expect(api.to("PUT", "/api/clients/c2/report").map((c) => c.body)).toEqual([{ frequency: "monthly", recipients: [`owner@${LONG}`] }]);
    });
  }
}

test("another plan is told where clients are, and can delete the ones it had", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
  const api = await mockApi(page, { "GET /api/clients": { json: { kept: [{ id: "c2", name: "Bakery", hosts: ["bakery.example.com"] }] } }, "DELETE /api/clients/c2": { json: { ok: true } } });
  await page.goto("/dashboard/clients");
  await expect(page.getByText("Clients are part of the Agency plan.")).toBeVisible();
  await page.getByRole("button", { name: "Delete Bakery" }).click();
  await page.getByRole("button", { name: "Yes, delete Bakery" }).click();
  await expect.poll(() => api.to("DELETE", "/api/clients/c2").length).toBe(1);
});
