import { readFileSync } from "node:fs";
import { test, expect } from "@playwright/test";
import type { ClientsPage } from "../../src/lib/clientReports";
import type { SiteSummary } from "../../src/lib/clients";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn, TEST_USER } from "./helpers/session";

// An agency's clients: the list, editing one, and how it fits a phone. Every
// name and number is made up.

const LONG = "remote-desktop-gateway.accounts-department.example-holdings-group.co.uk";
const none = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const site = (host: string, over: Partial<SiteSummary> = {}): SiteSummary => ({ host, scanId: "s1", completedAt: "2026-12-20T09:00:00Z", score: 84, counts: none, exploited: 0, stale: false, ...over });
const ANSWER: ClientsPage = {
  clients: [
    { report: { frequency: "monthly", recipients: ["a@example.org", "b@example.org"], lastSent: null, nextDue: "2099-02-04T09:00:00Z" }, software: { lists: 12, openParts: 148, exploited: 3, notChecked: 2 }, signals: { threats: 2, certsExpired: null, sitesDown: 1, overdue: 4, certsExpiring: null }, id: "c1", name: "Example Holdings Group and Partners (Accounts Department)", logo: null, score: 46, counts: { ...none, critical: 2, high: 5, medium: 9 }, exploited: 1, notScanned: 1, outOfDate: 1, sites: [site(LONG, { score: 46, stale: true }), site("new.example.org", { scanId: null, score: null, completedAt: null, stale: true })] },
    { report: null, software: null, id: "c2", name: "Bakery", logo: "https://files.example.org/bakery.png", score: 84, counts: { ...none, medium: 2 }, exploited: 0, notScanned: 0, outOfDate: 0, sites: [site("bakery.example.com")] },
    { report: null, software: null, id: "c3", name: "Florist", logo: null, score: null, counts: none, exploited: 0, notScanned: 0, outOfDate: 0, sites: [] },
  ],
  archived: [{ id: "c4", name: "Old customer", hosts: [LONG] }],
  unassigned: [site("spare.example.net")],
  softwareKnown: true,
  signalsUnread: ["certificates"],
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
      const api = await mockApi(page, { "GET /api/clients": { json: ANSWER }, "PATCH /api/clients/c2": { json: { ok: true } }, "PUT /api/clients/c2/report": { json: { ok: true } }, "POST /api/clients/c1/handover": { json: { ok: true } } });
      await page.route("**/api/clients/c1/handover?file=findings", (r) => r.fulfill({ contentType: "text/csv", headers: { "Content-Disposition": 'attachment; filename="findings-2026-12-29.csv"' }, body: "Site" }));
      await page.route("**/api/clients/c2/logo", (r) => r.fulfill({ contentType: "image/png", body: readFileSync("public/icon-192.png") }));
      await page.goto("/dashboard/clients");
      await expect(page.getByRole("heading", { level: 3 })).toHaveText([/Example Holdings/, "Bakery", "Florist"]);
      await expect(page.getByText("1 of 2 sites not scanned yet")).toBeVisible();
      await expect(page.getByText("4 findings are past their fix deadline")).toBeVisible();
      // A long name fits the question too.
      await page.getByRole("button", { name: /^Edit Example Holdings/ }).click();
      await page.getByRole("button", { name: "Delete client" }).click();
      await expect(page.getByRole("button", { name: /^Yes, delete Example Holdings/ })).toBeVisible();
      if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
      await page.getByRole("button", { name: "Cancel" }).click();
      await page.getByRole("button", { name: "Edit Bakery" }).click();
      const form = page.getByRole("form", { name: "Edit Bakery" });
      // Drawn, not blocked by the page's own content policy.
      await expect.poll(() => form.getByRole("img", { name: "Bakery's logo" }).evaluate((el: HTMLImageElement) => el.naturalWidth)).toBeGreaterThan(0);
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

      // Someone archived without stopping their site is still being scanned.
      await expect(page.getByText(`Still monitored: ${LONG}`)).toBeVisible();
      await page.getByRole("button", { name: /^Hand over Example Holdings/ }).click();
      const handover = page.getByRole("region", { name: /^Hand over Example Holdings/ });
      const saved = page.waitForEvent("download");
      await handover.getByRole("button", { name: "Download findings" }).click();
      expect((await saved).suggestedFilename()).toBe("findings-2026-12-29.csv");
      await handover.getByRole("button", { name: "Stop monitoring and archive" }).click();
      if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/client-handover-${width}-${theme}.png`, fullPage: true });
      await handover.getByRole("button", { name: /^Yes, stop and archive/ }).click();
      await expect(handover).toHaveCount(0);
      expect(api.to("POST", "/api/clients/c1/handover").map((c) => c.body)).toEqual([{ hosts: [LONG, "new.example.org"] }]);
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

// Someone who works for an agency, with no plan of their own.
const TEAM = { "GET /api/findings/accounts": { json: { accounts: [{ ownerId: "me", email: null, role: "owner", own: true }, { ownerId: "agency-1", email: "accounts-department@example-holdings-group.co.uk", role: "developer", own: false, clients: true }] } } };
for (const width of [1280, 360]) {
  test(`someone on an agency's team works with its clients at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await mockSupabase(page, { subscriptions: [] });
    const api = await mockApi(page, { ...TEAM, "GET /api/clients": { json: ANSWER }, "PATCH /api/clients/c2": { json: { ok: true } } });
    await page.goto("/dashboard/clients");
    await expect(page.getByRole("heading", { level: 3 })).toHaveText([/Example Holdings/, "Bakery", "Florist"]);
    await expect(page.getByLabel("Account", { exact: true })).toHaveValue("agency-1");
    await expect(page.getByRole("link", { name: "Clients", exact: true }).filter({ visible: true })).toHaveCount(1);
    await expect(page.getByRole("button", { name: /schedule/i })).toHaveCount(0);
    await expect(page.getByRole("link", { name: /^12 software parts lists: 148 parts/ })).toHaveAttribute("href", "/dashboard/threats/software?account=agency-1&client=c1");
    await page.getByRole("button", { name: "Edit Bakery" }).click();
    await expect(page.getByRole("button", { name: "Delete client" })).toHaveCount(0);
    if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/team-clients-${width}.png`, fullPage: true });
    await page.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => api.to("PATCH", "/api/clients/c2").length).toBe(1);
    // Their own account comes with the offer, not the agency's list.
    await page.getByLabel("Account", { exact: true }).selectOption("");
    await expect(page.getByText("Clients are part of the Agency plan.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Bakery" })).toHaveCount(0);
  });

  for (const theme of ["dark", "light"] as const) {
    test(`a site's client is chosen on the Assets page at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      const target = { id: "t1", owner: TEST_USER.id, target_url: `https://${LONG}`, created_at: "2026-12-01T00:00:00Z", scan_profile: "full" };
      await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }], monitored_targets: [target] });
      const known = { clients: [{ id: "c1", name: "Example Holdings Group and Partners (Accounts Department)", archived: false }, { id: "c2", name: "Bakery", archived: false }], clientOf: { [LONG]: "c1" } };
      const api = await mockApi(page, { "GET /api/clients/sites": { json: known }, "PUT /api/clients/sites": { json: { ok: true } } });
      await page.goto("/dashboard/assets");
      const choice = page.getByLabel(`Client: https://${LONG}`);
      await expect(choice).toHaveValue("c1");
      await page.getByText("Add several at once").click();
      await expect(page.getByLabel("Client for these sites")).toBeVisible();
      if (width === 360) {
        const box = await choice.boundingBox();
        expect(box!.height).toBeGreaterThanOrEqual(44);
        expect(box!.x + box!.width).toBeLessThanOrEqual(360);
      }
      await choice.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/assets-client-${width}-${theme}.png` });
      await choice.selectOption("c2");
      await expect.poll(() => api.to("PUT", "/api/clients/sites").map((c) => c.body)).toEqual([{ hosts: [LONG], clientId: "c2" }]);
    });
  }
}
