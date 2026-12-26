import { test, expect } from "@playwright/test";
import { SCAN_ID, SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { openReport } from "./helpers/report";
import { signIn } from "./helpers/session";

// A scan that belongs to someone whose team you're on: its page and its row in
// the list offer only what your role may do (src/lib/scanRights.ts).

const BOSS = "99999999-9999-4999-8999-999999999999";
const theirs = SCAN_ROWS.map((s) => ({ ...s, owner: BOSS }));

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

const openAs = (page: Parameters<typeof openReport>[0], role: string, actions: string[]) =>
  openReport(page, { [`GET /api/scans/${SCAN_ID}/rights`]: { json: { role, ownerEmail: "boss@example.com", actions, ticketing: false } } }, { scans: theirs });

test("an auditor can read a shared report and is offered nothing that would be refused", async ({ page }) => {
  const api = await openAs(page, "auditor", []);
  await expect(page.getByText(/This scan belongs to boss@example.com. Your role on their team \(auditor\) lets you read it\./)).toBeVisible();
  await expect(page.getByText("Two serious issues need attention.")).toBeVisible();
  for (const name of [/Replay scan/, /CSV/, /Executive/, /Recheck/, /Mark as/]) await expect(page.getByRole("button", { name })).toHaveCount(0);
  await expect(page.getByText("<img", { exact: false })).toHaveCount(0);
  expect(api.to("GET", `/api/scans/${SCAN_ID}/shares`)).toEqual([]);
});

test("a developer can scan again, but not download", async ({ page }) => {
  await openAs(page, "developer", ["replay", "cancel", "recheck", "triage", "ticket", "benchmark"]);
  await expect(page.getByRole("button", { name: /Replay scan/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /CSV/ })).toHaveCount(0);
});

test("your own report keeps every button and no note", async ({ page }) => {
  await openReport(page);
  await expect(page.getByRole("button", { name: /Replay scan/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /CSV/ })).toBeVisible();
  await expect(page.getByText(/This scan belongs to/)).toHaveCount(0);
});

test("a shared scan can't be deleted from the list", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: theirs });
  await mockApi(page, {});
  await page.goto("/dashboard/scans");
  await expect(page.getByText(/shared by/).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Delete" })).toHaveCount(0);
});
