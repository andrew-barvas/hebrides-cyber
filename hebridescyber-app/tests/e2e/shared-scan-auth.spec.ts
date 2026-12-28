import { test, expect, type Page } from "@playwright/test";
import { TEST_USER, signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SCAN_ID, SCAN_RESULT_ROWS, SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { triageApi } from "./helpers/triage";

// A scan on a team's account: the report offers only what this person's role can
// do there (src/lib/accountRights.ts), and says why the rest is missing.
const OWNER_ID = "22222222-2222-4222-8222-222222222222";

async function openAs(page: Page, role: string) {
  const triage = role === "developer" ? triageApi() : { "GET /api/findings/triage": { status: 403, json: { error: "Forbidden" } } };
  await mockSupabase(page, {
    subscriptions: [SUBSCRIPTION],
    scan_results: SCAN_RESULT_ROWS.map((r) => ({ ...r, scans: { owner: OWNER_ID } })),
    scans: SCAN_ROWS.map((s) => ({ ...s, owner: OWNER_ID })),
    ticket_integrations: [],
    repo_connections: [],
  });
  const api = await mockApi(page, {
    ...triage,
    "GET /api/findings/accounts": {
      json: { accounts: [{ ownerId: TEST_USER.id, email: null, role: "owner", own: true }, { ownerId: OWNER_ID, email: "boss@example.com", role, own: false, ...(role === "developer" ? { ticketing: true } : {}) }] },
    },
  });
  await page.goto(`/dashboard/scans/${SCAN_ID}`);
  await expect(page.getByText("Shared with you by boss@example.com.")).toBeVisible();
  return api;
}

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("an auditor can read and print a team's report, with no buttons that would fail", async ({ page }) => {
  const api = await openAs(page, "auditor");
  await expect(page.getByText("Exposed .env file", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "↓ Download PDF" })).toBeVisible();
  for (const name of [/replay|rescan/i, /csv|json|sarif/i, /share/i, /mark as/i, /recheck|retest/i, /AI-tailored/i]) {
    await expect(page.getByRole("button", { name })).toHaveCount(0);
  }
  expect(api.calls.filter((c) => c.path.endsWith("/shares") || c.method !== "GET")).toEqual([]);
});

test("a developer can rescan and work on findings, but not export or share", async ({ page }) => {
  const api = await openAs(page, "developer");
  await expect(page.getByRole("button", { name: /replay|rescan/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /mark as/i }).first()).toBeVisible();
  // The owner's tracker counts, though this person has none of their own.
  await page.locator("summary", { hasText: "How to fix" }).first().click();
  await expect(page.getByRole("button", { name: /ticket/i }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /csv|json|sarif/i })).toHaveCount(0);
  expect(api.to("GET", `/api/scans/${SCAN_ID}/shares`)).toEqual([]);
});
