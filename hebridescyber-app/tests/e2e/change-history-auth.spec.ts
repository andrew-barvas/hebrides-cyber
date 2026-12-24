import { test, expect, type Page } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { LATEST_SCAN, SCAN_ID, SCAN_RESULT_ROWS, SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { findingCard, openReport } from "./helpers/report";

// Screens added on 2026-12-24: Assets > Changes, the public scoring page, the
// API coverage and recheck parts of a scan report, a site's scan window, and
// the age of Threat Watch's sources. Each at a desktop and a phone width.

const WIDTHS = [1280, 375];

async function settled(page: Page, name: string, width: number) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/${name}-${width}.png`, fullPage: true });
}

for (const width of WIDTHS) {
  test.describe(`at ${width}px`, () => {
    test.use({ viewport: { width, height: 900 } });

    test("the scoring page explains the score", async ({ page }) => {
      await page.goto("/how-scoring-works");
      await expect(page.getByRole("heading", { level: 1, name: "How scoring works" })).toBeVisible();
      await settled(page, "scoring", width);
    });

    test.describe("signed in", () => {
      test.beforeEach(async ({ context }) => {
        await signIn(context);
      });

      test("Changes lists what changed, filters it, and names what wasn't checked", async ({ page }) => {
        await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
        await mockApi(page, {
          "GET /api/estate/history": {
            json: {
              days: 30,
              since: "2026-11-24T00:00:00Z",
              truncated: false,
              changes: [
                { site: "shop.example.com", at: "2026-12-20T00:00:00Z", kind: "port", text: "Port 8080 (http-alt) opened" },
                { site: "www.example.com", at: "2026-12-18T00:00:00Z", kind: "software", text: "nginx went from 1.24.0 to 1.26.2" },
              ],
              gaps: [{ site: "www.example.com", at: "2026-12-19T00:00:00Z", kinds: ["dns"] }],
            },
          },
        });
        await page.goto("/dashboard/assets/changes");
        await expect(page.getByText("Port 8080 (http-alt) opened")).toBeVisible();
        await expect(page.getByText("1 scan couldn't check everything")).toBeVisible();
        await settled(page, "changes", width);
        await page.getByLabel("Type of change").selectOption("software");
        await expect(page.getByText("Port 8080 (http-alt) opened")).toHaveCount(0);
        await expect(page.getByText("nginx went from 1.24.0 to 1.26.2")).toBeVisible();
      });

      test("a report shows which API endpoints were checked, and a recheck that couldn't look isn't called fixed", async ({ page }) => {
        await openReport(page, {
          [`POST /api/scans/${SCAN_ID}/retest-finding`]: { json: { scanId: "aaaaaaaa-0000-4000-8000-000000000009" } },
          "GET /api/scans/aaaaaaaa-0000-4000-8000-000000000009/retest-finding": { json: { outcome: "not_checked" } },
        });
        const [latest, ...older] = SCAN_RESULT_ROWS;
        const apiSpec = {
          status: "completed",
          findings: [],
          specSource: "stored",
          endpointsTested: 1,
          endpointsTotal: 2,
          coverage: [{ method: "GET", path: "/items", state: "checked" }, { method: "POST", path: "/orders", state: "skipped", reason: "It changes data." }],
        };
        await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: SCAN_ROWS, ticket_integrations: [], repo_connections: [], scan_results: [{ ...latest, results: { ...latest.results, apiSpec } }, ...older] });
        await page.reload();
        await page.getByText("See each endpoint").click();
        await expect(page.getByText("POST /orders")).toBeVisible();
        await expect(page.getByText("Not checked", { exact: true })).toBeVisible();

        const card = findingCard(page, "No SPF record");
        await card.getByRole("button", { name: "Check it's fixed" }).click();
        await expect(card.getByText(/^We couldn't recheck this/)).toBeVisible();
        await settled(page, "scan-report", width);
      });

      test("a site's scan window can be set", async ({ page }) => {
        await mockSupabase(page, {
          subscriptions: [SUBSCRIPTION],
          scans: [LATEST_SCAN],
          monitored_targets: [{ id: "33333333-0000-4000-8000-000000000001", target_url: "https://example.com", scan_window_start: "22:00:00", scan_window_end: "06:00:00", scan_window_tz: "Europe/London" }],
        });
        const api = await mockApi(page, { "POST /api/account/scan-windows": { json: { ok: true } } });
        await page.goto("/dashboard/assets");
        await page.getByRole("button", { name: /22:00 to 06:00, Europe\/London/ }).click();
        await page.getByLabel("Until").fill("07:00");
        await settled(page, "window", width);
        await page.getByRole("button", { name: "Save window" }).click();
        await expect.poll(() => api.to("POST", "/api/account/scan-windows").map((c) => c.body)).toEqual([{ targetUrl: "https://example.com", scanWindowStart: "22:00", scanWindowEnd: "07:00", scanWindowTz: "Europe/London" }]);
      });

      test("Threat Watch says how old its sources are", async ({ page }) => {
        await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency" }] });
        const at = new Date(Date.now() - 3 * 3_600_000).toISOString();
        await mockApi(page, {
          "GET /api/threats": { json: { threats: [] } },
          "GET /api/threats/coverage": {
            json: { complete: true, gaps: [], sources: [{ key: "exploited", at, state: "fresh" }, { key: "vendors", at: null, state: "unknown" }, { key: "answers", at, state: "fresh" }] },
          },
        });
        await page.goto("/dashboard/threats");
        const ages = page.getByRole("region", { name: "How up to date this is" });
        await expect(ages.getByText("3 hours ago")).toHaveCount(2);
        await expect(ages.getByText("Couldn't check")).toBeVisible();
        await settled(page, "sources", width);
      });
    });
  });
}
