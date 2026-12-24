import { test, expect, type Page } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SCAN_ID, SCAN_RESULT_ROWS, SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { triageApi } from "./helpers/triage";

// The scan report's Threat Watch section (docs/THREAT-WATCH.md §5.6): the
// snapshot stored with the scan is read in the browser with the rest of
// scan_results. Every call is mocked.

const THREAT_WATCH = {
  schema: 1,
  status: "checked",
  evaluatedAt: "2026-10-04T09:05:00.000Z",
  threatsChecked: 3,
  serviceScanFailed: false,
  truncated: false,
  items: [
    {
      threatId: "t1",
      slug: "nemesiis",
      version: 2,
      name: "NemesIIS",
      severity: "critical",
      cves: ["CVE-2026-0001"],
      kev: true,
      verdict: "possibly_exposed",
      assets: [
        { kind: "web_host", key: "example.com", verdict: "possibly_exposed", confidence: "low", reason: "version_unknown", product: "IIS", version: null, packagedBy: null, note: null, feature: null },
      ],
    },
  ],
};

async function openWith(page: Page, threatWatch: unknown, plan = SUBSCRIPTION.plan) {
  const rows = SCAN_RESULT_ROWS.map((r) => (r.scan_id === SCAN_ID ? { ...r, results: { ...r.results, threat_watch: threatWatch } } : r));
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan }], scan_results: rows, scans: SCAN_ROWS, ticket_integrations: [], repo_connections: [] });
  await mockApi(page, { ...triageApi(), [`GET /api/scans/${SCAN_ID}/shares`]: { json: { shares: [] } } });
  await page.goto(`/dashboard/scans/${SCAN_ID}`);
  await expect(page.getByRole("heading", { name: "https://example.com", level: 1 })).toBeVisible();
}

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("the report lists the threats this scan matched, and the threat link is reachable from the keyboard", async ({ page }) => {
  await openWith(page, THREAT_WATCH);
  const section = page.getByRole("region", { name: "// threat watch" });
  await expect(section.getByText(/checked against 3 published threats on 4 Oct 2026/)).toBeVisible();
  await expect(section.getByText("Known exploited")).toBeVisible();
  await expect(section.getByText(/We can see IIS, but not which version/)).toBeVisible();

  const link = section.getByRole("link", { name: "NemesIIS" });
  await expect(link).toHaveAttribute("href", "/dashboard/threats/nemesiis");
  await link.focus();
  await expect(link).toBeFocused();
});

test("nothing matched is said with its caveat, and a scan from before this has no section", async ({ page }) => {
  await openWith(page, { ...THREAT_WATCH, items: [] });
  await expect(page.getByText(/No published Threat Watch threats matched what this scan saw\. That isn't proof/)).toBeVisible();

  await openWith(page, undefined);
  await expect(page.getByRole("region", { name: "// threat watch" })).toHaveCount(0);
});

test("below Pro the section offers the plan instead of the answers", async ({ page }) => {
  await openWith(page, THREAT_WATCH, "basic");
  await expect(page.getByText("Threat Watch answers for this site are on Pro")).toBeVisible();
  await expect(page.getByRole("link", { name: "NemesIIS" })).toHaveCount(0);
});
