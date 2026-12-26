import { test, expect } from "@playwright/test";
import { signIn } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// The Threat Watch exposures page (docs/THREAT-WATCH.md §3.8) by keyboard
// alone: filter, select, act on the selection, and come back to the same list
// from its link. Every API call is mocked; no real Supabase. The phone version
// is in threats.mobile.spec.ts.

const exposure = (n: number) => ({
  id: `eeeeeeee-0000-4000-8000-00000000000${n}`, assetId: `a${n}`, asset: { kind: "web_host", kindLabel: "Website", label: `s${n}.example.test` },
  threat: { slug: "nemesiis", name: "NemesIIS", severity: "critical", kev: true, epss: 0.99 },
  verdict: "exposed", verdictLabel: "Exposed", confidence: "high", confidenceLabel: "High", confidenceText: "We read the version.", reason: "version_in_range", reasonText: "The version is affected.", caveat: null, evidence: { source: "web_scan", observed: { product: "IIS", version: "10.0" }, ruleId: "web-iis", catalogueVersion: 1, observedAt: "2026-12-13T00:00:00Z" },
  status: "open", statusLabel: "Open", workStatus: "open", workStatusLabel: "Open", awaitingApproval: false, mitigated: false, priority: { score: 90 - n, reason: "Critical severity, KEV listed" },
  context: { criticality: "high", environment: "production", tags: [] }, assignee: null, dueAt: "2026-12-27T00:00:00Z", overdue: false, checkError: null,
  firstSeenAt: "2026-12-13T00:00:00Z", lastCheckedAt: "2026-12-14T06:00:00Z", lastChangedAt: "2026-12-13T00:00:00Z",
});

test("filter and bulk select work by keyboard alone, and the link keeps the list", async ({ context, page }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro" }] });
  const api = await mockApi(page, {
    "GET /api/findings/accounts": { json: { accounts: [] } },
    "GET /api/threats/views": { json: { views: [] } },
    "GET /api/threats/exposures/options": {
      json: { threats: [{ slug: "nemesiis", name: "NemesIIS" }], tags: [], people: [{ id: "u2", email: "sam@example.test", role: "developer" }], viewerId: "u1", rights: { act: true, tag: true, manageTags: true, context: true, devices: true } },
    },
    "GET /api/threats/exposures": { json: { exposures: [exposure(1), exposure(2)], nextCursor: null, total: 2, groups: null } },
    "POST /api/threats/exposures/bulk": { json: { results: [1, 2].map((n) => ({ id: exposure(n).id, ok: true, changed: true })), changed: 2, failed: 0 } },
  });
  await page.goto("/dashboard/threats/exposures");
  await expect(page.getByText("2 exposures")).toBeVisible();

  await page.getByRole("button", { name: "Filters" }).focus();
  await page.keyboard.press("Enter");
  const form = page.getByRole("form", { name: "Filters" });
  // Tab reaches the first field, and Space ticks a box.
  await expect(form).toBeVisible();
  for (let i = 0; i < 12 && !(await form.getByLabel("Asset name starts with").evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(form.getByLabel("Asset name starts with")).toBeFocused();
  await page.keyboard.type("s");
  await form.getByRole("checkbox", { name: "Exposed", exact: true }).focus();
  await page.keyboard.press("Space");
  const asked = page.waitForRequest((r) => r.url().includes("/api/threats/exposures?") && r.url().includes("verdict=exposed"));
  await page.keyboard.press("Enter");
  expect(new URL((await asked).url()).searchParams.get("q")).toBe("s");
  await expect(page.getByRole("list", { name: "Filters in use" })).toContainText("Verdict: Exposed");
  await expect(page).toHaveURL(/verdict=exposed&q=s$/);

  await page.getByRole("checkbox", { name: "Select all 2 shown" }).focus();
  await page.keyboard.press("Space");
  const bar = page.getByRole("region", { name: "Bulk actions" });
  await expect(bar.getByText("2 selected")).toBeVisible();
  await bar.getByRole("button", { name: "Assign" }).focus();
  await page.keyboard.press("Enter");
  await bar.getByLabel("Who's fixing them").focus();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(bar.getByText("2 assigned.")).toBeVisible();
  expect(api.to("POST", "/api/threats/exposures/bulk")[0].body).toEqual({ action: "assign", assignee: "u2", ids: [exposure(1).id, exposure(2).id] });

  const again = page.waitForRequest((r) => r.url().includes("/api/threats/exposures?") && r.url().includes("verdict=exposed"));
  await page.reload();
  expect(new URL((await again).url()).searchParams.get("q")).toBe("s");
});
