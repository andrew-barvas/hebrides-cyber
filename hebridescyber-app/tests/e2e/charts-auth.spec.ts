import { test, expect, type Page } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// The device overview (AG-14) and Threat Watch's trend charts. Every reply is
// made up; the counting is tested in tests/db/deviceHistory.db.test.ts.

const update = (key: string, title: string) => ({ kind: "pending_update", key, title, severity: "critical", since: "2026-12-01", sinceBasis: "vendor_release", dueBy: "2026-12-15", overdue: true, detail: null });
const chrome = update("wu:a", "Google Chrome security update");
const windows = update("wu:b", "2026-12 Cumulative Update for Windows 11");
const device = (n: number, family: string, status: string, overdue: object[] = []) => ({
  id: `d${n}`, name: `Device ${n}`, token_prefix: "hcd_x", created_at: "2026-10-01T00:00:00Z", revoked_at: null, last_seen_at: "2026-12-27T08:00:00Z", hostname: `PC-${n}`,
  os: { family, name: family, version: "1" }, agent_version: "1.0.0", status, evaluation: { summary: "", overdue, dueSoon: [], gaps: [] }, match: null, matched_at: null,
});
const devices = [
  device(1, "windows", "fails", [chrome, windows]), device(2, "windows", "fails", [chrome]), device(3, "windows", "at_risk"), device(4, "windows", "passes"),
  device(5, "linux", "passes"), device(6, "linux", "stale", [windows]), device(7, "macos", "passes"),
];
const history = (n: number) =>
  Array.from({ length: n }, (_, i) => {
    const fails = Math.max(2, 5 - Math.floor((i * 4) / n));
    return { day: new Date(Date.UTC(2026, 11, 27) - (n - 1 - i) * 86_400_000).toISOString().slice(0, 10), fails, at_risk: 1, no_evidence: i % 9 === 0 ? 1 : 0, passes: 6 - fails, overdue: fails };
  });

async function open(page: Page, path: string, theme: "light" | "dark") {
  await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
  await page.goto(path);
}
const shot = (page: Page, name: string) => (process.env.SHOTS ? page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true }) : Promise.resolve());
const overflow = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test.beforeEach(async ({ page, context }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: [] });
});

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`the device overview fits ${width}px and reads out any day`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await mockApi(page, {
      "GET /api/agent/devices": () => ({ json: { devices, enabled: true } }),
      "GET /api/agent/history": (call) => ({ json: { days: history(Number(call.query.days)) } }),
    });
    await open(page, "/dashboard/cyber-essentials/devices", theme);
    const overview = page.getByRole("region", { name: "Overview" });
    const chart = overview.getByRole("slider", { name: /^Devices by status, each day/ });
    await expect(chart).toHaveAttribute("aria-valuemax", "30");
    await expect(overview.getByRole("img", { name: "Windows: 2 miss the 14-day rule, 1 updates due, 1 meet the rule" })).toBeVisible();
    // The silent Linux machine's old list doesn't count.
    await expect(overview.getByText("Google Chrome security update")).toBeVisible();
    await expect(overview.getByText("2 devices", { exact: true })).toBeVisible();

    await overview.getByRole("button", { name: "90 days" }).click();
    await expect(chart).toHaveAttribute("aria-valuemax", "90");
    await chart.focus();
    await page.keyboard.press("Home");
    await expect(chart).toHaveAttribute("aria-valuetext", /^29 Sept?: 5 miss the 14-day rule/);
    expect(await overflow(page)).toBeLessThanOrEqual(0);
    await shot(page, `devices-${width}`);
  });
}

test("Threat Watch trends are drawn above their table", async ({ page }) => {
  const month = (m: string, fixed: number, fixedInTime: number, openExposedAtEnd: number, partial = false) => ({ month: m, partial, fixed, fixedInTime, percentInTime: fixed ? Math.round((fixedInTime / fixed) * 100) : null, medianTimeToFixMs: 4 * 86_400_000, openExposedAtEnd });
  await mockApi(page, {
    "GET /api/threats": () => ({ json: { enabled: true, threats: [] } }),
    "GET /api/threats/trends": () => ({ json: { trends: [month("2026-07", 3, 1, 14), month("2026-08", 6, 3, 12), month("2026-09", 5, 4, 9), month("2026-10", 9, 7, 7), month("2026-11", 8, 8, 4), month("2026-12", 4, 4, 3, true)] } }),
  });
  await open(page, "/dashboard/threats/report", "dark");
  const open6 = page.getByRole("slider", { name: /^Open and Exposed at month end/ });
  await expect(open6).toHaveAttribute("aria-valuetext", "Dec 2026 so far: 3 open and exposed");
  await expect(page.getByRole("slider", { name: /^Confirmed fixes/ })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Median time to fix" })).toBeVisible();
  await shot(page, "trends-1280");
});
