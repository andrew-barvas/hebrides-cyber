import { test, expect, type Page } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// What the agent says about a device's protections, and how to put them right.
const item = (id: string, label: string, state: string, detail: string | null = null, fix: string | null = null) => ({ id, label, state, detail, fix });
const device = (id: string, name: string, over = {}) => ({
  id, name, token_prefix: "hcd_abcdefgh", created_at: "2026-12-01T00:00:00Z", revoked_at: null, last_seen_at: "2026-12-28T06:00:00Z", hostname: name.toUpperCase(),
  os: { family: "windows", name: "Microsoft Windows 11 Pro", version: "10.0.26200" }, agent_version: "1.0.0", status: "passes", token_notice: null,
  evaluation: { summary: "Meets the 14-day rule.", overdue: [], dueSoon: [], gaps: [] }, match: null, matched_at: null, posture: null, ...over,
});
const posture = {
  problem_count: 2,
  items: [
    item("disk_encryption", "Disk encryption", "unknown"),
    item("firewall", "Firewall", "problem", "Windows Firewall is off for these networks: public", "Turn the firewall on for every network, including public ones."),
    item("antivirus", "Malware protection", "ok", "Microsoft Defender"),
    item("disk_space", "Disk space", "problem", "C: is 96% full", "Free some space or add more."),
  ],
  administrators: 2, started_at: "2026-12-20T08:00:00Z", restart_needed: false,
  disks: [{ name: "C:", total_mb: 243186, used_percent: 96 }],
  open_ports: [{ protocol: "tcp", port: 135, program: "svchost" }, { protocol: "tcp", port: 445, program: "System" }],
};
const overflow = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`a device's protection problems and fixes show at ${width}px`, async ({ page, context }) => {
    await signIn(context);
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "pro", status: "active" }], scans: [] });
    await mockApi(page, {
      "GET /api/agent/devices": () => ({ json: { enabled: true, devices: [device("d1", "Reception PC", { posture }), device("d2", "Studio Mac", { os: { family: "macos", name: "macOS", version: "26.1" } })] } }),
      "GET /api/agent/history": () => ({ json: { days: [] } }),
    });
    await page.setViewportSize({ width, height: 800 });
    await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
    await page.goto("/dashboard/cyber-essentials/devices");

    await expect(page.getByText("The firewall is off")).toBeVisible();
    await expect(page.getByText(/from the 1 device with a recent report/)).toBeVisible();
    const row = page.getByRole("region", { name: "Devices" }).getByRole("listitem").filter({ hasText: "Reception PC" });
    await expect(row.getByText("2 protection problems: Firewall, Disk space.")).toBeVisible();
    await row.getByRole("button", { name: "Details" }).click();
    await expect(row.getByText("Turn the firewall on for every network, including public ones.")).toBeVisible();
    await expect(row.getByText("Couldn't check")).toBeVisible();
    await expect(row.getByText(/135 \(svchost\), 445 \(System\)\. A firewall may still refuse them\./)).toBeVisible();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/protection-${width}.png`, fullPage: true });
    expect(await overflow(page)).toBeLessThanOrEqual(0);
  });
}
