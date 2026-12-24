import { test, expect } from "@playwright/test";
import { attentionList, type PulseParts } from "../../src/lib/pulse";
import { SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Pulse, the first panel on the Overview (docs/PULSE.md), signed in with
// everything the page loads mocked. The numbers are the API's to get right
// (src/lib/pulse.test.ts); this checks the page shows them, says what couldn't
// be checked, and fits a phone.
const parts: PulseParts = {
  sites: { monitored: 6, checkedRecently: 5, notChecked: 1, foundNotMonitored: 3 },
  findings: { open: 41, critical: 2, high: 7, knownExploited: 1, overdue: 4, inProgress: 5, complete: true },
  certificates: { expired: 1, expiringSoon: 2, unknown: 1 },
  uptime: { down: 1, monitored: 6 },
  threats: null,
  tests: null,
  couldNotCheck: ["threats"],
};

for (const [name, size] of [["a computer", { width: 1280, height: 900 }], ["a phone", { width: 360, height: 800 }]] as const) {
  test(`Pulse leads the overview on ${name}`, async ({ page, context }) => {
    await signIn(context);
    await page.setViewportSize(size);
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: SCAN_ROWS });
    await mockApi(page, {
      "GET /api/emerging-threats": { json: { available: true, alerts: [] } },
      "GET /api/pulse": { json: { generatedAt: "2026-12-24T09:00:00.000Z", ...parts, attention: attentionList(parts) } },
    });
    await page.goto("/dashboard");

    const items = attentionList(parts);
    expect(items.length).toBeGreaterThan(3);
    for (const item of items.slice(0, 3)) await expect(page.getByText(item.text).first()).toBeVisible();
    await expect(page.getByText(/couldn.t (be )?check/i).first()).toBeVisible();
    // No sideways scrolling.
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    if (process.env.PULSE_SHOTS) await page.screenshot({ path: `${process.env.PULSE_SHOTS}/pulse-${size.width}.png` });
  });
}
