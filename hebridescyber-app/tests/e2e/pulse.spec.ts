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
  findings: { open: 41, critical: 2, high: 7, info: 0, knownExploited: 1, overdue: 4, inProgress: 5, accepted: 0, setAside: 0, complete: true },
  certificates: { expired: 1, expiringSoon: 2, unknown: 1 },
  uptime: { down: 1, monitored: 6, notKnown: 0 },
  threats: null,
  tests: null,
  change: {
    since: "2026-12-17T09:00:00.000Z",
    found: 2,
    fixed: 5,
    events: [{ kind: "found", host: "a-long-hostname.shop.example", checkId: "tls.old", severity: "high", title: "An old TLS version is still accepted", at: "2026-12-22T09:00:00.000Z" }],
  },
  timeToFix: { days: 90, cases: 12, medianDays: 6.4, bySeverity: { critical: { cases: 2, medianDays: 1.5 }, high: { cases: 4, medianDays: 5 }, medium: { cases: 6, medianDays: 12 }, low: { cases: 0, medianDays: null } } },
  assets: { known: 9, byKind: [{ kind: "web_host", known: 9, seenRecently: 7 }] },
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
    await page.getByText("2 found, 5 fixed in the last 7 days").click();
    await expect(page.getByText(/An old TLS version is still accepted/)).toBeVisible();
    await expect(page.getByText("And 6 more.")).toBeVisible();
    // No sideways scrolling.
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    if (process.env.PULSE_SHOTS) await page.screenshot({ path: `${process.env.PULSE_SHOTS}/pulse-${size.width}.png` });
  });
}

test("an account with tags can look at one client's part", async ({ page, context }) => {
  await signIn(context);
  await page.setViewportSize({ width: 360, height: 800 });
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: SCAN_ROWS });
  const tags = [{ id: "t1", name: "A client with rather a long name, Isles" }];
  const api = await mockApi(page, {
    "GET /api/emerging-threats": { json: { available: true, alerts: [] } },
    "GET /api/pulse": { json: { generatedAt: "2026-12-24T09:00:00.000Z", ...parts, filtered: true, attention: attentionList(parts), tags } },
  });
  await page.goto("/dashboard");
  await page.getByLabel("Tag").selectOption("t1");
  await expect(page.getByText(/Only what carries the chosen tag/)).toBeVisible();
  await expect(page.getByText(/show everything/)).toBeVisible();
  await expect.poll(() => api.to("GET", "/api/pulse").length).toBeGreaterThan(1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
});
