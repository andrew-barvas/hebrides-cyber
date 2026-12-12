import { test, expect } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// Kit Watch (/dashboard/cyber-essentials/kit): list office kit, see an
// actively exploited flaw with what to do, and record the update date as
// Cyber Essentials patch evidence. Every API call is mocked; no real Supabase.

const ITEM_ID = "77777777-7777-4777-8777-777777777777";
const ALERT_ID = "88888888-8888-4888-8888-888888888888";

const CATALOGUE = [
  {
    id: "fortinet-fortigate",
    name: "Fortinet FortiGate firewall (FortiOS)",
    vendor: "Fortinet",
    category: "firewall_vpn",
    checks: { kev: true, eol: true },
    model: null,
    version: { label: "FortiOS version", placeholder: "7.4.3", hint: "Log in to the FortiGate: the version is on the dashboard." },
    notChecked: null,
    cloud: false,
  },
  {
    id: "draytek-vigor",
    name: "DrayTek Vigor router",
    vendor: "DrayTek",
    category: "router",
    checks: { kev: true, eol: false },
    model: { label: "Model", placeholder: "Vigor 2865" },
    version: { label: "Firmware version", placeholder: "4.4.5.1", hint: "On the dashboard's System Information panel." },
    notChecked: null,
    cloud: false,
  },
];
const CATEGORIES = [
  { id: "firewall_vpn", label: "Firewall or VPN" },
  { id: "router", label: "Router" },
];

const alert = (patchedOn: string | null) => ({
  id: ALERT_ID,
  cveId: "CVE-2024-21762",
  confidence: "affected",
  vulnerabilityName: "Fortinet FortiOS Out-of-Bound Write Vulnerability",
  ransomware: true,
  kevDateAdded: "2024-02-09",
  matchedAt: "2026-11-30T09:00:00Z",
  detectedVersion: "7.2.4",
  state: patchedOn ? "patched" : "open",
  daysOpen: 3,
  daysToPatch: patchedOn ? 2 : null,
  patchedOn,
  note: patchedOn ? "Updated by our IT provider" : null,
  clearedAt: null,
  why: "You told us Office firewall is Fortinet FortiGate firewall (FortiOS) version 7.2.4, which is inside the version range listed as vulnerable.",
  steps: ["Update the firmware from the FortiGate's System > Firmware page.", "Then come back here, mark the alert updated and enter the new version."],
});

const item = (patchedOn: string | null) => ({
  id: ITEM_ID,
  name: "Office firewall",
  product: "Fortinet FortiGate firewall (FortiOS)",
  catalogueId: "fortinet-fortigate",
  category: "firewall_vpn",
  categoryLabel: "Firewall or VPN",
  otherName: null,
  label: "Office firewall",
  model: null,
  version: patchedOn ? "7.2.9" : "7.2.4",
  quantity: 1,
  notes: null,
  createdAt: "2026-11-30T09:00:00Z",
  versionUpdatedAt: null,
  checkStatus: "checked",
  checkNote: null,
  checkedAt: "2026-12-03T06:00:00Z",
  eol: null,
  alerts: [alert(patchedOn)],
});

const view = (items: unknown[], patched = false) => ({
  enabled: true,
  items,
  devices: { total: 0, groups: [] },
  evidence: {
    itemsTracked: items.length,
    itemsChecked: items.length,
    itemsNeedingDetail: 0,
    openAlerts: items.length && !patched ? 1 : 0,
    overdueAlerts: 0,
    patchedInWindow: patched ? 1 : 0,
    patchedLate: 0,
    medianDaysToPatch: patched ? 2 : null,
    unsupportedItems: 0,
    approachingItems: 0,
  },
  kevAvailable: true,
  catalogue: CATALOGUE,
  categories: CATEGORIES,
});

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("a Pro customer lists their firewall, sees the exploited flaw and records the fix", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  let stage: "empty" | "open" | "patched" = "empty";
  const api = await mockApi(page, {
    "GET /api/kit-watch": () => ({ json: stage === "empty" ? view([]) : view([item(stage === "patched" ? "2026-12-02" : null)], stage === "patched") }),
    "POST /api/kit-watch": () => {
      stage = "open";
      return { status: 201, json: { item: item(null) } };
    },
    [`PATCH /api/kit-watch/alerts/${ALERT_ID}`]: () => {
      stage = "patched";
      return { json: { item: item("2026-12-02") } };
    },
  });

  await page.goto("/dashboard/cyber-essentials/kit");
  await expect(page.getByRole("heading", { name: "Kit Watch" })).toBeVisible();
  await expect(page.getByText("Nothing listed yet")).toBeVisible();

  const form = page.getByRole("form", { name: "Add kit" });
  await form.getByLabel("What is it?").selectOption("fortinet-fortigate");
  await form.getByLabel("Your name for it (optional)").fill("Office firewall");
  await form.getByLabel("FortiOS version").fill("7.2.4");
  await form.getByRole("button", { name: "Add and check" }).click();

  await expect(page.getByText("1 actively exploited flaw")).toBeVisible();
  await expect(page.getByText(/inside the version range listed as vulnerable/)).toBeVisible();
  await expect(page.getByText("Open 3 days of 14")).toBeVisible();
  await expect(page.getByText(/System > Firmware page/)).toBeVisible();
  expect(api.to("POST", "/api/kit-watch")[0].body).toEqual({ catalogueId: "fortinet-fortigate", label: "Office firewall", version: "7.2.4", quantity: 1 });
  expect(api.to("POST", "/api/kit-watch")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  await page.getByRole("button", { name: "Mark updated" }).click();
  await page.getByLabel("Updated on").fill("2026-12-02");
  await page.getByLabel("New version (optional)").fill("7.2.9");
  await page.getByLabel("Note (optional)").fill("Updated by our IT provider");
  await page.getByRole("button", { name: "Save", exact: true }).click();

  await expect(page.getByText("No known actively exploited issues")).toBeVisible();
  await expect(page.getByText("Patch history (1)")).toBeVisible();
  await expect(page.getByText("median, 1 of 1 within 14 days")).toBeVisible();
  expect(api.to("PATCH", `/api/kit-watch/alerts/${ALERT_ID}`)[0].body).toEqual({ patchedOn: "2026-12-02", version: "7.2.9", note: "Updated by our IT provider" });
  await expect(page.getByText(/\bsafe\b|\bsecure\b/i)).toHaveCount(0);
});

test("a Basic customer sees the upgrade prompt, not Kit Watch", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  const api = await mockApi(page, {});
  await page.goto("/dashboard/cyber-essentials/kit");
  await expect(page.getByRole("heading", { name: "Kit Watch" })).toBeVisible();
  await expect(page.getByRole("form", { name: "Add kit" })).toHaveCount(0);
  expect(api.to("GET", "/api/kit-watch")).toHaveLength(0);
});
