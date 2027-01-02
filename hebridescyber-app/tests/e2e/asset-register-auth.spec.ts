import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// Asset register phase 1 (docs/ASSET-REGISTER.md §8): from the Assets page's
// Register tab to an asset's detail and a criticality edit, by keyboard alone;
// a revoked device retired; a viewer's read-only detail. playwright.config.ts
// turns ASSET_REGISTER_ENABLED on. Every API call is mocked; no real Supabase.

const SHOP_ID = "eeeeeeee-0000-4000-8000-000000000001";
const LAPTOP_ID = "eeeeeeee-0000-4000-8000-000000000002";

const evidence = { value: "yes", basis: "evidence", conflict: false, evidenceAt: "2026-12-12T00:00:00Z" };
const unknownFacing = { value: "unknown", basis: "none", conflict: false, evidenceAt: null };

const listRow = (over: Record<string, unknown> = {}) => ({
  id: SHOP_ID,
  kind: "web_host",
  asset_key: "shop.example",
  label: "shop.example",
  display_name: null,
  criticality: "normal",
  environment: "production",
  status: "active",
  status_reason: "seen",
  reappeared_at: null,
  responsible_label: null,
  last_seen_at: "2026-12-12T00:00:00Z",
  context_updated_at: null,
  seen_by: ["monitored_target", "scan_inventory"],
  internet_facing: evidence,
  ownership: "confirmed",
  last_test: { on: "2026-11-05", retestedOn: null },
  ...over,
});

const list = (assets: unknown[]) => ({
  assets,
  nextCursor: null,
  summary: { byKind: { web_host: 1, device: 1, kit_item: 0 }, unknown: 1, unassigned: 2, noCriticality: 2 },
  kinds: ["web_host", "device", "kit_item"],
  role: "owner",
  readOnly: false,
  kindsComplete: true,
});

const detail = (asset: Record<string, unknown>, over: Record<string, unknown> = {}) => ({
  asset: {
    id: SHOP_ID,
    kind: "web_host",
    asset_key: "shop.example",
    label: "shop.example",
    display_name: null,
    criticality: "normal",
    environment: "production",
    internet_facing_manual: null,
    internet_facing_note: null,
    status: "active",
    status_reason: "seen",
    reappeared_at: null,
    responsible_user: null,
    responsible_name: null,
    first_seen_at: "2026-11-01T00:00:00Z",
    last_seen_at: "2026-12-12T00:00:00Z",
    notes: null,
    retired_at: null,
    ...asset,
  },
  internet_facing: evidence,
  ownership: "confirmed",
  responsible_label: null,
  sources: [{ source: "monitored_target", discovered_via: null, first_linked_at: "2026-11-01T00:00:00Z", last_seen_at: null, removed_at: null, removed_reason: null }],
  events: [{ id: 1, at: "2026-11-01T00:00:00Z", kind: "first_seen", from_value: null, to_value: null, actor: null, detail: null }],
  editable: ["criticality", "environment", "internet_facing", "status", "responsible", "display_name", "notes"],
  people: [],
  known: { kind: "web_host", host: null },
  role: "owner",
  ...over,
});

const laptop = listRow({ id: LAPTOP_ID, kind: "device", asset_key: `device:${LAPTOP_ID}`, label: "Reception PC", status: "unknown", status_reason: "source_removed", seen_by: [], internet_facing: unknownFacing });

const estateMap = {
  domains: [
    {
      domain: "shop.example",
      hosts: [
        {
          host: "shop.example",
          kind: "domain",
          firstSeenAt: "2026-11-01T00:00:00Z",
          lastSeenAt: "2026-12-12T00:00:00Z",
          web: { statusCode: 200, title: "Shop", webserver: "nginx", url: "https://shop.example" },
          certificate: null,
          exposedPorts: [],
          openFindings: { critical: 0, high: 2, medium: 1, low: 0, info: 0 },
          scanId: null,
        },
      ],
    },
  ],
  totals: { hosts: 1, live: 1, certificatesExpiringSoon: 0, withCriticalOrHigh: 1 },
};

function watchCsp(page: Page): string[] {
  const violations: string[] = [];
  page.on("console", (m) => {
    if (/content security policy|refused to (execute|load)/i.test(m.text())) violations.push(m.text());
  });
  return violations;
}

async function tabTo(page: Page, target: ReturnType<Page["getByRole"]>) {
  for (let i = 0; i < 120 && !(await target.evaluate((el) => el === document.activeElement).catch(() => false)); i++) await page.keyboard.press("Tab");
  await expect(target).toBeFocused();
}

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("an owner reaches an asset from the Assets page and changes its criticality by keyboard alone", async ({ page }) => {
  const violations = watchCsp(page);
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], monitored_targets: [] });
  let criticality = "normal";
  const api = await mockApi(page, {
    "GET /api/findings/accounts": { json: { accounts: [{ ownerId: "me", email: null, role: "owner", own: true }] } },
    // The real /api/estate/map shape: the Assets page's estate map reads it too.
    "GET /api/estate/map": { json: estateMap },
    "GET /api/asset-register": () => ({ json: list([listRow({ criticality }), laptop]) }),
    [`GET /api/asset-register/${SHOP_ID}`]: () => ({ json: detail({ criticality }) }),
    [`PATCH /api/asset-register/${SHOP_ID}`]: (call) => {
      criticality = (call.body as { criticality: string }).criticality;
      return { json: { ok: true, changed: true } };
    },
  });

  await page.goto("/dashboard/assets");
  const tab = page.getByRole("navigation", { name: "Assets views" }).getByRole("link", { name: "Register" });
  await tabTo(page, tab);
  await page.keyboard.press("Enter");

  await expect(page).toHaveURL(/\/dashboard\/assets\/register$/);
  await expect(page.getByRole("heading", { level: 1, name: "Asset register" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Assets views" }).getByRole("link", { name: "Register" })).toHaveAttribute("aria-current", "page");
  const table = page.getByRole("table");
  const reception = table.getByRole("row", { name: /Reception PC/ });
  await expect(reception.getByText("Unknown").first()).toBeVisible();
  await expect(table.getByRole("row", { name: /shop\.example/ }).getByText("3", { exact: true })).toBeVisible();
  expect(api.to("GET", "/api/asset-register")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  const shop = table.getByRole("link", { name: "shop.example" });
  await tabTo(page, shop);
  await page.keyboard.press("Enter");

  await expect(page).toHaveURL(new RegExp(`/dashboard/assets/register/${SHOP_ID}$`));
  await expect(page.getByRole("heading", { level: 1, name: "shop.example" })).toBeVisible();
  const select = page.getByLabel("Criticality");
  await tabTo(page, select);
  await page.keyboard.press("ArrowDown"); // Normal -> High
  await expect(select).toHaveValue("high");
  await tabTo(page, page.getByRole("button", { name: "Save changes" }));
  await page.keyboard.press("Enter");

  await expect(page.getByText("Saved.")).toBeVisible();
  expect(api.to("PATCH", `/api/asset-register/${SHOP_ID}`)[0].body).toEqual({ criticality: "high" });
  await expect(page.getByLabel("Criticality")).toHaveValue("high");
  await expect(page.getByText(/\bsafe\b/i)).toHaveCount(0);
  expect(violations).toEqual([]);
});

for (const width of [1280, 375]) {
  test(`the register downloads as CSV with the session, at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
    await mockApi(page, {
      "GET /api/findings/accounts": { json: { accounts: [{ ownerId: "me", email: null, role: "owner", own: true }] } },
      "GET /api/asset-register": () => ({ json: list([listRow(), laptop]) }),
    });
    let authorization: string | undefined;
    await page.route(/\/api\/asset-register\?.*format=csv/, (route) => {
      authorization = route.request().headers()["authorization"];
      return route.fulfill({ status: 200, contentType: "text/csv", headers: { "Content-Disposition": 'attachment; filename="asset-register.csv"' }, body: "name\r\nshop.example\r\n" });
    });
    await page.goto("/dashboard/assets/register");
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download CSV" }).click()]);
    expect(download.suggestedFilename()).toBe("asset-register.csv");
    expect(authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    if (process.env.SHOT_DIR) await page.screenshot({ path: `${process.env.SHOT_DIR}/register-${width}.png` });
  });
}

test("a revoked device is offered Retire, and retiring it keeps its history", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  let status = "unknown";
  const api = await mockApi(page, {
    [`GET /api/asset-register/${LAPTOP_ID}`]: () => ({
      json: detail(
        { id: LAPTOP_ID, kind: "device", asset_key: `device:${LAPTOP_ID}`, label: "Reception PC", status, status_reason: status === "unknown" ? "source_removed" : null, retired_at: status === "retired" ? "2026-12-14T00:00:00Z" : null },
        { internet_facing: unknownFacing, sources: [], known: { kind: "device", device: { hostname: "RECEPTION-PC", os_name: "Windows", os_version: "11", revoked_at: "2026-12-10T00:00:00Z" } } }
      ),
    }),
    [`PATCH /api/asset-register/${LAPTOP_ID}`]: (call) => {
      status = (call.body as { status: string }).status;
      return { json: { ok: true, changed: true } };
    },
  });

  await page.goto(`/dashboard/assets/register/${LAPTOP_ID}`);
  await expect(page.getByText(/agent was revoked or removed\. If it's gone, retire it\./)).toBeVisible();
  const retire = page.getByRole("button", { name: "Retire" });
  await retire.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Reactivate" })).toBeVisible();
  expect(api.to("PATCH", `/api/asset-register/${LAPTOP_ID}`)[0].body).toEqual({ status: "retired" });
});

test("a viewer sees an asset's context but can't change it", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    [`GET /api/asset-register/${SHOP_ID}`]: { json: detail({}, { editable: [], people: null, role: "member", responsible_label: "ops@shop.example" }) },
  });
  await page.goto(`/dashboard/assets/register/${SHOP_ID}?account=aaaaaaaa-0000-4000-8000-000000000009`);
  await expect(page.getByText("You can view this asset but not change it.")).toBeVisible();
  await expect(page.getByLabel("Criticality")).toBeDisabled();
  await expect(page.getByRole("button", { name: "Save changes" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retire" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Back to the register" })).toHaveAttribute("href", "/dashboard/assets/register?account=aaaaaaaa-0000-4000-8000-000000000009");
  expect(api.calls.filter((c) => c.method !== "GET")).toEqual([]);
});
