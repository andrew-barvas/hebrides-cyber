import { test, expect } from "@playwright/test";
import { signIn, ACCESS_TOKEN } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";

// The supplier register (/dashboard/suppliers): add a supplier, then record a
// review of one that is due. Every API call is mocked; no real Supabase.

const ID = "77777777-7777-4777-8777-777777777777";
const HOST = { id: ID, name: "Old Host", service: "Hosting", reaches: ["systems"], importance: "high", contract_terms: null, certificates: [{ name: "ISO 27001", expiresOn: "2020-01-01" }], notes: null, last_reviewed_on: "2019-01-01", review_every_months: 12, next_review_on: "2020-01-01" };

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test("a Pro customer adds a supplier and records a review", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
  const api = await mockApi(page, {
    "GET /api/suppliers": { json: { suppliers: [HOST], enabled: true } },
    "POST /api/suppliers": (call) => ({ status: 201, json: { supplier: { ...HOST, next_review_on: null, ...(call.body as object), id: "88888888-8888-4888-8888-888888888888" } } }),
    [`PATCH /api/suppliers/${ID}`]: (call) => ({ json: { supplier: { ...HOST, ...(call.body as object), next_review_on: "2099-01-01" } } }),
  });

  await page.goto("/dashboard/suppliers");
  const main = page.locator("#main-content");
  await expect(main.getByText("Review due 1 January 2020")).toBeVisible();
  await expect(main.getByText("ISO 27001 ran out on 1 January 2020")).toBeVisible();

  await main.getByRole("button", { name: "Add a supplier" }).click();
  await main.getByLabel("Name", { exact: true }).fill("Acme Payroll");
  await main.getByLabel("Personal data").check();
  await main.getByRole("button", { name: "Add a certificate" }).click();
  await main.getByLabel("Certificate 1", { exact: true }).fill("SOC 2");
  await main.getByLabel("Certificate 1 runs out").fill("2099-06-01");
  await main.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("heading", { name: "Acme Payroll" })).toBeVisible();
  expect(api.to("POST", "/api/suppliers")[0].body).toMatchObject({ name: "Acme Payroll", reaches: ["personal_data"], certificates: [{ name: "SOC 2", expiresOn: "2099-06-01" }] });
  expect(api.to("POST", "/api/suppliers")[0].authorization).toBe(`Bearer ${ACCESS_TOKEN}`);

  await main.getByRole("listitem").filter({ hasText: "Old Host" }).getByRole("button", { name: "Reviewed today" }).click();
  await expect(main.getByText("Review due 1 January 2020")).toHaveCount(0);
});

test("a Basic customer sees the upgrade prompt, not the register", async ({ page }) => {
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "basic" }] });
  const api = await mockApi(page, {});
  await page.goto("/dashboard/suppliers");
  await expect(page.getByRole("heading", { name: "Suppliers", exact: true })).toBeVisible();
  expect(api.to("GET", "/api/suppliers")).toHaveLength(0);
});
