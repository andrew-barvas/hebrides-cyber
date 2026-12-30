import { test, expect } from "@playwright/test";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// Connecting a cloud account, seeing what it has open to the internet, and
// following the link to those systems in the asset register.
const AZ = "aaaaaaaa-0000-4000-8000-000000000001";
const account = (over = {}) => ({ id: AZ, provider: "azure", label: "Production", validated_at: null, created_at: "2026-12-01T00:00:00Z", systems_status: "read", systems_checked_at: "2026-12-29T04:00:00Z", systems_found: 12, systems_unread: [], ...over });

for (const [width, theme] of [[1280, "dark"], [360, "light"]] as const) {
  test(`a cloud account can be connected and checked at ${width}px`, async ({ page, context }) => {
    await signIn(context);
    await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan: "agency", status: "active" }], scans: [] });
    const other = account({ id: "aaaaaaaa-0000-4000-8000-000000000002", provider: "aws", label: "Shop", systems_unread: ["aws-rds", "aws-s3"], systems_found: 1 });
    let accounts = [other];
    const saved: unknown[] = [];
    const looked: unknown[] = [];
    await mockApi(page, {
      "GET /api/account/cloud-credentials": () => ({ json: { credentials: accounts } }),
      "POST /api/account/cloud-credentials": (call) => {
        saved.push(call.body);
        accounts = [account(), other];
        return { json: { ok: true } };
      },
      "POST /api/account/cloud-systems": (call) => {
        looked.push(call.body);
        return { json: { status: "read", found: 12, unread: [] } };
      },
      "GET /api/account/aws-role-credential": () => ({ json: { roles: [], platformAccountId: "111122223333" } }),
    });
    await page.setViewportSize({ width, height: 800 });
    await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
    await page.goto("/dashboard/integrations");

    const shop = page.getByRole("listitem").filter({ hasText: "Shop" });
    await expect(shop.getByText("1 internet-facing system, checked 29 December 2026")).toBeVisible();
    await expect(shop.getByText(/Not read: Amazon RDS, Amazon S3/)).toBeVisible();

    await page.getByRole("button", { name: "Add account" }).click();
    await expect(page.getByLabel("AWS policy")).toContainText("ec2:DescribeInstances");
    const card = page.locator("div").filter({ has: page.getByRole("heading", { name: "Cloud accounts" }) }).last().locator("..");
    if (process.env.SHOTS) await card.screenshot({ path: `${process.env.SHOTS}/cloud-add-${width}.png` });
    await page.getByLabel("Provider").selectOption("azure");
    await page.getByLabel("Label", { exact: true }).fill("Production");
    const ids = { "Tenant ID": "t", "Client ID": "c", "Client secret": "not-a-real-secret", "Subscription ID": "s" };
    for (const [label, value] of Object.entries(ids)) await page.getByLabel(label).fill(value);
    await page.getByRole("button", { name: "Save and check" }).click();
    await expect(page.getByText("Production: 12 internet-facing systems found.")).toBeVisible();
    expect(saved).toEqual([{ provider: "azure", label: "Production", credentials: { tenantId: "t", clientId: "c", clientSecret: "not-a-real-secret", subscriptionId: "s" } }]);
    expect(looked).toEqual([{ id: AZ }]);
    if (process.env.SHOTS) await card.screenshot({ path: `${process.env.SHOTS}/cloud-list-${width}.png` });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);

    const production = page.getByRole("listitem").filter({ hasText: "Production" });
    const list = page.waitForRequest((r) => r.url().includes("/api/asset-register?") && r.url().includes("seen_by=cloud_account"));
    await production.getByRole("link", { name: "View in Assets" }).click();
    await list;
    await expect(page.getByRole("combobox", { name: "Seen by" })).toHaveValue("cloud_account");
  });
}
