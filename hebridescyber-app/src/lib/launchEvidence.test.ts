import { beforeEach, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { countOverdueFiles } = vi.hoisted(() => ({ countOverdueFiles: vi.fn() }));
vi.mock("./reportRetention", () => ({ countOverdueFiles }));
import { launchEvidence } from "./launchEvidence";

const NOW = new Date("2027-01-10T12:00:00Z");
const ago = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000).toISOString();
const ANN = "0a000000-0000-4000-8000-000000000001";

let db: MemoryDb;
beforeEach(() => {
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "");
  countOverdueFiles.mockReset().mockResolvedValue(0);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  db = memoryDb({ verifications: [], subscriptions: [], monitored_targets: [], scans: [], users: [], audit_logs: [], notices: [] });
});
const one = async (id: string) => (await launchEvidence(db.client, NOW)).find((c) => c.id === id)!;

/** Ann has a paid plan and proved a site this many hours ago. */
function proved(hours: number, domain = "shop.example", planHours = 1000) {
  if (db.rows("subscriptions").length === 0) db.rows("subscriptions").push({ id: "s1", owner: ANN, plan: "basic", status: "active", source: "stripe", stripe_subscription_id: "sub_1", created_at: ago(planHours) });
  db.rows("verifications").push({ id: `v-${domain}`, owner: ANN, domain, verified_at: ago(hours), expires_at: ago(-1000) });
  db.rows("monitored_targets").push({ id: `t-${domain}`, owner: ANN, target_url: `https://${domain}` });
}
const scanned = (hours: number, over: object = {}) => db.rows("scans").push({ id: `c${db.rows("scans").length}`, owner: ANN, target_url: "https://shop.example", status: "completed", completed_at: ago(hours), ...over });

it("has seen nothing yet on a new site, and says so for each", async () => {
  const checks = await launchEvidence(db.client, NOW);
  expect(checks.map((c) => [c.id, c.status])).toEqual([["scanned", "todo"], ["bought", "todo"], ["grace", "todo"], ["terms", "todo"], ["export", "todo"], ["files", "todo"]]);
  for (const c of checks.filter((c) => c.id !== "files")) expect(c.detail).toMatch(/not seen yet/i);
});

it("sees a proved site on a plan scanned within a day", async () => {
  proved(50);
  scanned(30);
  expect(await one("scanned")).toMatchObject({ status: "done", detail: expect.stringContaining("1 ") });
});

it("names a site that wasn't scanned within a day, even if it was scanned later", async () => {
  proved(50);
  expect(await one("scanned")).toMatchObject({ status: "todo", detail: expect.stringContaining("shop.example") });
  scanned(10);
  expect(await one("scanned")).toMatchObject({ status: "todo", detail: expect.stringContaining("shop.example") });
});

it("doesn't count a scan that failed, or another customer's", async () => {
  proved(50);
  scanned(40, { status: "failed" });
  scanned(40, { owner: "someone-else" });
  expect(await one("scanned")).toMatchObject({ status: "todo", detail: expect.stringContaining("shop.example") });
});

it("gives a new proof its day, and counts from the plan when that came later", async () => {
  proved(5);
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
  db.rows("verifications")[0].verified_at = ago(500);
  db.rows("subscriptions")[0].created_at = ago(5);
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
});

it("leaves out a site already being scanned when it was proved again, one no longer watched, one whose proof ran out, and one without a plan", async () => {
  proved(50);
  scanned(200);
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
  db.rows("scans").length = 0;
  db.rows("monitored_targets").length = 0;
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
  db.rows("monitored_targets").push({ id: "t", owner: ANN, target_url: "https://shop.example" });
  db.rows("verifications")[0].expires_at = ago(1);
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
  db.rows("verifications")[0].expires_at = ago(-1000);
  db.rows("subscriptions")[0].status = "past_due";
  expect((await one("scanned")).detail).toMatch(/not seen yet/i);
});

it("needs both a plan bought through Stripe and one cancelled", async () => {
  db.rows("subscriptions").push({ id: "g", owner: "o2", status: "active", source: "admin", stripe_subscription_id: null, created_at: ago(9) });
  expect((await one("bought")).detail).toMatch(/not seen yet/i);
  db.rows("subscriptions").push({ id: "a", owner: ANN, status: "active", source: "stripe", stripe_subscription_id: "sub_1", created_at: ago(9) });
  expect(await one("bought")).toMatchObject({ status: "todo", detail: expect.stringMatching(/1 bought.*none cancelled/i) });
  db.rows("subscriptions").push({ id: "b", owner: "o3", status: "cancelled", source: "stripe", stripe_subscription_id: "sub_2", created_at: ago(9) });
  expect(await one("bought")).toMatchObject({ status: "done", detail: expect.stringMatching(/refund/i) });
});

it("sees a failed card start its grace period, but not another billing message", async () => {
  db.rows("notices").push({ id: "n1", kind: "billing", title: "Your payment didn't go through, so your scans have paused", created_at: ago(9) });
  expect((await one("grace")).status).toBe("todo");
  db.rows("notices").push({ id: "n2", kind: "billing", title: "Your payment didn't go through. Your plan carries on until 17 January 2027", created_at: ago(8) });
  expect(await one("grace")).toMatchObject({ status: "done", detail: expect.stringContaining("10 January 2027") });
});

it("sees acceptance recorded at sign-up, and says how many new accounts have none", async () => {
  db.rows("users").push({ id: "u1", created_at: ago(20), terms_version: null }, { id: "old", created_at: "2026-11-01T00:00:00Z", terms_version: null });
  expect(await one("terms")).toMatchObject({ status: "todo", detail: expect.stringContaining("1 of 1") });
  db.rows("users").push({ id: "u2", created_at: ago(10), terms_version: "2026-12-18" });
  db.rows("audit_logs").push({ id: "a0", action: "account.terms_accepted", metadata: { where: "prompt" }, created_at: ago(10) });
  expect((await one("terms")).status).toBe("todo");
  db.rows("audit_logs").push({ id: "a1", action: "account.terms_accepted", metadata: { where: "sign_up" }, created_at: ago(10) });
  expect(await one("terms")).toMatchObject({ status: "done", detail: expect.stringContaining("1 of 2") });
});

it("sees a customer export their data", async () => {
  db.rows("audit_logs").push({ id: "a1", action: "account.data_exported", metadata: {}, created_at: ago(9) });
  expect(await one("export")).toMatchObject({ status: "done", detail: expect.stringContaining("10 January 2027") });
});

it.each([["verifications", "scanned"], ["subscriptions", "scanned"], ["monitored_targets", "scanned"], ["scans", "scanned"], ["subscriptions", "bought"], ["notices", "grace"], ["users", "terms"], ["audit_logs", "terms"], ["audit_logs", "export"]])("couldn't check when %s can't be read (%s)", async (table, id) => {
  proved(50);
  db.fail({ table, op: "select", message: "down" });
  expect(await one(id)).toMatchObject({ status: "unknown" });
});

it("sees whether old report PDFs are really being deleted", async () => {
  expect(await one("files")).toMatchObject({ status: "todo", detail: expect.stringContaining("storage isn't connected") });
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "conn");
  expect(await one("files")).toMatchObject({ status: "done", detail: expect.stringContaining("None kept past 90 days") });
  countOverdueFiles.mockResolvedValue(3);
  expect(await one("files")).toMatchObject({ status: "todo", detail: expect.stringContaining("3 kept past 90 days") });
  countOverdueFiles.mockRejectedValue(new Error("down"));
  expect(await one("files")).toMatchObject({ status: "unknown" });
});
