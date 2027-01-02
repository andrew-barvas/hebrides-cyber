// A page an on-call service didn't accept: kept, sent again, and never left
// open once the problem is fixed. And telling its owner, once.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { computeOncallDedupKey, resolveOncallAlerts, triggerOncallAlerts, triggerOncallNotice } from "./oncallAlerts";
import { MAX_A_RUN, deleteExpiredPages, sendWaitingPages, tellAboutPaging } from "./oncallWaiting";
import type { ScanReport } from "./scanReport";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { open, close, sendEmail } = vi.hoisted(() => ({ open: vi.fn(), close: vi.fn(), sendEmail: vi.fn() }));
vi.mock("./oncallIntegrations", () => ({ createPagerDutyIncident: open, createOpsgenieAlert: open, resolvePagerDutyIncident: close, resolveOpsgenieAlert: close }));
vi.mock("./email", async (orig) => ({ ...(await orig<object>()), sendEmail }));

const OWNER = "11111111-1111-4111-8111-111111111111";
const NOW = new Date("2027-01-01T12:00:00.000Z");
const ago = (minutes: number) => new Date(NOW.getTime() - minutes * 60_000).toISOString();
const later = ago(-60);
let db: MemoryDb;

const connection = (over: Record<string, unknown> = {}) => ({ id: "c1", owner: OWNER, provider: "pagerduty", pagerduty_routing_key: "rk", opsgenie_api_key: null, region: null, last_error: null, failing_since: null, failing_told_at: null, ...over });
const page = (key: string) => ({ dedupKey: key, summary: `Problem ${key}`, description: "d", severity: "critical", sourceUrl: "https://example.test", detailsUrl: "https://www.hebridescyber.co.uk/dashboard" });
const waiting = (key: string, over: Record<string, unknown> = {}) => ({ id: `w-${key}`, owner: OWNER, integration_id: "c1", dedup_key: key, action: "open", page: page(key), attempts: 1, version: `v-${key}`, expires_at: later, created_at: ago(20), ...over });
function seed(connections: Array<Record<string, unknown>>, rows: Array<Record<string, unknown>> = []) {
  db = memoryDb({ ticket_integrations: connections, oncall_waiting: rows, users: [{ id: OWNER, email: "owner@example.test" }] });
}
const report = (over: Partial<ScanReport> = {}): ScanReport => ({ scan_id: "s1", target_url: "https://example.test", status: "completed", created_at: ago(0), score: 40, findings: [], fixed_findings: [], critical_paths: [], ...over });
const finding = (check_id: string) => ({ check_id, severity: "critical", title: `Title ${check_id}`, detail: "d", remediation: null, status: "new" }) as ScanReport["findings"][number];
const fixed = (check_id: string) => ({ check_id, severity: "critical", title: "T" }) as NonNullable<ScanReport["fixed_findings"]>[number];
const key = (check: string) => computeOncallDedupKey(OWNER, "example.test", check);
const left = () => db.rows("oncall_waiting").map((r) => [r.dedup_key, r.action]);
const row = (i = 0) => db.rows("ticket_integrations")[i];
const refuse = { ok: false, error: "PagerDuty 503" };

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  open.mockReset().mockResolvedValue({ ok: true });
  close.mockReset().mockResolvedValue(true);
  sendEmail.mockReset().mockResolvedValue({ ok: true });
});

describe("when a scan finds something critical", () => {
  it("keeps nothing when the page is accepted, and clears earlier trouble", async () => {
    seed([connection({ last_error: "PagerDuty 503", failing_since: ago(30) })]);
    await triggerOncallAlerts(db.client, OWNER, report({ findings: [finding("a")] }));
    expect(left()).toEqual([]);
    expect(row()).toMatchObject({ last_error: null, failing_since: null });
  });

  it("keeps a page that wasn't accepted, and the rest without trying them, so a scan isn't held up", async () => {
    seed([connection()]);
    open.mockResolvedValue(refuse);
    await triggerOncallAlerts(db.client, OWNER, report({ findings: [finding("a"), finding("b")] }));
    expect(open).toHaveBeenCalledTimes(1);
    expect(left()).toEqual([[key("a"), "open"], [key("b"), "open"]]);
    expect(row()).toMatchObject({ last_error: "PagerDuty 503", failing_since: expect.any(String) });
  });

  it("still pages the other service", async () => {
    seed([connection(), connection({ id: "c2", provider: "opsgenie", pagerduty_routing_key: null, opsgenie_api_key: "og", region: "eu" })]);
    open.mockResolvedValueOnce(refuse);
    await triggerOncallAlerts(db.client, OWNER, report({ findings: [finding("a")] }));
    expect(open).toHaveBeenCalledTimes(2);
    expect(db.rows("oncall_waiting")).toEqual([expect.objectContaining({ integration_id: "c1" })]);
  });

  it("replaces a page that is waiting with its closing once the problem is fixed", async () => {
    seed([connection()], [waiting(key("a"))]);
    close.mockResolvedValue(false);
    await resolveOncallAlerts(db.client, OWNER, report({ fixed_findings: [fixed("a")] }));
    expect(left()).toEqual([[key("a"), "close"]]);
    expect(db.rows("oncall_waiting")[0].version).not.toBe(`v-${key("a")}`);
  });

  it("drops a page that is waiting when the problem is fixed and the closing is accepted", async () => {
    seed([connection()], [waiting(key("a"))]);
    await resolveOncallAlerts(db.client, OWNER, report({ fixed_findings: [fixed("a")] }));
    expect(left()).toEqual([]);
  });

  it("keeps a Threat Watch page for a day, and reports it as not sent", async () => {
    seed([connection()]);
    open.mockResolvedValue(refuse);
    const before = Date.now();
    expect(await triggerOncallNotice(db.client, OWNER, page("tw"))).toEqual({ sent: 0, errors: ["pagerduty: PagerDuty 503"] });
    const expires = Date.parse(db.rows("oncall_waiting")[0].expires_at as string);
    expect(expires - before).toBeGreaterThan(23 * 3_600_000);
    expect(expires - before).toBeLessThan(25 * 3_600_000);
  });

  it("never lets trouble saving reach the scan", async () => {
    seed([connection()]);
    open.mockResolvedValue(refuse);
    db.fail({ table: "oncall_waiting", op: "*", message: "down" });
    db.fail({ table: "ticket_integrations", op: "update", message: "down" });
    await expect(triggerOncallAlerts(db.client, OWNER, report({ findings: [finding("a")] }))).resolves.toBeUndefined();
  });
});

describe("sendWaitingPages", () => {
  it("opens and closes what was waiting, and clears the trouble", async () => {
    seed([connection({ last_error: "PagerDuty 503", failing_since: ago(30) })], [waiting("a"), waiting("b", { action: "close", page: null })]);
    expect(await sendWaitingPages(db.client, NOW)).toEqual({ sent: 2, failing: 0, errors: [] });
    expect(open).toHaveBeenCalledWith("rk", expect.objectContaining({ dedupKey: "a", summary: "Problem a" }));
    expect(close).toHaveBeenCalledWith("rk", "b");
    expect(left()).toEqual([]);
    expect(row()).toMatchObject({ last_error: null, failing_since: null });
  });

  it("keeps the connection marked as failing while any page is refused", async () => {
    seed([connection({ failing_since: ago(30) })], [waiting("a"), waiting("b")]);
    open.mockResolvedValueOnce(refuse);
    expect(await sendWaitingPages(db.client, NOW)).toMatchObject({ sent: 1, failing: 1 });
    expect(left()).toEqual([["a", "open"]]);
    expect(db.rows("oncall_waiting")[0].attempts).toBe(2);
    expect(row()).toMatchObject({ last_error: "PagerDuty 503", failing_since: ago(30) });
  });

  it("gives up for now after three refusals, and tries the least tried first next time", async () => {
    seed([connection()], ["a", "b", "c", "d"].map((k) => waiting(k)));
    open.mockResolvedValue(refuse);
    await sendWaitingPages(db.client, NOW);
    expect(open).toHaveBeenCalledTimes(3);
    open.mockClear();
    await sendWaitingPages(db.client, NOW);
    expect(open.mock.calls[0][1].dedupKey).toBe("d");
  });

  it("doesn't open a page whose problem was fixed after the run began", async () => {
    seed([connection()], [waiting("a"), waiting("b")]);
    open.mockImplementationOnce(async () => {
      db.tables.oncall_waiting = db.tables.oncall_waiting.filter((r) => r.dedup_key !== "b");
      return { ok: true };
    });
    await sendWaitingPages(db.client, NOW);
    expect(open).toHaveBeenCalledTimes(1);
  });

  it("leaves a closing that arrived while the page was being sent", async () => {
    seed([connection()], [waiting("a")]);
    open.mockImplementationOnce(async () => {
      Object.assign(db.tables.oncall_waiting[0], { action: "close", page: null, version: "new" });
      return { ok: true };
    });
    await sendWaitingPages(db.client, NOW);
    expect(left()).toEqual([["a", "close"]]);
  });

  it("never sends one that has expired, and takes only so many in a run", async () => {
    seed([connection()], [waiting("old", { expires_at: ago(1) }), ...Array.from({ length: MAX_A_RUN + 1 }, (_, i) => waiting(`k${i}`))]);
    expect((await sendWaitingPages(db.client, NOW)).sent).toBe(MAX_A_RUN);
    expect(open.mock.calls.map((c) => c[1].dedupKey)).not.toContain("old");
  });

  it("reports a list it couldn't read, and nothing before the migration", async () => {
    seed([connection()], [waiting("a")]);
    db.fail({ table: "oncall_waiting", op: "select", message: "down", once: true });
    expect((await sendWaitingPages(db.client, NOW)).errors).toEqual([expect.stringContaining("down")]);
    db.fail({ table: "oncall_waiting", op: "select", message: "relation does not exist", code: "42P01", once: true });
    expect(await sendWaitingPages(db.client, NOW)).toEqual({ sent: 0, failing: 0, errors: [] });
  });
});

describe("tellAboutPaging", () => {
  it("emails the owner once for each time it fails, with the reason", async () => {
    seed([connection({ last_error: "PagerDuty 400", failing_since: ago(10) })]);
    expect(await tellAboutPaging(db.client, NOW)).toEqual({ told: 1, errors: [] });
    expect(sendEmail).toHaveBeenCalledWith(expect.objectContaining({ to: "owner@example.test", subject: "PagerDuty isn't accepting our pages", html: expect.stringContaining("PagerDuty 400") }));
    expect(db.rows("notices")).toEqual([expect.objectContaining({ owner: OWNER, kind: "on-call-failing" })]);
    expect((await tellAboutPaging(db.client, NOW)).told).toBe(0);
    Object.assign(row(), { failing_since: ago(-5) });
    expect((await tellAboutPaging(db.client, new Date(NOW.getTime() + 20 * 60_000))).told).toBe(1);
  });

  it("says nothing about one that works or has only just failed", async () => {
    seed([connection(), connection({ id: "c2", provider: "opsgenie", failing_since: ago(2) })]);
    expect(await tellAboutPaging(db.client, NOW)).toEqual({ told: 0, errors: [] });
  });

  it("reports an email that wasn't sent", async () => {
    seed([connection({ failing_since: ago(10) })]);
    sendEmail.mockResolvedValue({ ok: false, error: "x" });
    expect((await tellAboutPaging(db.client, NOW)).errors).toEqual([expect.stringContaining("the email wasn't sent")]);
  });
});

it("deletes the expired ones only", async () => {
  seed([connection()], [waiting("a", { expires_at: ago(1) }), waiting("b")]);
  expect((await deleteExpiredPages(db.client, NOW)).error).toBeNull();
  expect(left()).toEqual([["b", "open"]]);
});
