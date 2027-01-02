// What a customer's monitoring system didn't accept: kept, sent again in order,
// and never dropped or reported as sent. And telling its owner, once.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { forwardToSiem } from "./siemIntegration";
import { MAX_A_RUN, deleteOldWaiting, failingEmail, sendWaiting, tellAboutFailing } from "./siemWaiting";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { post, sendEmail } = vi.hoisted(() => ({ post: vi.fn(), sendEmail: vi.fn() }));
vi.mock("./ownership", () => ({ validateNoSsrf: vi.fn(async (u: string) => u) }));
vi.mock("./publicNetwork", () => ({ publicFetch: post }));
vi.mock("./email", async (orig) => ({ ...(await orig<object>()), sendEmail }));

const OWNER = "11111111-1111-4111-8111-111111111111";
const NOW = new Date("2026-12-31T12:00:00.000Z");
const ago = (minutes: number) => new Date(NOW.getTime() - minutes * 60_000).toISOString();
const DAY = 24 * 60;
let db: MemoryDb;

const connection = (over: Record<string, unknown> = {}) => ({ id: "c1", owner: OWNER, name: "SOC", type: "webhook", endpoint: "https://siem.example.com/in", auth_header: null, format: "json", event_types: ["scan.completed"], enabled: true, last_error: null, last_sent: null, failing_since: null, failing_told_at: null, ...over });
const waiting = (n: number, over: Record<string, unknown> = {}) => ({ id: `w${String(n).padStart(4, "0")}`, owner: OWNER, integration_id: "c1", event_type: "scan.completed", payload: { id: `e${n}`, eventType: "scan.completed", timestamp: ago(n) }, created_at: ago(1000 - n), ...over });
function seed(connections: Array<Record<string, unknown>>, rows: Array<Record<string, unknown>> = [], plan = "agency") {
  db = memoryDb({ siem_integrations: connections, siem_waiting: rows, subscriptions: [{ owner: OWNER, plan, status: "active" }], users: [{ id: OWNER, is_admin: false, email: "owner@example.test" }] });
}
const scan = (over = {}) => ({ eventType: "scan.completed", timestamp: ago(0), resourceId: "s1", ...over });
const ids = () => post.mock.calls.map((c) => JSON.parse(c[1].body).id);
const left = () => db.rows("siem_waiting").map((r) => r.id);
const row = (i = 0) => db.rows("siem_integrations")[i];
const refuse = { ok: false, status: 503 };

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  post.mockReset().mockResolvedValue({ ok: true, status: 200 });
  sendEmail.mockReset().mockResolvedValue({ ok: true });
});

describe("when something happens", () => {
  it("sends it straight away and keeps nothing", async () => {
    seed([connection()]);
    await forwardToSiem(db.client, OWNER, scan());
    expect(ids()).toEqual([expect.stringMatching(/^[0-9a-f-]{36}$/)]);
    expect(left()).toEqual([]);
    expect(row()).toMatchObject({ last_error: null, last_sent: expect.any(String) });
  });

  it("keeps what wasn't accepted, with the id it was first sent with", async () => {
    seed([connection()]);
    post.mockResolvedValueOnce(refuse);
    await forwardToSiem(db.client, OWNER, scan());
    const kept = db.rows("siem_waiting");
    expect(kept).toEqual([expect.objectContaining({ owner: OWNER, integration_id: "c1", event_type: "scan.completed" })]);
    expect((kept[0].payload as { id: string }).id).toBe(ids()[0]);
    expect(row()).toMatchObject({ last_error: "HTTP 503", failing_since: expect.any(String) });
  });

  it("doesn't try a system that is already failing, so it can't slow a scan", async () => {
    seed([connection({ failing_since: ago(30) })]);
    await forwardToSiem(db.client, OWNER, scan());
    expect(post).not.toHaveBeenCalled();
    expect(left()).toHaveLength(1);
    expect(row().failing_since).toBe(ago(30));
  });

  it("still keeps the event when the failure itself can't be saved", async () => {
    seed([connection()]);
    post.mockResolvedValueOnce(refuse);
    db.fail({ table: "siem_integrations", op: "update", message: "down" });
    await forwardToSiem(db.client, OWNER, scan());
    expect(left()).toHaveLength(1);
  });

  it("doesn't let one connection's trouble keep it from the next, or reach the scan", async () => {
    seed([connection(), connection({ id: "c2", name: "B" })]);
    post.mockResolvedValueOnce(refuse);
    db.fail({ table: "siem_waiting", op: "insert", message: "down" });
    await expect(forwardToSiem(db.client, OWNER, scan())).resolves.toBeUndefined();
    expect(post).toHaveBeenCalledTimes(2);
    expect(row(1).last_sent).toEqual(expect.any(String));
  });

  it("keeps nothing for a paused connection or an event it isn't sent", async () => {
    seed([connection({ enabled: false, failing_since: ago(5) }), connection({ id: "c2", name: "B", event_types: [], failing_since: ago(5) })]);
    await forwardToSiem(db.client, OWNER, scan());
    expect(left()).toEqual([]);
  });
});

describe("sendWaiting", () => {
  it("sends the oldest first, removes each, and clears the trouble", async () => {
    seed([connection({ last_error: "HTTP 503", failing_since: ago(90) })], [waiting(2), waiting(1), waiting(3)]);
    expect(await sendWaiting(db.client, NOW)).toEqual({ sent: 3, failing: 0, told: 0, errors: [] });
    expect(ids()).toEqual(["e1", "e2", "e3"]);
    expect(left()).toEqual([]);
    expect(row()).toMatchObject({ last_error: null, failing_since: null, last_sent: NOW.toISOString() });
  });

  it("stops at the first refusal, and keeps that one and the rest", async () => {
    seed([connection({ failing_since: ago(90) })], [waiting(1), waiting(2), waiting(3)]);
    post.mockResolvedValueOnce({ ok: true, status: 200 }).mockResolvedValueOnce(refuse);
    expect(await sendWaiting(db.client, NOW)).toMatchObject({ sent: 1, failing: 1 });
    expect(left()).toEqual(["w0002", "w0003"]);
    // It worked in between, so this trouble is new.
    expect(row()).toMatchObject({ last_error: "HTTP 503", failing_since: NOW.toISOString() });
  });

  it("keeps when the trouble began while nothing gets through", async () => {
    seed([connection({ failing_since: ago(90) })], [waiting(1)]);
    post.mockResolvedValue(refuse);
    await sendWaiting(db.client, NOW);
    expect(row().failing_since).toBe(ago(90));
    expect(left()).toEqual(["w0001"]);
  });

  it("leaves one connection's events when another fails", async () => {
    seed([connection(), connection({ id: "c2", name: "B" })], [waiting(1), waiting(2, { integration_id: "c2" })]);
    post.mockResolvedValueOnce(refuse);
    expect(await sendWaiting(db.client, NOW)).toMatchObject({ sent: 1, failing: 1 });
    expect(left()).toEqual(["w0001"]);
  });

  it("drops what the owner has since unticked, and never sends what is over 7 days old", async () => {
    seed([connection()], [waiting(1, { event_type: "threat.exposure.opened" }), waiting(2, { created_at: ago(7 * DAY + 1) })]);
    expect((await sendWaiting(db.client, NOW)).sent).toBe(0);
    expect(post).not.toHaveBeenCalled();
    expect(left()).toEqual(["w0002"]);
    await deleteOldWaiting(db.client, NOW);
    expect(left()).toEqual([]);
  });

  it("takes a long backlog in parts", async () => {
    seed([connection()], Array.from({ length: MAX_A_RUN + 5 }, (_, i) => waiting(i + 1)));
    expect((await sendWaiting(db.client, NOW)).sent).toBe(MAX_A_RUN);
    expect(left()).toHaveLength(5);
  });

  it.each([["paused", { enabled: false }, "agency"], ["on a plan without it", {}, "pro"]])("sends nothing for a connection %s, and keeps its events", async (_, over, plan) => {
    seed([connection(over)], [waiting(1)], plan);
    expect(await sendWaiting(db.client, NOW)).toMatchObject({ sent: 0, errors: [] });
    expect(post).not.toHaveBeenCalled();
    expect(left()).toHaveLength(1);
  });

  it("reports a list it couldn't read, and one it couldn't clear, as errors", async () => {
    seed([connection()], [waiting(1)]);
    db.fail({ table: "siem_waiting", op: "select", message: "down", once: true });
    expect((await sendWaiting(db.client, NOW)).errors).toHaveLength(1);
    db.fail({ table: "siem_waiting", op: "delete", message: "down", once: true });
    expect((await sendWaiting(db.client, NOW)).errors).toHaveLength(1);
    db.fail({ table: "siem_integrations", op: "select", code: "42703", message: "no column", once: true });
    expect((await sendWaiting(db.client, NOW)).errors).toEqual([]);
  });
});

describe("tellAboutFailing", () => {
  it("tells the owner once after an hour, and again only for new trouble", async () => {
    seed([connection({ last_error: "HTTP 401", failing_since: ago(61) })]);
    expect(await tellAboutFailing(db.client, NOW)).toEqual({ told: 1, errors: [] });
    expect(sendEmail.mock.calls[0][0]).toMatchObject({ to: "owner@example.test" });
    expect(sendEmail.mock.calls[0][0].html).toContain("HTTP 401");
    expect(db.rows("notices")).toEqual([expect.objectContaining({ person: OWNER, kind: "siem-failing", path: "/dashboard/integrations" })]);

    const later = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);
    await tellAboutFailing(db.client, later(5));
    expect(sendEmail).toHaveBeenCalledTimes(1);
    row().failing_since = later(6).toISOString();
    await tellAboutFailing(db.client, later(8));
    expect(sendEmail).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["failed for less than an hour", { failing_since: ago(59) }, "agency"],
    ["works", {}, "agency"],
    ["is paused", { failing_since: ago(600), enabled: false }, "agency"],
    ["isn't in the plan any more", { failing_since: ago(600) }, "pro"],
  ])("says nothing about one that %s", async (_, over, plan) => {
    seed([connection(over)], [], plan);
    expect(await tellAboutFailing(db.client, NOW)).toEqual({ told: 0, errors: [] });
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("leaves the notice and an error when the email can't go", async () => {
    seed([connection({ failing_since: ago(61) })]);
    sendEmail.mockResolvedValue({ ok: false, error: "down" });
    expect((await tellAboutFailing(db.client, NOW)).errors).toHaveLength(1);
    expect(db.rows("notices")).toHaveLength(1);
  });

  it("sends nothing it couldn't record, or it would go every 10 minutes", async () => {
    seed([connection({ failing_since: ago(61) })]);
    db.fail({ table: "siem_integrations", op: "update", message: "down" });
    expect((await tellAboutFailing(db.client, NOW)).errors).toHaveLength(1);
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("writes an email without a stray line from the name or the reason", () => {
    const { text } = failingEmail("SOC\n\nClick here", "HTTP 401\n\nbad");
    expect(text.split("\n\n")).toHaveLength(4);
    expect(text).toContain("/dashboard/integrations");
  });
});
