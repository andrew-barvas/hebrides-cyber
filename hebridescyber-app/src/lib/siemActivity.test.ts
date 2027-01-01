// Sending an account's activity log to its own monitoring system: what goes,
// in what shape, and that nothing is lost or skipped when a send fails.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { encryptSecret } from "./credentialEncryption";
import { activityBody, sendActivity } from "./siemActivity";
import type { ActivityRow } from "./activityLog";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { post } = vi.hoisted(() => ({ post: vi.fn() }));
vi.mock("./ownership", () => ({ validateNoSsrf: vi.fn(async (u: string) => u) }));
vi.mock("./publicNetwork", () => ({ publicFetch: post }));

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const NOW = new Date("2026-12-31T12:00:00.000Z");
const FROM = "2026-12-31T10:00:00.000Z";
let db: MemoryDb;

const event = (n: number, over: Record<string, unknown> = {}) => ({ id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, owner: OWNER, actor: OWNER, actor_email: "owner@example.test", action: "api_key.created", resource_type: "api_key", resource_id: `k${n}`, metadata: null, created_at: new Date(Date.parse(FROM) + n * 1000).toISOString(), ...over });
const connection = (over: Record<string, unknown> = {}) => ({ id: "c1", owner: OWNER, type: "webhook", endpoint: "https://siem.example.com/in", auth_header: null, format: "json", enabled: true, activity_from: FROM, activity_cursor: null, failing_since: null, last_error: null, last_sent: null, ...over });
function seed(connections: Array<Record<string, unknown>>, events: Array<Record<string, unknown>>, plan = "agency") {
  db = memoryDb({ siem_integrations: connections, audit_logs: events, subscriptions: [{ owner: OWNER, plan, status: "active" }], users: [{ id: OWNER, is_admin: false }], engagement_tester_access: [] });
}
const bodies = () => post.mock.calls.map((c) => JSON.parse(c[1].body) as { events: ActivityRow[] });
const ids = () => bodies().flatMap((b) => b.events.map((e) => e.resource_id));
const row = () => db.rows("siem_integrations")[0];

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  vi.spyOn(console, "error").mockImplementation(() => {});
  post.mockReset().mockResolvedValue({ ok: true, status: 200 });
});

describe("sendActivity", () => {
  it("sends this account's events since it was turned on, oldest first, and carries on from there", async () => {
    seed([connection()], [event(2), event(1), event(-5), event(3, { owner: OTHER })]);
    expect(await sendActivity(db.client, NOW)).toEqual({ connections: 1, sent: 2, failing: 0, errors: [] });
    expect(ids()).toEqual(["k1", "k2"]);
    expect(row()).toMatchObject({ last_error: null, last_sent: NOW.toISOString() });
    post.mockClear();
    db.rows("audit_logs").push(event(4));
    await sendActivity(db.client, NOW);
    expect(ids()).toEqual(["k4"]);
  });

  it("leaves out events the account isn't shown, and ones too new to be sure of the order", async () => {
    seed([connection()], [event(1, { action: "phishing_campaign.scheduled" }), event(2, { created_at: new Date(NOW.getTime() - 10_000).toISOString() })]);
    await sendActivity(db.client, NOW);
    expect(post).not.toHaveBeenCalled();
  });

  it("sends the same events again after a failure, and says when the trouble began", async () => {
    seed([connection()], [event(1)]);
    post.mockResolvedValueOnce({ ok: false, status: 503 });
    expect(await sendActivity(db.client, NOW)).toMatchObject({ sent: 0, failing: 1, errors: [] });
    expect(row()).toMatchObject({ activity_cursor: null, last_error: "HTTP 503", failing_since: NOW.toISOString(), last_sent: null });
    const later = new Date(NOW.getTime() + 600_000);
    post.mockResolvedValueOnce({ ok: false, status: 503 });
    await sendActivity(db.client, later);
    expect(row().failing_since).toBe(NOW.toISOString());
    post.mockClear();
    await sendActivity(db.client, later);
    expect(ids()).toEqual(["k1"]);
    expect(row()).toMatchObject({ last_error: null, failing_since: null });
  });

  it("sends a long list in parts, each event once", async () => {
    seed([connection()], Array.from({ length: 450 }, (_, i) => event(i + 1)));
    expect((await sendActivity(db.client, NOW)).sent).toBe(450);
    expect(bodies().map((b) => b.events.length)).toEqual([200, 200, 50]);
    expect(new Set(ids()).size).toBe(450);
  });

  it.each([
    ["paused", { enabled: false }, "agency"],
    ["without the activity log", { activity_from: null }, "agency"],
    ["on a plan without it", {}, "pro"],
  ])("sends nothing for a connection %s", async (_, over, plan) => {
    seed([connection(over)], [event(1)], plan);
    expect((await sendActivity(db.client, NOW)).sent).toBe(0);
    expect(post).not.toHaveBeenCalled();
  });

  it("signs in with the saved header, and sends nothing when that can't be read", async () => {
    seed([connection({ auth_header: encryptSecret("Bearer abc") })], [event(1)]);
    await sendActivity(db.client, NOW);
    expect(post.mock.calls[0][1].headers.Authorization).toBe("Bearer abc");
    post.mockClear();
    seed([connection({ auth_header: "enc:v1:bad:bad:bad" })], [event(1)]);
    expect((await sendActivity(db.client, NOW)).failing).toBe(1);
    expect(post).not.toHaveBeenCalled();
    expect(row().activity_cursor).toBeNull();
  });

  it("doesn't put back a place in the log that was reset while it was sending", async () => {
    seed([connection()], [event(1)]);
    post.mockImplementationOnce(async () => {
      row().activity_from = null;
      return { ok: true, status: 200 };
    });
    await sendActivity(db.client, NOW);
    expect(row().activity_cursor).toBeNull();
  });

  it("reports a log it couldn't read as an error, not as nothing to send", async () => {
    seed([connection()], [event(1)]);
    db.fail({ table: "audit_logs", op: "select", message: "db down" });
    const r = await sendActivity(db.client, NOW);
    expect(r.errors).toHaveLength(1);
    expect(row().last_error).toBeNull();
  });

  it("skips quietly before the migration, and reports any other failed read", async () => {
    seed([connection()], []);
    db.fail({ table: "siem_integrations", op: "select", code: "42703", message: "column does not exist", once: true });
    expect(await sendActivity(db.client, NOW)).toEqual({ connections: 0, sent: 0, failing: 0, errors: [] });
    db.fail({ table: "siem_integrations", op: "select", message: "db down" });
    expect((await sendActivity(db.client, NOW)).errors).toHaveLength(1);
  });
});

describe("activityBody", () => {
  const one = { id: "e1", created_at: FROM, action: "team.invite_created", actor: OWNER, actor_email: "a=b|c@example.test", resource_type: "team", resource_id: "t1", metadata: null, area: "team", what: "Invited\nsomeone | new", who: "a@example.test" } as unknown as ActivityRow;

  it("writes one CEF line per event, with nothing in it able to start a field or a line", () => {
    const body = activityBody("cef", [one, one]);
    const lines = body.split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe(`CEF:0|HebridesCyber|Activity|1.0|team.invite_created|Invited someone \\| new|3|rt=${Date.parse(FROM)} externalId=e1 act=team.invite_created suser=a\\=b|c@example.test cs1Label=resource cs1=team/t1 msg=Invited someone | new`);
  });

  it("writes one LEEF line per event, separated by tabs", () => {
    const line = activityBody("leef", [{ ...one, what: "a\tb" }]);
    expect(line.split("\n")).toHaveLength(1);
    expect(line.split("\t")).toEqual([`LEEF:2.0|HebridesCyber|Activity|1.0|team.invite_created|devTime=${Date.parse(FROM)}`, "externalId=e1", "usrName=a=b|c@example.test", "resource=team/t1", "msg=a b"]);
  });
});
