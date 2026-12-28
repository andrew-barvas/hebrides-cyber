// What an account's activity log gives out: whose events, which events, who is
// named, and which details.
import { beforeEach, describe, expect, it } from "vitest";
import { loadActivity, readCursor, readableActivity, type ActivityRow } from "./activityLog";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const OWNER = "11111111-1111-4111-8111-111111111111";
const MEMBER = "33333333-3333-4333-8333-333333333333";
const STAFF = "55555555-5555-4555-8555-555555555555";
const OTHER = "22222222-2222-4222-8222-222222222222";
const T0 = Date.parse("2026-12-20T12:00:00.000Z");
const WINDOW = { from: "2026-12-01T00:00:00.000Z", to: "2026-12-31T00:00:00.000Z" };
let db: MemoryDb;
let n = 0;

function event(over: Record<string, unknown>) {
  n += 1;
  return { id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, owner: OWNER, actor: OWNER, actor_email: "owner@example.test", action: "api_key.created", resource_type: null, resource_id: null, metadata: null, created_at: new Date(T0 - n * 1000).toISOString(), ...over };
}
function seed(...events: Array<Record<string, unknown>>) {
  db = memoryDb({ audit_logs: events, users: [{ id: OWNER, email: "owner@example.test", is_admin: false }, { id: MEMBER, email: "member@example.test", is_admin: false }, { id: STAFF, email: "engineer@example.test", is_admin: true }] });
}
async function load(over: Partial<Parameters<typeof loadActivity>[2]> = {}) {
  const r = await loadActivity(db.client, OWNER, { window: WINDOW, limit: 50, ...over });
  if (!r.ok) throw new Error(r.error);
  return r;
}
const actions = (rows: ActivityRow[]) => rows.map((r) => r.action);

beforeEach(() => {
  n = 0;
});

describe("loadActivity", () => {
  it("gives this account's events, whoever did them, and nobody else's", async () => {
    seed(event({ action: "team.invite_created", actor: MEMBER, actor_email: "member@example.test" }), event({ action: "team_member.role_changed" }), event({ owner: OTHER, action: "api_key.revoked" }), event({ owner: null, action: "scan.started" }));
    expect(actions((await load()).rows)).toEqual(["team.invite_created", "team_member.role_changed"]);
  });

  it("leaves out hidden and unknown actions, and can narrow to one area", async () => {
    seed(event({ action: "phishing_campaign.scheduled" }), event({ action: "brand.new_thing" }), event({ action: "team.invite_cancelled" }), event({ action: "api_key.created" }));
    expect(actions((await load()).rows)).toEqual(["team.invite_cancelled", "api_key.created"]);
    expect(actions((await load({ area: "team" })).rows)).toEqual(["team.invite_cancelled"]);
  });

  it("pages through every event once, including ones recorded at the same moment", async () => {
    const same = "2026-12-20T11:00:00.000Z";
    seed(...Array.from({ length: 23 }, (_, i) => event({ resource_id: `r${i}`, ...(i % 3 ? { created_at: same } : {}), ...(i % 5 === 0 ? { action: "engagement_report.edited" } : {}) })));
    const seen: Array<string | null> = [];
    let after: ReturnType<typeof readCursor> = null;
    let pages = 0;
    do {
      const page = await load({ limit: 4, after });
      expect(page.rows.length).toBeLessThanOrEqual(4);
      seen.push(...page.rows.map((r) => r.resource_id));
      after = page.next ? readCursor(page.next) : null;
      pages += 1;
    } while (after && pages < 20);
    expect(seen).toHaveLength(18);
    expect(new Set(seen).size).toBe(18);
  });

  it("offers no next page when nothing is left", async () => {
    seed(event({}), event({}));
    expect((await load({ limit: 2 })).next).toBeNull();
  });

  it("keeps our staff's names and addresses out", async () => {
    seed(event({ action: "engagement.state_changed", actor: STAFF, actor_email: "engineer@example.test" }));
    const { rows } = await load();
    expect(rows[0]).toMatchObject({ who: "Hebrides Cyber", actor: null, actor_email: null });
  });

  it("calls a tester the testing team, still after they are taken off, and only on the account they tested", async () => {
    const act = { action: "engagement_secret.opened", actor: MEMBER, actor_email: "member@example.test" };
    seed(event(act));
    db.tables.engagement_tester_access = [{ id: "t", owner: OWNER, tester_id: MEMBER, removed_at: "2026-12-21T00:00:00Z" }];
    expect((await load()).rows[0]).toMatchObject({ who: "Testing team", actor: null, actor_email: null });
    // What they do here outside testing is their own.
    seed(event({ action: "webhook.created", actor: MEMBER, actor_email: "member@example.test" }));
    expect((await load()).rows[0]).toMatchObject({ who: "member@example.test" });
    seed(event(act));
    db.tables.engagement_tester_access = [{ id: "t", owner: OTHER, tester_id: MEMBER, removed_at: null }];
    expect((await load()).rows[0]).toMatchObject({ who: "member@example.test" });
  });

  it("fails rather than name a tester when it can't tell who is one, but not before the table exists", async () => {
    seed(event({ actor: MEMBER, actor_email: "member@example.test" }));
    db.fail({ table: "engagement_tester_access", op: "select", message: "down" });
    expect(await loadActivity(db.client, OWNER, { window: WINDOW, limit: 50 })).toMatchObject({ ok: false });
  });

  it("fails rather than name staff when it can't tell who is staff", async () => {
    seed(event({ actor: STAFF }));
    db.fail({ table: "users", op: "select", message: "down" });
    expect(await loadActivity(db.client, OWNER, { window: WINDOW, limit: 50 })).toMatchObject({ ok: false });
  });

  it("says when nobody signed in did it", async () => {
    seed(event({ action: "scan.completed" }), event({ action: "fix_plan.item_marked_done" }), event({ action: "threat_alert.sent", actor: null, actor_email: null }));
    expect((await load()).rows.map((r) => r.who)).toEqual(["Hebrides Cyber (automatic)", "Someone with the link", "Hebrides Cyber (automatic)"]);
  });
});

describe("readableActivity", () => {
  const read = (action: string, metadata: Record<string, unknown>) => readableActivity(event({ action, metadata }) as never, new Set(), OWNER)!.metadata;

  it("passes on only the listed details", () => {
    expect(read("admin.subscription_overridden", { plan: "pro", status: "active", reason: "friend of ours" })).toEqual({ plan: "pro", status: "active" });
    expect(read("scan.failed", { target_url: "https://a.test/", error: "connect ECONNREFUSED 10.0.0.4" })).toEqual({ target_url: "https://a.test" });
    expect(read("team.invite_cancelled", { invite_id: "x" })).toBeNull();
  });

  it("cuts an address to its site, as a chat webhook's address is its key", () => {
    expect(read("webhook.created", { url: "https://hooks.slack.com/services/T0/B0/abc", events: ["scan.completed"] })).toEqual({ url: "https://hooks.slack.com", events: ["scan.completed"] });
    expect(read("siem_integration.created", { type: "webhook", endpoint: "https://u:p@siem.test/in?key=abc" })).toEqual({ type: "webhook", endpoint: "https://siem.test" });
    expect(read("webhook.created", { url: "not an address" })).toBeNull();
  });

  it("drops account ids inside lists too", () => {
    expect(read("finding.triaged", { count: 1, items: [{ owner: OWNER, host: "a.test" }] })).toEqual({ count: 1, items: [{ host: "a.test" }] });
  });
});

describe("readCursor", () => {
  it("refuses anything it didn't make", () => {
    expect(readCursor("rubbish")).toBeNull();
    const made = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
    expect(readCursor(made(["2026-12-20T12:00:00.000Z", 'x",owner.eq."y']))).toBeNull();
    expect(readCursor(made(['2026-12-20",owner.eq."y', OWNER]))).toBeNull();
    expect(readCursor(made(["2026-12-20T12:00:00.123456+00:00", OWNER]))).toEqual({ at: "2026-12-20T12:00:00.123456+00:00", id: OWNER });
  });
});
