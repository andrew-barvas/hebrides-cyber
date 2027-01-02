// Deadline and accepted-risk messages, against the in-memory database with the
// senders stubbed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runDeadlineReminders, stageOf } from "./deadlines";
import { memoryDb, type MemoryDb } from "./testDb";

const NOW = new Date("2026-12-24T12:00:00.000Z");
const at = (days: number) => new Date(NOW.getTime() + days * 86_400_000).toISOString();
type Row = Record<string, unknown>;
const exposure = (over: Row = {}): Row => ({ id: "x1", owner: "o1", threat_id: "t1", asset_id: "a1", verdict: "exposed", status: "open", assignee: null, due_at: at(2), accepted_until: null, due_soon_told_for: null, overdue_told_for: null, acceptance_told_for: null, ...over });
function seed(exposures: Row[] = [exposure()], over: Record<string, Row[]> = {}): MemoryDb {
  const db = memoryDb({
    subscriptions: [{ owner: "o1", plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }],
    users: ["o1", "admin", "dev", "gone"].map((id) => ({ id, email: `${id}@example.test`, is_admin: false })),
    teams: [{ id: "team", owner_id: "o1", two_step_required_from: null }],
    team_members: [{ team_id: "team", user_id: "admin", role: "admin" }, { team_id: "team", user_id: "dev", role: "developer" }],
    threats: [{ id: "t1", slug: "big-one", name: "Big one", severity: "high" }, { id: "t2", slug: "other", name: "Other <b>", severity: "high" }],
    threat_cves: [],
    threat_assets: [{ id: "a1", label: "www.example.test" }, { id: "a2", label: "shop.example.test" }],
    threat_exposures: exposures,
    ...over,
  });
  db.setNow(NOW.toISOString());
  return db;
}
const deps = (ok = true) => ({ sendEmail: vi.fn(async (_i: { to: string | string[]; subject: string; html: string }) => ({ ok, error: ok ? undefined : "refused" })), sendSlack: vi.fn(async (_u: string, _t: string, _l: string[], _k: string) => {}), sendTeams: vi.fn(async () => {}), audit: vi.fn(async () => {}) });
const run = (db: MemoryDb, d = deps(), now = NOW) => runDeadlineReminders(db.client, { now, deps: d as never, siteUrl: "https://site.test" });

beforeEach(() => void vi.stubEnv("THREAT_WATCH_ENABLED", "true"));
afterEach(() => vi.unstubAllEnvs());

describe("stageOf", () => {
  const stage = (over: Row) => stageOf(exposure(over) as never, NOW)?.stage ?? null;
  it("is due soon for three days, then missed for a week", () => {
    expect([stage({ due_at: at(3.1) }), stage({ due_at: at(3) }), stage({ due_at: at(0) }), stage({ due_at: at(-6.9) }), stage({ due_at: at(-7) }), stage({ due_at: null })]).toEqual([null, "due_soon", "overdue", "overdue", null, null]);
  });
  it("says nothing about one that is settled, or whose deadline is paused", () => {
    for (const status of ["verified_fixed", "no_longer_seen", "not_affected", "risk_accepted", null]) expect(stage({ status })).toBeNull();
  });
  it("tells an accepted risk a week before it ends", () => {
    const accepted = (days: number, told: string | null = null) => stage({ status: "risk_accepted", accepted_until: at(days), acceptance_told_for: told });
    expect([accepted(8), accepted(7), accepted(0), accepted(5, at(5)), accepted(5, at(1))]).toEqual([null, "acceptance_ending", null, null, "acceptance_ending"]);
  });
});

describe("runDeadlineReminders", () => {
  it("tells the owner once before the date, and again once it has passed", async () => {
    const db = seed();
    const d = deps();
    expect(await run(db, d)).toMatchObject({ due: 1, messagesSent: 1, accountsTold: 1, errors: [] });
    const mail = d.sendEmail.mock.calls[0][0];
    expect(mail).toMatchObject({ to: ["o1@example.test"], subject: "Fix deadline coming up: 1 asset" });
    expect(mail.html).toContain("Big one on www.example.test: fix it by 26 December 2026.");
    expect(mail.html).toContain("https://site.test/dashboard/threats/big-one?account=o1");
    expect(db.rows("notices")).toMatchObject([{ person: "o1", kind: "threat-deadline", path: "/dashboard/threats/big-one?account=o1" }]);
    expect(await run(db, d, new Date(at(1)))).toMatchObject({ due: 0, messagesSent: 0 });
    expect(await run(db, d, new Date(at(2.5)))).toMatchObject({ messagesSent: 1 });
    expect(await run(db, d, new Date(at(3)))).toMatchObject({ messagesSent: 0 });
    expect(d.sendEmail).toHaveBeenCalledTimes(2);
  });

  it("tells again when the date moves", async () => {
    const db = seed([exposure({ due_soon_told_for: at(2) })]);
    expect((await run(db)).messagesSent).toBe(0);
    db.rows("threat_exposures")[0].due_at = at(1);
    expect((await run(db)).messagesSent).toBe(1);
  });

  it("puts everything in one message, the missed ones first, and brings in the admins and the assignee", async () => {
    const db = seed([exposure(), exposure({ id: "x2", asset_id: "a2", threat_id: "t2", due_at: at(-1), assignee: "dev" }), exposure({ id: "x3", status: "risk_accepted", accepted_until: at(3), assignee: "gone" })]);
    const d = deps();
    await run(db, d);
    expect(d.sendEmail).toHaveBeenCalledOnce();
    const mail = d.sendEmail.mock.calls[0][0];
    // "gone" has left the team, so isn't told.
    expect([...(mail.to as string[])].sort()).toEqual(["admin@example.test", "dev@example.test", "o1@example.test"]);
    expect(mail.subject).toBe("Past the fix deadline: 1 asset");
    expect(mail.html).toContain("Other &lt;b&gt; on shop.example.test: was due by 23 December 2026");
    expect(mail.html.indexOf("was due by")).toBeLessThan(mail.html.indexOf("fix it by"));
    expect(mail.html).toContain("accepted until 27 December 2026");
    expect(mail.html).toContain("/dashboard/threats/exposures?account=o1");
  });

  it("follows the account's channels, and doesn't save up what it wasn't sent", async () => {
    const db = seed([exposure({ verdict: "possibly_exposed" })], { threat_alert_routes: [{ owner: "o1", channels: { possibly: { email: false } }, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168 }] });
    const d = deps();
    expect(await run(db, d)).toMatchObject({ due: 1, messagesSent: 0, errors: [] });
    expect(db.rows("notices")).toEqual([]);
    db.rows("threat_alert_routes").length = 0;
    expect((await run(db, d)).messagesSent).toBe(0);
  });

  it("tries again after a failure, but not when somebody was reached", async () => {
    const db = seed();
    expect(await run(db, deps(false))).toMatchObject({ messagesSent: 0, errors: [expect.stringContaining("refused")] });
    expect(db.rows("notices")).toEqual([]);
    expect((await run(db)).messagesSent).toBe(1);
    const two = seed(undefined, { subscriptions: [{ owner: "o1", plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/services/T/B/x", ms_teams_webhook_url: null }] });
    expect((await run(two, deps(false))).messagesSent).toBe(1);
    expect((await run(two)).messagesSent).toBe(0);
  });

  it("sends nothing when it can't record that it did, so it can't repeat itself on every run", async () => {
    const db = seed();
    const d = deps();
    db.fail({ table: "threat_exposures", op: "update", message: "down" });
    const out = await run(db, d);
    expect(d.sendEmail).not.toHaveBeenCalled();
    expect(out).toMatchObject({ messagesSent: 0, errors: [expect.stringContaining("could not be recorded")] });
  });

  it("only for accounts on a paid plan", async () => {
    const d = deps();
    await run(seed(undefined, { subscriptions: [{ owner: "o1", plan: "pro", status: "canceled", slack_webhook_url: null, ms_teams_webhook_url: null }] }), d);
    expect(d.sendEmail).not.toHaveBeenCalled();
  });

  it("stays quiet with the switch off, before the migration, and while another run has the lease", async () => {
    const d = deps();
    expect((await run(seed(undefined, { tool_kill_switches: [{ tool_name: "threat_watch.alerts", disabled: true }] }), d)).skipped).toMatch(/switch is off/);
    const early = seed();
    early.fail({ table: "threat_exposures", op: "select", code: "42703", message: "column does not exist" });
    expect(await run(early, d)).toMatchObject({ skipped: "migration 197 is not applied", errors: [] });
    expect((await run(seed(undefined, { threat_watch_runs: [{ job: "alerts", last_started_at: at(-0.001) }] }), d)).skipped).toMatch(/another alert run|lease/);
    vi.stubEnv("THREAT_WATCH_ENABLED", "false");
    expect((await run(seed(), d)).skipped).toMatch(/THREAT_WATCH_ENABLED/);
    expect(d.sendEmail).not.toHaveBeenCalled();
  });

  it("reports a failed read, and gives the lease back", async () => {
    const db = seed();
    db.fail({ table: "threat_exposures", op: "select", message: "down" });
    expect((await run(db)).errors).toEqual(["Could not send deadline messages: down"]);
    expect(db.rows("threat_watch_runs")[0].last_started_at).toBeNull();
  });
});
