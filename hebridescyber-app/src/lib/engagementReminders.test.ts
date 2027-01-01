// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const m = vi.hoisted(() => ({ email: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: m.email }));
vi.mock("./ownership", () => ({ isDomainVerifiedByOwner: vi.fn(async () => true) }));
import { askReminder, retestReminder, sendEngagementReminders, testReminder, testStage } from "./engagementReminders";
import type { EngagementRow } from "./engagements";

const NOW = new Date("2027-01-10T08:00:00Z");
const days = (n: number) => new Date(NOW.getTime() + n * 86_400_000).toISOString();
const E = { id: "e1", owner: "o1", reference: "ENG-1", state: "scoped", window_start: days(2), window_end: days(9), expires_at: days(10), customer_paused_at: null, team_paused_at: null, retests_included: 1, retest_days: 90 } as unknown as EngagementRow;
const FACTS = { systems: 3, unsigned: 0, todo: 0 };

describe("which reminder a test is due", () => {
  const at = (change: Partial<EngagementRow>) => testStage({ ...E, ...change }, NOW);

  it("says testing starts soon from three days before, whatever is still missing", () => {
    for (const state of ["booked", "scoped", "authorised"] as const) expect(at({ state })).toBe("starting_soon");
    expect(at({ window_start: days(3) })).toBe("starting_soon");
    expect(at({ state: "authorised", window_start: days(3.1) })).toBeNull();
  });

  it("asks for a signature from two weeks before, and only once one would last", () => {
    expect(at({ window_start: days(10), window_end: days(20), expires_at: days(20) })).toBe("authorise_systems");
    expect(at({ window_start: days(15), window_end: days(20), expires_at: days(20) })).toBeNull();
    // 30 days is the longest one can last.
    expect(at({ window_start: days(10), window_end: days(31), expires_at: days(31) })).toBeNull();
    expect(at({ window_start: days(10), window_end: null })).toBeNull();
  });

  it("says the window closes soon, unless the test has only just begun", () => {
    expect(at({ state: "in_window", window_start: days(-5), window_end: days(1) })).toBe("testing_ending");
    expect(at({ state: "in_window", window_start: days(-1), window_end: days(1) })).toBeNull();
    expect(at({ state: "in_window", window_start: days(-5), window_end: days(3) })).toBeNull();
  });

  it("says nothing about dates gone by, missing dates or a finished test", () => {
    expect(at({ window_start: days(-1) })).toBeNull();
    expect(at({ window_start: null })).toBeNull();
    expect(at({ state: "in_window", window_start: days(-5), window_end: days(-1) })).toBeNull();
    for (const state of ["reported", "closed", "aborted"] as const) expect(at({ state })).toBeNull();
  });
});

describe("what it says", () => {
  it("counts what is missing, and tells us too", () => {
    const r = testReminder(E, "starting_soon", { systems: 3, unsigned: 1, todo: 2 })!;
    expect(r.detail).toBe("Testing is due to start on 12 Jan 2027, 08:00 (UK time). 1 of the 3 systems in scope still needs you to authorise testing. It can't start until you have. 2 things on your getting-ready list are still open.");
    expect(r.team).toContain("the customer hasn't authorised 1 system");
    // Nothing may be tested yet, so the testers aren't called in.
    expect(r.testers).toBeUndefined();
  });

  it("says all of them when none is signed", () => {
    expect(testReminder(E, "authorise_systems", { systems: 3, unsigned: 3, todo: 0 })!.detail).toContain("All 3 systems in scope still need you");
  });

  it("gives the time in the UK, summer and winter", () => {
    expect(testReminder({ ...E, window_start: "2027-07-01T08:00:00Z" }, "starting_soon", FACTS)!.detail).toContain("1 Jul 2027, 09:00");
  });

  it("says when no system is agreed, when it is paused, and when only our part is left", () => {
    expect(testReminder(E, "starting_soon", { systems: 0, unsigned: 0, todo: 0 })!.detail).toContain("No systems have been agreed yet");
    expect(testReminder({ ...E, state: "authorised", team_paused_at: days(-1) }, "starting_soon", FACTS)!.detail).toContain("paused at the moment");
    expect(testReminder(E, "starting_soon", FACTS)!.team).toContain("we haven't marked it as authorised");
  });

  it("doesn't ask for a signature that is already there, or that can't be given any more", () => {
    expect(testReminder(E, "authorise_systems", FACTS)).toBeNull();
    const r = testReminder({ ...E, state: "authorised" }, "starting_soon", { systems: 3, unsigned: 1, todo: 0 })!;
    expect(r.detail).not.toContain("authorise");
    expect(r.testers).toContain("due to start");
  });

  it("tells a moved date again", () => {
    expect(testReminder(E, "starting_soon", FACTS)!.subject).not.toBe(testReminder({ ...E, window_start: days(2.5) }, "starting_soon", FACTS)!.subject);
  });
});

describe("retests", () => {
  const R = { id: "r1", engagement_id: "e1", planned_for: null, authorised_until: days(4) };

  it("reminds about the planned date, and chases one without a result before the permission ends", () => {
    expect(retestReminder({ ...R, planned_for: days(1) }, NOW)?.event).toBe("retest_planned");
    expect(retestReminder(R, NOW)?.event).toBe("retest_ending");
    expect(retestReminder({ ...R, planned_for: days(-1) }, NOW)?.event).toBe("retest_ending");
    expect(retestReminder({ ...R, planned_for: days(3) }, NOW)).toBeNull();
    expect(retestReminder({ ...R, authorised_until: days(6) }, NOW)).toBeNull();
    expect(retestReminder({ ...R, authorised_until: days(-1) }, NOW)).toBeNull();
  });

  const terms: Parameters<typeof askReminder>[0] = { left: 1, askBefore: days(40), problem: null };
  it("says a retest can be asked for once all is marked fixed, or when time is short", () => {
    const ask = (t: Partial<typeof terms>, w: { open: number; markedFixed: number }) => askReminder({ ...terms, ...t }, w, 0, NOW).map((r) => r.subject.split(" ")[0]);
    expect(ask({}, { open: 2, markedFixed: 2 })).toEqual(["ready"]);
    expect(ask({}, { open: 2, markedFixed: 1 })).toEqual([]);
    expect(ask({ askBefore: days(13) }, { open: 2, markedFixed: 1 })).toEqual(["ending"]);
    expect(ask({ askBefore: days(13) }, { open: 2, markedFixed: 2 })).toEqual(["ready"]);
    expect(ask({ askBefore: days(2) }, { open: 2, markedFixed: 2 })).toEqual(["ready", "ending"]);
    expect(ask({}, { open: 0, markedFixed: 0 })).toEqual([]);
    expect(ask({ problem: "All used." }, { open: 2, markedFixed: 2 })).toEqual([]);
  });
});

describe("the daily run", () => {
  let db: ReturnType<typeof fakeDb>;
  const run = (now = NOW) => sendEngagementReminders(db as unknown as SupabaseClient, now);
  const mails = (to: string) => m.email.mock.calls.map((c) => c[0] as { to: string; subject: string; html: string }).filter((c) => c.to === to);
  const ITEM = { id: "i1", report_id: "p1", host: "secret-host.example", check_id: "c1", severity: "high", title: "Secret title", remediation: "", business_impact: "", outcome: "confirmed", included: true, retest_status: "not_retested", retested_at: null };
  const WORK = { id: "w1", owner: "o1", engagement_id: "e1", host: ITEM.host, check_id: "c1", assignee: null, due_on: null, status: "fixed", status_at: days(-2), issue_key: null, issue_url: null, updated_at: days(-2) };
  const reported = () => {
    Object.assign(db.tables.engagements[0], { state: "reported", window_start: days(-20), window_end: days(-10) });
    Object.assign(db.tables, { engagement_reports: [{ id: "p1", engagement_id: "e1", status: "acknowledged", published_at: days(-5) }], engagement_report_items: [{ ...ITEM }], engagement_finding_work: [{ ...WORK }] });
  };

  beforeEach(() => {
    m.email.mockReset().mockResolvedValue({ ok: true });
    vi.stubEnv("CONTACT_EMAIL", "team@example.test");
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    db = fakeDb({
      engagements: [{ ...E }],
      users: [{ id: "o1", email: "owner@example.test", is_admin: false }, { id: "t1", email: "tester@example.test" }],
      engagement_scope_hosts: [{ id: "s1", engagement_id: "e1", host: ITEM.host, included: true, removed_at: null }],
      engagement_tester_access: [{ engagement_id: "e1", tester_id: "t1", removed_at: null, ends_at: days(30) }],
    });
  });

  it("tells the customer and us once, however often it runs, and names no system", async () => {
    expect(await run()).toEqual({ tests: 1, sent: 1, errors: [] });
    // The database refuses the same one twice; the stand-in has to be told to.
    db.failing.engagement_alerts = { code: "23505", message: "duplicate" };
    expect(await run()).toEqual({ tests: 1, sent: 0, errors: [] });
    expect(mails("owner@example.test")).toHaveLength(1);
    expect(mails("owner@example.test")[0].subject).toBe("Engagement ENG-1: testing starts soon");
    expect(mails("owner@example.test")[0].html).toContain("The system in scope still needs you to authorise testing.");
    expect(mails("team@example.test")).toHaveLength(1);
    expect(mails("tester@example.test")).toHaveLength(0);
    expect(JSON.stringify(m.email.mock.calls)).not.toContain(ITEM.host);
    expect(db.tables.engagement_alerts).toMatchObject([{ event: "starting_soon", sent_to: ["email"] }]);
    expect(db.tables.notices).toHaveLength(1);
  });

  it("tries again next time when nobody was reached, and keeps the error free of names", async () => {
    m.email.mockResolvedValue({ ok: false, error: "down" });
    const r = await run();
    expect(r).toMatchObject({ sent: 0, errors: ["a starting_soon reminder wasn't sent"] });
    expect(db.tables.engagement_alerts).toHaveLength(0);
    expect(db.tables.notices ?? []).toHaveLength(0);
    m.email.mockResolvedValue({ ok: true });
    expect((await run()).sent).toBe(1);
  });

  it("sends nothing it couldn't record, or it would go out every day", async () => {
    db.failing.engagement_alerts = { code: "23514", message: "check" };
    expect((await run()).sent).toBe(0);
    expect(m.email).not.toHaveBeenCalled();
  });

  it("says nothing when it can't tell what is signed, rather than guess", async () => {
    db.failing.offensive_scan_authorizations = { message: "down" };
    expect(await run()).toMatchObject({ sent: 0, errors: [expect.stringContaining("could not be read")] });
    expect(m.email).not.toHaveBeenCalled();
  });

  it("tells the testers once the test is authorised", async () => {
    db.tables.engagements[0].state = "authorised";
    await run();
    expect(mails("tester@example.test")).toHaveLength(1);
  });

  it("leaves a stopped test alone, its retest too", async () => {
    db.tables.engagements[0].state = "aborted";
    db.tables.engagement_retests = [{ id: "r1", engagement_id: "e1", status: "requested", planned_for: days(1), authorised_until: days(20) }];
    expect(await run()).toEqual({ tests: 0, sent: 0, errors: [] });
  });

  it("reminds only about a retest still waiting", async () => {
    Object.assign(db.tables.engagements[0], { state: "reported", window_start: days(-20), window_end: days(-10) });
    db.tables.engagement_retests = ["requested", "done", "cancelled", "declined"].map((status) => ({ id: status, engagement_id: "e1", status, planned_for: days(1), authorised_until: days(20) }));
    expect((await run()).sent).toBe(1);
    expect(db.tables.engagement_alerts[0]).toMatchObject({ event: "retest_planned", subject: expect.stringMatching(/^requested /) });
  });

  it("offers a retest once everything is marked fixed, even on a report they have acknowledged", async () => {
    reported();
    expect(await run()).toEqual({ tests: 1, sent: 1, errors: [] });
    expect(mails("owner@example.test")[0].html).toContain("nobody has checked it");
    expect(JSON.stringify(m.email.mock.calls)).not.toMatch(/Secret title|secret-host/);
  });

  it("doesn't offer one with something unfixed, out of scope, or no retest left", async () => {
    const none = { tests: 1, sent: 0, errors: [] };
    reported();
    db.tables.engagement_finding_work[0].status = "in_progress";
    expect(await run()).toEqual(none);
    db.tables.engagement_finding_work[0].status = "fixed";
    db.tables.engagement_scope_hosts[0].removed_at = days(-1);
    expect(await run()).toEqual(none);
    db.tables.engagement_scope_hosts[0].removed_at = null;
    db.tables.engagement_retests = [{ id: "r1", engagement_id: "e1", status: "done", planned_for: null, authorised_until: days(-1) }];
    expect(await run()).toEqual(none);
  });
});
