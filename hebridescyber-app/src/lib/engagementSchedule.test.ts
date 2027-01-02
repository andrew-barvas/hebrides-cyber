import { describe, expect, it } from "vitest";
import { buildSchedule, loadSchedule, type PlannedRetest, type PlannedTest } from "./engagementSchedule";
import type { Tester } from "./testers";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-07-01T12:00:00Z");
const test = (id: string, over: Partial<PlannedTest> = {}): PlannedTest => ({ id, reference: `HC-${id}`, customer_name: null, state: "authorised", window_start: "2027-07-20T08:00:00Z", window_end: "2027-07-24T16:00:00Z", customer_paused_at: null, team_paused_at: null, ...over });
const retest = (id: string, engagement_id: string, over: Partial<PlannedRetest> = {}): PlannedRetest => ({ id, engagement_id, planned_for: "2027-07-21T09:00:00Z", authorised_until: "2027-07-30T00:00:00Z", ...over });
const ann: Tester = { id: "ann", name: "Ann", role: "Tester", active: true, qualifications: [] };
const ben: Tester = { ...ann, id: "ben", name: "Ben" };
const on = (who: Record<string, Tester[]>) => new Map(Object.entries(who));
const issues = (tests: PlannedTest[], who: Record<string, Tester[]>, retests: PlannedRetest[] = []) => Object.fromEntries(buildSchedule({ tests, retests, on: on(who) }, NOW).map((e) => [e.key, e.issues]));

describe("somebody on two at once", () => {
  it("is said on both, and only for the person on both", () => {
    expect(issues([test("1"), test("2", { window_start: "2027-07-24T09:00:00Z", window_end: "2027-07-28T09:00:00Z" }), test("3")], { 1: [ann], 2: [ann], 3: [ben] })).toEqual({ "test-1": ["Ann is also on HC-2 then."], "test-2": ["Ann is also on HC-1 then."], "test-3": [] });
  });

  it("isn't said when one ends as the other starts, or is over", () => {
    expect(issues([test("1"), test("2", { window_start: "2027-07-24T16:00:00Z", window_end: "2027-07-28T09:00:00Z" })], { 1: [ann], 2: [ann] })).toEqual({ "test-1": [], "test-2": [] });
    const over = { window_start: "2027-06-01T00:00:00Z", window_end: "2027-06-05T00:00:00Z" };
    expect(JSON.stringify(issues([test("1", over), test("2", over)], { 1: [ann], 2: [ann] }))).not.toContain("also on");
  });

  it("counts a planned retest as the rest of that UK day", () => {
    const done = test("9", { state: "reported", window_start: "2027-05-01T00:00:00Z", window_end: "2027-05-05T00:00:00Z" });
    const starts = (window_start: string) => issues([test("1", { window_start }), done], { 1: [ann], 9: [ann] }, [retest("r", "9", { planned_for: "2027-07-19T09:00:00Z" })]);
    // Midnight in the UK is 23:00 UTC in July.
    expect(starts("2027-07-19T22:59:00Z")).toEqual({ "test-1": ["Ann is also on the retest for HC-9 then."], "retest-r": ["Ann is also on HC-1 then."] });
    expect(starts("2027-07-19T23:00:00Z")).toEqual({ "test-1": [], "retest-r": [] });
  });
});

describe("what needs sorting out", () => {
  const one = (over: Partial<PlannedTest>, who = [ann]) => issues([test("1", over)], { 1: who })["test-1"];

  it("says when a test has no dates, or its dates have gone", () => {
    expect(one({ window_end: null })).toEqual(["No dates set yet."]);
    const gone = { window_start: "2027-06-01T00:00:00Z", window_end: "2027-06-05T00:00:00Z" };
    expect(one(gone)).toEqual(["Its dates have passed. Set new ones."]);
    expect(one({ ...gone, state: "in_window" })).toEqual(["Its testing window has ended. Move it on, or change the dates."]);
  });

  it("says when a test starts within a week, or has begun, without authorisation", () => {
    expect(one({ state: "scoped", window_start: "2027-07-08T12:00:00Z" })).toEqual(["It starts within a week, and isn't authorised yet."]);
    expect(one({ state: "scoped", window_start: "2027-07-08T12:01:00Z" })).toEqual([]);
    expect(one({ state: "booked", window_start: "2027-06-30T00:00:00Z" })).toEqual(["Its dates have begun, and it isn't authorised."]);
    expect(one({ window_start: "2027-07-02T00:00:00Z" })).toEqual([]);
  });

  it("says when nobody is on it, or somebody who has stopped testing", () => {
    expect(one({}, [])).toEqual(["Nobody is assigned to it."]);
    expect(one({}, [{ ...ann, active: false }])).toEqual(["Ann is marked as no longer testing."]);
  });

  it("says when a checked qualification runs out before the end, unless it has been renewed", () => {
    const q = (over: object = {}) => ({ id: "q", title: "Exam", awardedBy: "Body", reference: "", checkedOn: "2026-01-01", expiresOn: "2099-07-22", ...over });
    const far = { window_start: "2099-07-20T00:00:00Z", window_end: "2099-07-24T00:00:00Z" };
    const held = (...qualifications: ReturnType<typeof q>[]) => one(far, [{ ...ann, qualifications }]);
    expect(held(q())).toEqual(["Ann's Exam runs out on 22 Jul 2099, before this ends."]);
    expect(held(q(), q({ expiresOn: "2100-01-01" }))).toEqual([]);
    expect(held(q({ expiresOn: "2099-07-24" }))).toEqual([]);
    // Never shown to a customer: nobody checked it, or it had run out already.
    expect(held(q({ checkedOn: null }))).toEqual([]);
    expect(held(q({ expiresOn: "2020-01-01" }))).toEqual([]);
  });

  it("says when a retest has no date, a past one, or no permission left", () => {
    const of = (over: Partial<PlannedRetest>) => issues([test("9", { state: "reported" })], { 9: [ann] }, [retest("r", "9", over)])["retest-r"];
    expect(of({})).toEqual([]);
    expect(of({ planned_for: null })[0]).toMatch(/^No date set\. The customer's permission ends on 30 Jul 2027/);
    expect(of({ planned_for: "2027-06-30T00:00:00Z" })).toEqual(["The planned time has passed. Record the results, or set a new date."]);
    expect(of({ authorised_until: "2027-06-30T00:00:00Z" })[0]).toMatch(/permission ran out on 30 Jun 2027.*Decline it/);
  });
});

describe("loadSchedule", () => {
  const row = (t: PlannedTest) => ({ ...t });
  const tables = () => ({
    engagements: [row(test("1", { customer_name: "Ann Ltd", team_paused_at: "2027-06-30T00:00:00Z" })), row(test("2", { window_start: null, window_end: null })), row(test("3", { state: "closed" })), row(test("9", { state: "reported" }))],
    engagement_retests: [{ ...retest("r", "9"), status: "requested" }, { ...retest("old", "3"), status: "done" }],
    engagement_testers: [{ id: "a", engagement_id: "1", tester_id: "ann", removed_at: null }, { id: "b", engagement_id: "9", tester_id: "ann", removed_at: null }, { id: "c", engagement_id: "1", tester_id: "ben", removed_at: "2027-01-01T00:00:00Z" }],
    testers: [{ id: "ann", name: "Ann", role: "Tester", active: true }, { id: "ben", name: "Ben", role: "Tester", active: true }],
    tester_qualifications: [],
  });

  it("lists what is ahead in date order, with only the people still on it", async () => {
    const out = await loadSchedule(memoryDb(tables()).client, NOW);
    expect(out.ok && out.data).toMatchObject([
      { key: "test-1", customer: "Ann Ltd", paused: true, testers: ["Ann"], issues: ["Ann is also on the retest for HC-9 then."] },
      { key: "retest-r", engagementId: "9", end: null, paused: false, issues: ["Ann is also on HC-1 then."] },
      { key: "test-2", issues: ["No dates set yet.", "Nobody is assigned to it."] },
    ]);
  });

  it("fails when any part can't be read, so a gap never looks clear", async () => {
    for (const table of ["engagements", "engagement_retests", "engagement_testers", "testers", "tester_qualifications"]) {
      const d = memoryDb(tables());
      d.fail({ table, op: "select", message: "down", once: true });
      expect(await loadSchedule(d.client, NOW), table).toMatchObject({ ok: false, error: { message: "down" } });
    }
    expect(await loadSchedule(memoryDb({ engagements: [], engagement_retests: [] }).client, NOW)).toEqual({ ok: true, data: [] });
  });
});
