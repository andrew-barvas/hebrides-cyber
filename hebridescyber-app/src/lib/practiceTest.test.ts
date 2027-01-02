import { beforeEach, expect, it, vi } from "vitest";
import { practiceTest } from "./practiceTest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const active = vi.hoisted(() => ({ on: false }));
vi.mock("./activeTesting", () => ({ activeTestingEnabled: () => active.on }));

const [US, CUSTOMER] = ["a1000000-0000-4000-8000-000000000001", "c1000000-0000-4000-8000-000000000001"];
const WHEN = "2027-01-10T12:00:00Z";
let db: MemoryDb;
beforeEach(() => {
  active.on = false;
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  db = memoryDb({
    users: [{ id: US, is_admin: true }, { id: CUSTOMER, is_admin: false }],
    engagements: [{ id: "e1", owner: US, reference: "ENG-1" }, { id: "e2", owner: US, reference: "ENG-2" }, { id: "e9", owner: CUSTOMER, reference: "ENG-9" }],
    engagement_scope_hosts: [], offensive_scan_authorizations: [], engagement_activity: [], engagement_secrets: [], engagement_findings: [], engagement_screenshots: [], audit_logs: [], engagement_alerts: [], engagement_reports: [], engagement_retests: [], engagement_letters: [],
  });
});
const steps = async () => Object.fromEntries((await practiceTest(db.client)).map((s) => [s.id, s]));
const counted = async () => Object.values(await steps()).filter((s) => s.status !== "info");

it("starts with nothing seen, and says how to try each step", async () => {
  const all = await counted();
  expect(all).toHaveLength(16);
  for (const s of all) expect(s).toMatchObject({ status: "todo", detail: expect.stringMatching(/^Not seen yet\. \S/) });
});

it("says when a step last happened, in which test, and what to look at", async () => {
  db.rows("engagement_screenshots").push({ id: "s1", engagement_id: "e1", created_at: "2027-01-08T12:00:00Z" }, { id: "s2", engagement_id: "e2", created_at: WHEN });
  expect((await steps()).screenshot).toMatchObject({ status: "done", detail: "Last on 10 January 2027, in ENG-2. Open it on the customer's page." });
});

it("never counts a customer's test", async () => {
  Object.assign(db.rows("engagements")[2], { roe_signed_at: WHEN, contract_signed_at: WHEN, testing_started_at: WHEN, aborted_at: WHEN });
  db.rows("engagement_screenshots").push({ id: "s1", engagement_id: "e9", created_at: WHEN });
  db.rows("audit_logs").push({ id: "a1", resource_id: "e9", action: "engagement.restarted", created_at: WHEN });
  expect((await counted()).filter((s) => s.status !== "todo")).toEqual([]);
  expect(JSON.stringify(await steps())).not.toContain("ENG-9");
});

it("only counts the real thing", async () => {
  const [e1] = db.rows("engagements");
  // One signature of two, a test stopped before it began, and a system taken out later rather than left out.
  Object.assign(e1, { roe_signed_at: WHEN, aborted_at: WHEN });
  db.rows("engagement_scope_hosts").push({ id: "h1", engagement_id: "e1", included: false, taken_out_at: WHEN, added_at: WHEN });
  db.rows("audit_logs").push({ id: "a1", resource_id: "e1", action: "engagement.paused", created_at: WHEN });
  db.rows("engagement_secrets").push({ id: "s1", engagement_id: "e1", kind: "found", erased_at: WHEN }, { id: "s2", engagement_id: "e1", kind: "for_testing", erased_at: null });
  db.rows("engagement_retests").push({ id: "r1", engagement_id: "e1", status: "requested", tested_at: null });
  expect((await counted()).filter((s) => s.status === "done")).toEqual([]);
  Object.assign(e1, { contract_signed_at: WHEN, testing_started_at: WHEN });
  db.rows("audit_logs").push({ id: "a2", resource_id: "e1", action: "engagement.restarted", created_at: WHEN });
  expect((await counted()).filter((s) => s.status === "done").map((s) => s.id)).toEqual(["signed", "started", "paused", "stopped"]);
});

it("never ticks a tool being stopped: nothing here can see it", async () => {
  expect((await steps()).tool_stop).toMatchObject({ status: "info", detail: expect.stringContaining("while active testing is off") });
  active.on = true;
  expect((await steps()).tool_stop).toMatchObject({ status: "info", detail: expect.stringContaining("can't see it") });
});

it("says it couldn't check, never that a step hasn't happened", async () => {
  db.fail({ table: "engagement_letters", op: "select", message: "down" });
  const all = await steps();
  expect(all.letter).toMatchObject({ status: "unknown", detail: "Couldn't check just now." });
  expect(all.retest.status).toBe("todo");
});

it.each(["users", "engagements"])("can't check anything when %s can't be read", async (table) => {
  db.fail({ table, op: "select", message: "down" });
  expect((await counted()).map((s) => s.status)).toEqual(Array(16).fill("unknown"));
});
