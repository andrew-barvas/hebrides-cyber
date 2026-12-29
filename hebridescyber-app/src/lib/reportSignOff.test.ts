// @vitest-environment node
import { expect, it } from "vitest";
import { isSecondPerson, secondReviewerRequired, signOffProblem, signOffState } from "./reportSignOff";

const at = "2026-12-25T10:00:00+00:00";
const row = (last_edited_by: string | null) => ({ last_edited_by, editors: last_edited_by ? [last_edited_by] : [], updated_at: at });
const publish = (over: object = {}) => ({ required: true, report: row("ann"), adminId: "bob", moving: true, status: "published" as const, editing: false, seen: at, ...over });

it("is off unless switched on, and then changes nothing", () => {
  expect(secondReviewerRequired({})).toBe(false);
  expect(secondReviewerRequired({ REPORT_SECOND_REVIEWER: "yes" })).toBe(false);
  expect(secondReviewerRequired({ REPORT_SECOND_REVIEWER: "true" })).toBe(true);
  expect(signOffProblem(publish({ required: false, adminId: "ann", editing: true, seen: undefined }))).toBeNull();
});

it("lets a second person publish what someone else last changed", () => {
  expect(signOffProblem(publish())).toBeNull();
});

it("won't let the last person who changed a report publish it", () => {
  expect(signOffProblem(publish({ adminId: "ann" }))).toMatch(/someone else/i);
});

it("won't let anyone who has changed it since it was last published, however many came after", () => {
  const report = { ...row("cat"), editors: ["ann", "cat"] };
  for (const adminId of ["ann", "cat"]) expect(signOffProblem(publish({ report, adminId })), adminId).toMatch(/someone else/i);
  expect(signOffProblem(publish({ report }))).toBeNull();
  expect(isSecondPerson(report, "ann")).toBe(false);
  expect(isSecondPerson(report, "bob")).toBe(true);
  expect(signOffState(report, "ann", { REPORT_SECOND_REVIEWER: "true" })).toEqual({ required: true, blocked: "yours" });
});

it("won't publish when the list of who changed it is missing", () => {
  const report = { last_edited_by: "ann", updated_at: at };
  expect(signOffProblem(publish({ report }))).toMatch(/not recorded/i);
  expect(isSecondPerson(report, "bob")).toBe(false);
});

it("won't publish when nobody knows who changed it last", () => {
  expect(signOffProblem(publish({ report: row(null) }))).toMatch(/not recorded/i);
});

it("won't accept a change slipped in with the publish, or made straight to a published report", () => {
  expect(signOffProblem(publish({ editing: true }))).toMatch(/save/i);
  expect(signOffProblem(publish({ moving: false, status: undefined, current: "published", editing: true }))).toMatch(/back to draft/i);
  expect(signOffProblem(publish({ moving: false, status: undefined, current: "draft", editing: true }))).toBeNull();
});

it("won't publish a version the reviewer hasn't read", () => {
  expect(signOffProblem(publish({ seen: "2026-12-25T09:00:00+00:00" }))).toMatch(/changed since/i);
  expect(signOffProblem(publish({ seen: undefined }))).toMatch(/changed since/i);
});

it("lets anyone take a report back to draft", () => {
  expect(signOffProblem(publish({ adminId: "ann", status: "draft", current: "published" }))).toBeNull();
});

it("tells the screen whether this person can publish", () => {
  expect(signOffState(row("ann"), "ann", { REPORT_SECOND_REVIEWER: "true" })).toEqual({ required: true, blocked: "yours" });
  expect(signOffState(row(null), "ann", { REPORT_SECOND_REVIEWER: "true" })).toEqual({ required: true, blocked: "unknown" });
  expect(signOffState(row("bob"), "ann", { REPORT_SECOND_REVIEWER: "true" })).toEqual({ required: true, blocked: null });
  expect(signOffState(row("ann"), "ann", {})).toEqual({ required: false, blocked: null });
});
