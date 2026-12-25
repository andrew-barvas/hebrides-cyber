import { describe, expect, it } from "vitest";
import { awarenessPermissions, resolveAwarenessAccess } from "./access";
import { assignmentsCsv, assignmentsReportHtml, exportFileName } from "./assignmentsExport";
import { awarenessEvidence, awarenessSectionHtml, loadAwarenessEvidence, trainingAnswer } from "./awarenessEvidence";
import { fakeSupabase, type FakeCall, type FakeResult } from "./testFixtures";
import { completeAssignment, createRule, deleteRule, listAssignments, listRules, ruleColumns, updateRule, waiveAssignment, type RuleInput } from "./trainingAdmin";
import type { AssignmentRow } from "./trainingStore";
import { COURSES } from "./courses";

const NOW = new Date("2026-12-01T10:00:00Z");
const DAY = 86_400_000;
const iso = (days: number) => new Date(NOW.getTime() + days * DAY).toISOString();

const assignment = (over: Partial<AssignmentRow> = {}): AssignmentRow => ({
  id: "a1",
  owner: "owner-1",
  recipient_email: "ann@acme.example",
  recipient_name: "Ann Lee",
  course_id: "spotting-phishing",
  rule_id: null,
  campaign_id: null,
  required: true,
  assigned_by: null,
  assigned_at: iso(-10),
  due_at: iso(4),
  completed_at: null,
  score: null,
  reminder_count: 0,
  last_reminded_at: null,
  escalated_at: null,
  waived_by: null,
  waived_at: null,
  waived_reason: null,
  ...over,
});

describe("permissions", () => {
  it("gives the owner everything and others only their part", () => {
    expect(awarenessPermissions({ isOwner: true, teamRole: null, isComplianceContact: false })).toEqual({ manageTemplates: true, editRules: true, viewAssignments: true, waive: true, viewResults: true });
    expect(awarenessPermissions({ isOwner: false, teamRole: "admin", isComplianceContact: false })).toEqual({ manageTemplates: true, editRules: false, viewAssignments: false, waive: false, viewResults: true });
    expect(awarenessPermissions({ isOwner: false, teamRole: "auditor", isComplianceContact: true })).toEqual({ manageTemplates: false, editRules: false, viewAssignments: true, waive: true, viewResults: true });
    expect(awarenessPermissions({ isOwner: false, teamRole: "member", isComplianceContact: false })).toEqual({ manageTemplates: false, editRules: false, viewAssignments: false, waive: false, viewResults: true });
  });

  const world = (opts: { role?: string; ruleEmail?: string | null; email?: string | null } = {}) =>
    fakeSupabase((c: FakeCall): FakeResult => {
      if (c.table === "users" && c.columns === "email") return { data: { email: opts.email === undefined ? "Sam@Acme.example" : opts.email } };
      if (c.table === "users") return { data: [{ id: "owner-1", email: "owner@acme.example" }] };
      if (c.table === "team_members") return { data: opts.role ? [{ team_id: "team-1", role: opts.role }] : [] };
      if (c.table === "teams") return { data: [{ id: "team-1", owner_id: "owner-1" }] };
      if (c.table === "training_rules") return { data: [{ escalate_to_email: opts.ruleEmail === undefined ? "sam@acme.example" : opts.ruleEmail }] };
      return {};
    });

  it("resolves the caller's own account", async () => {
    const r = await resolveAwarenessAccess(world().client, "me", null);
    expect(r.ok && r.access).toMatchObject({ ownerId: "me", isOwner: true, callerEmail: "sam@acme.example" });
    const same = await resolveAwarenessAccess(world().client, "me", "me");
    expect(same.ok && same.access.isOwner).toBe(true);
  });

  it("lets the named compliance contact on the team see assignments", async () => {
    const r = await resolveAwarenessAccess(world({ role: "auditor" }).client, "sam", "owner-1");
    expect(r.ok && r.access).toMatchObject({ ownerId: "owner-1", isOwner: false, teamRole: "auditor", isComplianceContact: true, can: { viewAssignments: true, editRules: false } });
    const other = await resolveAwarenessAccess(world({ role: "auditor", ruleEmail: "someone@acme.example" }).client, "sam", "owner-1");
    expect(other.ok && other.access.isComplianceContact).toBe(false);
    const noEmail = await resolveAwarenessAccess(world({ role: "auditor", email: null }).client, "sam", "owner-1");
    expect(noEmail.ok && noEmail.access.isComplianceContact).toBe(false);
  });

  it("refuses an account the caller isn't on", async () => {
    expect(await resolveAwarenessAccess(world().client, "stranger", "owner-1")).toEqual({ ok: false, status: 404, error: "That account isn't one you can open." });
  });
});

describe("awareness evidence", () => {
  const campaigns = [
    { name: "October", completed_at: "2026-10-10T00:00:00Z", window_end: "2026-10-09T00:00:00Z", summary: { reportRate: 30, clickRate: 20 } },
    { name: "November", completed_at: null, window_end: "2026-11-20T00:00:00Z", summary: { reportRate: 55, clickRate: 9 } },
  ];

  it("summarises training and the latest campaign without naming anyone", () => {
    const rows = [assignment({ completed_at: iso(-2) }), assignment({ id: "a2", due_at: iso(-1) }), assignment({ id: "a3", waived_at: iso(-3), waived_reason: "On leave" }), assignment({ id: "a4", required: false })];
    const e = awarenessEvidence(rows, campaigns, NOW);
    expect(e).toMatchObject({ since: "2025-12-01", campaigns: 2, latest: { name: "November", finishedOn: "2026-11-20", reportRate: 55 } });
    expect(e?.training).toMatchObject({ assigned: 4, completed: 1, waived: 1, rate: 33 });
    expect(e?.required).toMatchObject({ assigned: 3, overdue: 1 });
    const answer = trainingAnswer(e);
    expect(answer?.source).toBe("evidenced");
    expect(answer?.answer).toBe("Yes");
    expect(answer?.detail.join(" ")).toMatch(/1 of 3 phishing awareness courses completed \(33%\), 1 waived/);
    expect(answer?.detail.join(" ")).toMatch(/55% of staff reported it/);
    const html = awarenessSectionHtml(e);
    expect(html).toContain("Staff phishing awareness");
    expect(html).not.toContain("ann@acme.example");
  });

  it("has nothing to say without training or campaigns", () => {
    expect(awarenessEvidence([], [], NOW)).toBeNull();
    expect(trainingAnswer(null)).toBeNull();
    expect(awarenessSectionHtml(null)).toBe("");
    const onlyCampaigns = awarenessEvidence([], [{ ...campaigns[0], summary: null }], NOW);
    expect(trainingAnswer(onlyCampaigns)).toMatchObject({ answer: "Yes: practice phishing campaigns" });
    expect(trainingAnswer(onlyCampaigns)?.detail.join(" ")).toMatch(/n\/a of staff reported it/);
  });

  it("loads the last year, and stays quiet when the tables aren't there", async () => {
    const f = fakeSupabase((c) => ({ data: c.table === "training_assignments" ? [assignment({ completed_at: iso(-1) })] : [] }));
    expect((await loadAwarenessEvidence(f.client, "owner-1", NOW))?.training.completed).toBe(1);
    expect(f.calls[0].filters).toContainEqual(["gte", "assigned_at", "2025-12-01T10:00:00.000Z"]);
    expect(await loadAwarenessEvidence(fakeSupabase(() => ({ error: { code: "42P01", message: "missing" } })).client, "owner-1", NOW)).toBeNull();
    await expect(loadAwarenessEvidence(fakeSupabase(() => ({ error: { code: "57014", message: "timed out" } })).client, "owner-1", NOW)).rejects.toThrow("timed out");
  });
});

describe("completion export", () => {
  const rows = [
    assignment({ completed_at: iso(-2), score: 100 }),
    assignment({ id: "a2", recipient_name: null, recipient_email: "=cmd@acme.example", required: false, due_at: null }),
    assignment({ id: "a3", waived_at: iso(-3), waived_reason: 'Leave, "long term"' }),
  ];

  it("writes a CSV that can't run formulas", () => {
    const csv = assignmentsCsv(rows, NOW);
    const lines = csv.trim().split("\r\n");
    expect(lines[0]).toBe("Name,Email,Course,Required,Assigned,Due,Status,Completed,Score,Waived,Waiver reason");
    expect(lines[1]).toContain("Ann Lee,ann@acme.example,");
    expect(lines[1]).toContain(",Completed,2026-11-29,100,,");
    expect(lines[2]).toContain("'=cmd@acme.example");
    expect(lines[2]).toContain(",Optional,");
    expect(lines[3]).toContain('"Leave, ""long term"""');
    expect(exportFileName("pdf", NOW)).toBe("phishing-awareness-training-2026-12-01.pdf");
  });

  it("renders the PDF page with totals and escaped text", () => {
    const html = assignmentsReportHtml({ company: "Acme <Ltd>", rows, now: NOW });
    expect(html).toContain("Acme &lt;Ltd&gt;");
    expect(html).toContain("3 assigned · 1 completed · 1 still to do");
    expect(html).toContain("Completion rate 50%");
    expect(html).toContain("(100%)");
    expect(html.toLowerCase()).not.toContain("fail");
    expect(assignmentsReportHtml({ company: null, rows: [], now: NOW })).toContain("No training has been assigned yet.");
  });
});

describe("training rules, waivers and completion", () => {
  const rule: RuleInput = { trigger: "clicked", course_id: "practice-email-refresher", required: true, due_days: 14, reminder_days: [7, 3], skip_if_reported: true, escalate_to_name: " Sam ", escalate_to_email: "Sam@Acme.example", enabled: true };
  const echo = (c: FakeCall): FakeResult => (c.op === "select" ? { count: 1, data: [] } : { data: { id: "r1", ...(c.values as object) } });

  it("tidies a rule as stored", () => {
    expect(ruleColumns({ ...rule, reminder_days: [7, 3, 3] })).toMatchObject({ reminder_days: [3, 7], escalate_to_name: "Sam", escalate_to_email: "sam@acme.example" });
    expect(ruleColumns({ ...rule, escalate_to_name: "  ", escalate_to_email: null })).toMatchObject({ escalate_to_name: null, escalate_to_email: null });
  });

  it("creates, updates and deletes the owner's rules", async () => {
    const f = fakeSupabase(echo);
    expect((await createRule(f.client, "owner-1", rule, "owner-1")).ok).toBe(true);
    expect(f.calls.find((c) => c.op === "insert")?.values).toMatchObject({ owner: "owner-1", created_by: "owner-1", required: true });
    expect(await createRule(f.client, "owner-1", { ...rule, escalate_to_email: null }, "owner-1")).toMatchObject({ ok: false, status: 400 });
    expect(await createRule(fakeSupabase(() => ({ count: 20 })).client, "owner-1", rule, "owner-1")).toMatchObject({ ok: false, status: 400 });
    expect(await createRule(fakeSupabase((c) => (c.op === "insert" ? { error: { message: "x" } } : {})).client, "o", rule, "o")).toMatchObject({ ok: false, status: 500 });

    const u = fakeSupabase(echo);
    expect((await updateRule(u.client, "owner-1", "r1", rule, NOW)).ok).toBe(true);
    expect(u.calls[0].filters).toContainEqual(["eq", "owner", "owner-1"]);
    expect(await updateRule(u.client, "owner-1", "r1", { ...rule, due_days: null }, NOW)).toMatchObject({ ok: false, status: 400 });
    expect(await updateRule(fakeSupabase(() => ({ data: null })).client, "owner-1", "r1", rule)).toMatchObject({ ok: false, status: 404 });
    expect(await updateRule(fakeSupabase(() => ({ error: { message: "x" } })).client, "owner-1", "r1", rule)).toMatchObject({ ok: false, status: 500 });

    expect(await deleteRule(fakeSupabase(() => ({ data: { id: "r1" } })).client, "owner-1", "r1")).toEqual({ ok: true, value: { id: "r1" } });
    expect(await deleteRule(fakeSupabase(() => ({ data: null })).client, "owner-1", "r1")).toMatchObject({ ok: false, status: 404 });
    expect(await deleteRule(fakeSupabase(() => ({ error: { message: "x" } })).client, "owner-1", "r1")).toMatchObject({ ok: false, status: 500 });
  });

  it("lists rules and assignments, and throws on errors", async () => {
    expect(await listRules(fakeSupabase(() => ({ data: [{ id: "r1" }] })).client, "o")).toEqual([{ id: "r1" }]);
    expect(await listAssignments(fakeSupabase(() => ({ data: null })).client, "o")).toEqual([]);
    await expect(listRules(fakeSupabase(() => ({ error: { message: "x" } })).client, "o")).rejects.toMatchObject({ message: "x" });
    await expect(listAssignments(fakeSupabase(() => ({ error: { message: "y" } })).client, "o")).rejects.toMatchObject({ message: "y" });
  });

  it("waives open training with a reason, by someone allowed to", async () => {
    const f = fakeSupabase((c) => (c.op === "select" ? { data: assignment() } : { data: { ...assignment(), ...(c.values as object) } }));
    const r = await waiveAssignment(f.client, "owner-1", "a1", { reason: "  Long-term leave ", actorId: "owner-1", canWaive: true }, NOW);
    expect(r.ok && r.value.waived_reason).toBe("Long-term leave");
    expect(f.calls[1].filters).toEqual(expect.arrayContaining([["is", "completed_at", null], ["is", "waived_at", null]]));
    expect(await waiveAssignment(f.client, "owner-1", "a1", { reason: "no", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 409 });
    expect(await waiveAssignment(f.client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: false })).toMatchObject({ ok: false, status: 403 });
    const done = fakeSupabase(() => ({ data: assignment({ completed_at: iso(-1) }) }));
    expect(await waiveAssignment(done.client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 409 });
    expect(await waiveAssignment(fakeSupabase(() => ({ data: null })).client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 404 });
    expect(await waiveAssignment(fakeSupabase(() => ({ error: { message: "x" } })).client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 500 });
    const raced = fakeSupabase((c) => (c.op === "select" ? { data: assignment() } : { data: null }));
    expect(await waiveAssignment(raced.client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 409 });
    const uErr = fakeSupabase((c) => (c.op === "select" ? { data: assignment() } : { error: { message: "u" } }));
    expect(await waiveAssignment(uErr.client, "owner-1", "a1", { reason: "Long-term leave", actorId: "x", canWaive: true })).toMatchObject({ ok: false, status: 500 });
  });

  it("completes a course only when the quiz is passed", async () => {
    const course = COURSES.find((c) => c.id === "spotting-phishing");
    const right = course?.quiz.map((q) => q.answer) ?? [];
    const f = fakeSupabase();
    const r = await completeAssignment(f.client, assignment(), right, NOW);
    expect(r.ok && r.value).toMatchObject({ passed: true, completed: true, alreadyDone: false, score: 100 });
    expect(f.calls[0].values).toEqual({ completed_at: NOW.toISOString(), score: 100 });

    const wrong = right.map((a) => (a + 1) % 4);
    const miss = fakeSupabase();
    const m = await completeAssignment(miss.client, assignment(), wrong, NOW);
    expect(m.ok && m.value).toMatchObject({ passed: false, completed: false });
    expect(miss.calls).toHaveLength(0);

    expect((await completeAssignment(f.client, assignment({ completed_at: iso(-1) }), right)).ok).toBe(true);
    const again = await completeAssignment(fakeSupabase().client, assignment({ completed_at: iso(-1) }), right);
    expect(again.ok && again.value.alreadyDone).toBe(true);
    expect(await completeAssignment(f.client, assignment({ course_id: "gone" }), right)).toMatchObject({ ok: false, status: 404 });
    expect(await completeAssignment(fakeSupabase(() => ({ error: { message: "x" } })).client, assignment(), right)).toMatchObject({ ok: false, status: 500 });
  });
});

describe("awareness in the evidence pack and the Lookout report", () => {
  const evidence = awarenessEvidence([assignment({ completed_at: iso(-1) })], [{ name: "November", completed_at: iso(-5), window_end: iso(-6), summary: { reportRate: 40, clickRate: 10 } }], NOW);

  it("answers the insurance training question from real completions", async () => {
    const { insuranceAnswers } = await import("../evidencePack");
    const base = { rows: [], scannedSites: [], m365Checked: null, workspaceChecked: null, answers: [] };
    const training = (awareness: typeof evidence) => insuranceAnswers({ ...base, awareness }).find((a) => a.id === "training");
    expect(training(evidence)).toMatchObject({ source: "evidenced", answer: "Yes" });
    expect(training(null)).toMatchObject({ source: "not_evidenced" });
  });

  it("adds a totals-only section to the Lookout report", async () => {
    const { renderLookoutReportHtml } = await import("../lookoutReportPdf");
    const report = { period_start: "2026-11-01", period_end: "2026-11-30", status: "published" as const, summary: "s", published_at: null, acknowledged_at: null };
    const html = renderLookoutReportHtml({ report, items: [], gallery: [], awareness: evidence, now: NOW });
    expect(html).toContain("Staff phishing awareness");
    expect(html).toContain("40% of staff reported it");
    expect(html).not.toContain("ann@acme.example");
    expect(renderLookoutReportHtml({ report, items: [], gallery: [], now: NOW })).not.toContain("Staff phishing awareness");
  });
});
