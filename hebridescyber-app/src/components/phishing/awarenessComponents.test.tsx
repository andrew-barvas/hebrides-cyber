import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AwarenessDashboard } from "./AwarenessDashboard";
import { TrainingCourse } from "./TrainingCourse";
import { campaignTrend, recommendations, summariseCampaign } from "@/lib/phishing/results";

vi.mock("@/components/PlanUpsell", () => ({ default: () => <p>Upgrade to Pro</p> }));

type Reply = { status?: number; body?: unknown; blob?: Blob; headers?: Record<string, string> };
let routes: Record<string, Reply | ((init: RequestInit) => Reply)>;
let fetchMock: ReturnType<typeof vi.fn>;
const reply = (r: Reply) => ({ ok: (r.status ?? 200) < 400, status: r.status ?? 200, json: async () => r.body ?? {}, blob: async () => r.blob ?? new Blob(["x"]), headers: new Headers(r.headers ?? {}) }) as unknown as Response;

beforeEach(() => {
  routes = {};
  fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
    const key = `${init.method ?? "GET"} ${url.split("?")[0]}`;
    const r = routes[key] ?? routes[url.split("?")[0]];
    if (!r) return reply({ status: 404, body: { error: `no route ${key}` } });
    return reply(typeof r === "function" ? r(init) : r);
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const sent = (key: string) => fetchMock.mock.calls.filter((c) => `${(c[1] as RequestInit | undefined)?.method ?? "GET"} ${String(c[0]).split("?")[0]}` === key).map((c) => JSON.parse(String((c[1] as RequestInit).body ?? "{}")));

const can = { manageTemplates: true, editRules: true, viewAssignments: true, waive: true, viewResults: true };
const overview = (over: Record<string, unknown> = {}) => ({
  liveSending: false,
  account: { ownerId: "o", isOwner: true, role: null, isComplianceContact: false, can },
  accounts: [],
  templates: [{ id: "t1", name: "Parcel", version: 1, status: "draft" }],
  rules: [{ id: "r1", trigger: "clicked", course_id: "refresher", required: true, due_days: 14, reminder_days: [3], skip_if_reported: true, escalate_to_name: "Sam", escalate_to_email: "sam@acme.example", enabled: true }],
  assignments: [
    { id: "a1", recipient_email: "ann@acme.example", recipient_name: "Ann Lee", course_id: "refresher", required: true, assigned_at: "2026-11-01T00:00:00Z", due_at: "2020-01-01T00:00:00Z", completed_at: null, waived_at: null, waived_reason: null, reminder_count: 0, escalated_at: null },
    { id: "a2", recipient_email: "bob@acme.example", recipient_name: null, course_id: "refresher", required: true, assigned_at: "2026-11-01T00:00:00Z", due_at: null, completed_at: "2026-11-02T00:00:00Z", waived_at: null, waived_reason: null, reminder_count: 0, escalated_at: null },
  ],
  stats: { assigned: 2, completed: 1, waived: 0, overdue: 1, open: 1, rate: 50 },
  campaigns: [{ id: "c1", name: "November", status: "done", window_start: "2026-11-01T00:00:00Z", window_end: "2026-11-05T00:00:00Z" }],
  courses: [{ id: "refresher", title: "Practice email refresher", minutes: 5, summary: "s" }],
  triggers: [{ id: "clicked", label: "Opened the link" }, { id: "everyone", label: "Everyone" }],
  researchNote: "Training straight after a click can backfire.",
  ...over,
});

describe("AwarenessDashboard", () => {
  it("shows results, templates, rules with the research beside them, and training", async () => {
    routes["/api/awareness"] = { body: overview() };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    await screen.findByText(/Practice emails aren't being sent yet/);
    expect(screen.getByText("November")).toBeTruthy();
    expect(screen.getByText("Parcel")).toBeTruthy();
    expect(screen.getByText(/Opened the link → Practice email refresher/)).toBeTruthy();
    expect(screen.getByLabelText("What the research says").textContent).toContain("can backfire");
    expect(screen.getByText("Past its due date")).toBeTruthy();
    expect(screen.getByText(/1 of 2 completed \(50%\)/)).toBeTruthy();
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ headers: expect.objectContaining({ Authorization: "Bearer tok" }) });
  });

  it("shows the upgrade prompt when the plan doesn't include it", async () => {
    routes["/api/awareness"] = { status: 403, body: { error: "Pro", code: "plan_required" } };
    render(<AwarenessDashboard token="tok" plan="basic" />);
    expect(await screen.findByText("Upgrade to Pro")).toBeTruthy();
  });

  it("waives with a reason", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["POST /api/awareness/assignments/a1"] = { body: { assignment: {} } };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Waive" }));
    const waive = screen.getAllByRole("button", { name: "Waive" }).find((b) => (b as HTMLButtonElement).disabled) as HTMLButtonElement;
    expect(waive).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Reason for the waiver"), { target: { value: "Long-term leave" } });
    fireEvent.click(waive);
    await screen.findByText(/Waived, with your reason recorded/);
    expect(sent("POST /api/awareness/assignments/a1")).toEqual([{ action: "waive", reason: "Long-term leave" }]);
  });

  it("adds a rule", async () => {
    routes["/api/awareness"] = { body: overview({ rules: [] }) };
    routes["POST /api/awareness/rules"] = { status: 201, body: { rule: {} } };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
    fireEvent.click(screen.getByLabelText(/Required, with a due date/));
    fireEvent.change(screen.getByLabelText("Due after (days)"), { target: { value: "14" } });
    fireEvent.change(screen.getByLabelText("Reminder days"), { target: { value: "3, 7" } });
    fireEvent.change(screen.getByLabelText("Compliance contact name"), { target: { value: "Sam" } });
    fireEvent.change(screen.getByLabelText("Compliance contact email"), { target: { value: "sam@acme.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rule" }));
    await screen.findByText(/Rule saved/);
    expect(sent("POST /api/awareness/rules")[0]).toMatchObject({ trigger: "clicked", required: true, due_days: 14, reminder_days: [3, 7], escalate_to_email: "sam@acme.example" });
  });

  it("opens a template, approves it and explains the engineer review", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["GET /api/awareness/templates/t1"] = { body: { template: { id: "t1", name: "Parcel", subject: "s", sender_name: "n", sender_local_part: "x", body_html: "<p>Hi</p>", lesson_clues: ["a"], difficulty: "easy", landing: "lesson", status: "draft", version: 1, check_results: { blocking: [], passed: true } }, previewHtml: "<p>Hi Alex</p>" } };
    routes["POST /api/awareness/templates/t1"] = { body: { template: { id: "t1", status: "in_review" } } };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Our engineer reviews it next/)).toBeTruthy();
  });

  it("downloads an export", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["GET /api/awareness/export"] = { blob: new Blob(["a,b"]), headers: { "Content-Disposition": 'attachment; filename="t.csv"' } };
    const createUrl = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: vi.fn() }));
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(createUrl).toHaveBeenCalled());
  });

  it("shows a team member only what their role allows", async () => {
    routes["/api/awareness"] = { body: overview({ account: { ownerId: "o", isOwner: false, role: "member", isComplianceContact: false, can: { ...can, manageTemplates: false, editRules: false, viewAssignments: false, waive: false } }, accounts: [{ ownerId: "o", email: "owner@acme.example", role: "member" }], templates: [], assignments: [], stats: null }) };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    await screen.findByText("November");
    expect(screen.queryByText("Your practice emails")).toBeNull();
    expect(screen.queryByRole("button", { name: "Add a rule" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
    expect(screen.getByLabelText("Account")).toBeTruthy();
  });
});

describe("TrainingCourse", () => {
  const course = { id: "c", title: "Spotting phishing", minutes: 5, summary: "Short.", passMark: 50, sections: [{ heading: "Look at the sender", paragraphs: ["Check the address."] }], quiz: [{ question: "Q1?", options: ["Yes", "No"] }, { question: "Q2?", options: ["A", "B"] }] };

  it("explains an expired link", () => {
    render(<TrainingCourse token="t" course={null} done={false} waived={false} dueAt={null} />);
    expect(screen.getByText("This course link has expired")).toBeTruthy();
  });

  it("lets someone try again without fuss, then thanks them", async () => {
    let n = 0;
    routes["POST /api/training/complete"] = () => (++n === 1 ? { body: { score: 50, passed: false, completed: false, explanations: [{ correct: true, explain: "Good." }, { correct: false, explain: "Look again." }] } } : { body: { score: 100, passed: true, completed: true, explanations: [{ correct: true, explain: "Good." }, { correct: true, explain: "Yes." }] } });
    render(<TrainingCourse token="t" course={course} done={false} waived={false} dueAt="2026-12-15T00:00:00Z" />);
    expect(screen.getByText(/finish it by 15 December 2026/)).toBeTruthy();
    const check = screen.getByRole("button", { name: "Check my answers" }) as HTMLButtonElement;
    expect(check.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("Yes"));
    fireEvent.click(screen.getByLabelText("A"));
    fireEvent.click(check);
    expect(await screen.findByText(/Not quite. Look again./)).toBeTruthy();
    expect(document.body.textContent?.toLowerCase()).not.toMatch(/fail/);
    fireEvent.click(screen.getByLabelText("B"));
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("All done, thank you")).toBeTruthy();
    expect(JSON.parse(String((fetchMock.mock.calls[1][1] as RequestInit).body))).toEqual({ token: "t", answers: [0, 1] });
  });

  it("shows a done or waived course as such", () => {
    const { rerender } = render(<TrainingCourse token="t" course={course} done waived={false} dueAt={null} />);
    expect(screen.getByText("All done, thank you")).toBeTruthy();
    rerender(<TrainingCourse token="t" course={course} done={false} waived dueAt={null} />);
    expect(screen.getByText(/don't need to do this one/)).toBeTruthy();
  });

  it("shows an error from the server", async () => {
    routes["POST /api/training/complete"] = { status: 404, body: { error: "This course link has expired." } };
    render(<TrainingCourse token="t" course={course} done={false} waived={false} dueAt={null} />);
    fireEvent.click(screen.getByLabelText("Yes"));
    fireEvent.click(screen.getByLabelText("A"));
    fireEvent.click(screen.getByRole("button", { name: "Check my answers" }));
    expect(await screen.findByText("This course link has expired.")).toBeTruthy();
  });
});

describe("AwarenessDashboard account switching", () => {
  it("loads the chosen account and stays on it", async () => {
    routes["/api/awareness"] = { body: overview({ accounts: [{ ownerId: "o2", email: "other@acme.example", role: "admin" }] }) };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.change(await screen.findByLabelText("Account"), { target: { value: "o2" } });
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]) === "/api/awareness?account=o2")).toBe(true));
    await new Promise((r) => setTimeout(r, 20));
    const last = fetchMock.mock.calls.filter((c) => String(c[0]).startsWith("/api/awareness")).at(-1);
    expect(String(last?.[0])).toBe("/api/awareness?account=o2");
  });
});

describe("AwarenessDashboard, the rest of the controls", () => {
  const summary = summariseCampaign([{ id: "r0", department: null, delivery_status: "sent" }], [{ recipient_id: "r0", type: "reported" }]);
  const tpl = { id: "t1", name: "Parcel", subject: "s", sender_name: "n", sender_local_part: "x", body_html: "<p>Hi</p>", lesson_clues: ["a"], difficulty: "easy", landing: "lesson", status: "draft", version: 1, check_results: { blocking: [], passed: true } };

  it("writes a new template, saves an edit, sends a test and retires it", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["POST /api/awareness/templates"] = { status: 201, body: { template: { id: "t1" } } };
    routes["GET /api/awareness/templates/t1"] = { body: { template: tpl, previewHtml: "<p>Hi Alex</p>" } };
    routes["PATCH /api/awareness/templates/t1"] = { body: { template: { ...tpl, version: 2 }, newVersion: true } };
    routes["POST /api/awareness/templates/t1"] = (init) => (JSON.parse(String(init.body)).action === "test" ? { body: { sentTo: "me@acme.example" } } : { body: { template: { ...tpl, status: "retired" } } });
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Write a new one" }));
    fireEvent.click(screen.getByRole("button", { name: "Create draft" }));
    expect(await screen.findByText("Draft saved and checked.")).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: /Save/ }));
    expect(await screen.findByText(/Saved as version 2/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Send a test to myself" }));
    expect(await screen.findByText(/A test was sent to me@acme.example/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Retire" }));
    expect(await screen.findByText("Retired.")).toBeTruthy();
  });

  it("edits, cancels and removes a rule, and shows a server error", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["PATCH /api/awareness/rules"] = { status: 400, body: { error: "Pick a course." } };
    routes["DELETE /api/awareness/rules"] = { body: { ok: true } };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("When"), { target: { value: "everyone" } });
    fireEvent.change(screen.getByLabelText("Course"), { target: { value: "refresher" } });
    fireEvent.click(screen.getByLabelText(/Skip anyone who reported/));
    fireEvent.click(screen.getByLabelText("Switched on"));
    fireEvent.change(screen.getByLabelText("Compliance contact name"), { target: { value: "Sam Lee" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rule" }));
    expect(await screen.findByText("Pick a course.")).toBeTruthy();
    expect(sent("PATCH /api/awareness/rules")[0]).toMatchObject({ id: "r1", trigger: "everyone", skip_if_reported: false, escalate_to_name: "Sam Lee" });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Save rule" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByText("Rule removed.")).toBeTruthy();
  });

  it("opens campaign results, downloads a PDF and cancels a waiver", async () => {
    routes["/api/awareness"] = { body: overview() };
    routes["GET /api/awareness/campaigns/c1"] = { body: { campaign: { id: "c1", name: "November", status: "done" }, results: { summary, previous: null, trend: campaignTrend(summary, null), recommendations: recommendations(summary), people: [] } } };
    routes["GET /api/awareness/export"] = { blob: new Blob(["%PDF"]) };
    const createUrl = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: vi.fn() }));
    render(<AwarenessDashboard token="tok" plan="pro" />);
    fireEvent.click(await screen.findByRole("button", { name: "Results" }));
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]) === "/api/awareness/campaigns/c1")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Export PDF" }));
    await waitFor(() => expect(createUrl).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("button", { name: "Waive" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Reason for the waiver")).toBeNull();
  });

  it("says so when the page can't load", async () => {
    routes["/api/awareness"] = { status: 503, body: { error: "Phishing awareness isn't set up on this server yet." } };
    render(<AwarenessDashboard token="tok" plan="pro" />);
    expect(await screen.findByText(/isn't set up on this server yet/)).toBeTruthy();
  });
});
