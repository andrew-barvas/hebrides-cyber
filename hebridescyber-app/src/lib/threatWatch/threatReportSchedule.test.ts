import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ListedExposure } from "./exposureList";
import { memoryDb, type MemoryDb } from "./testDb";

const list = vi.hoisted(() => ({ loadExposureList: vi.fn(), countExposures: vi.fn() }));
vi.mock("./exposureList", async (orig) => ({ ...(await orig<typeof import("./exposureList")>()), ...list }));

import { isReportDue, pdfReportDue, type PlanCheck } from "../scheduledReports";
import {
  createThreatSchedule,
  deleteThreatSchedule,
  listThreatSchedules,
  runDueThreatReport,
  scheduleCreateSchema,
  scheduleUpdateSchema,
  storedSections,
  THREAT_SCHEDULE_MAX,
  updateThreatSchedule,
  type ThreatScheduleRow,
} from "./threatReportSchedule";

const NOW = new Date("2026-12-17T12:00:00.000Z");
const OWNER = "o1", ADMIN = "u-admin", GONE = "u-gone";

const row = (id: string, label: string): ListedExposure =>
  ({
    id,
    asset: { kind: "web_host", kindLabel: "Website", label },
    verdict: "exposed",
    verdictLabel: "Exposed",
    status: "open",
    statusLabel: "Open",
    firstSeenAt: "2026-12-01T00:00:00Z",
    lastCheckedAt: "2026-12-16T00:00:00Z",
    threat: { slug: "big-bug", name: "Big bug", severity: "critical", kev: true, epss: null },
    assetId: `a-${id}`,
    priority: { score: 80, reason: "" },
    workStatus: "open",
    workStatusLabel: "Open",
    mitigated: false,
    assignee: null,
    dueAt: null,
    overdue: false,
  }) as unknown as ListedExposure;

let db: MemoryDb;
let sent: Array<{ to: string; subject: string; html: string; attachments: Array<{ filename: string; content: Buffer }> }>;
const send = vi.fn(async (m: { to: string; subject: string; html: string; attachments: Array<{ filename: string; content: Buffer }> }) => {
  sent.push(m);
  return { ok: true };
});
const planCheck = vi.fn<(ownerId: string) => Promise<PlanCheck>>(async () => "ok");

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  sent = [];
  send.mockClear();
  planCheck.mockReset().mockResolvedValue("ok");
  // The view's filters decide the rows: only "production" ones match this view.
  list.loadExposureList.mockReset().mockImplementation(async (_s, _scope, input: { filters: { environment?: string[] } }) => ({
    ok: true,
    exposures: input.filters.environment?.includes("production") ? [row("e1", "prod.example.test")] : [row("e1", "prod.example.test"), row("e2", "test.example.test")],
    nextCursor: null,
  }));
  list.countExposures.mockReset().mockResolvedValue(1);
  db = memoryDb({
    users: [
      { id: OWNER, email: "owner@example.test" },
      { id: ADMIN, email: "admin@example.test" },
      { id: GONE, email: "gone@example.test" },
    ],
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [{ team_id: "team", user_id: ADMIN, role: "admin" }],
    saved_views: [
      { id: "11111111-1111-4111-8111-111111111111", owner: OWNER, created_by: ADMIN, scope: "threat_exposures", name: "Production", shared: false, is_default: false, filters: { environment: ["production"] }, sort: "priority", group_by: null, columns: [], updated_at: "x" },
      { id: "22222222-2222-4222-8222-222222222222", owner: OWNER, created_by: GONE, scope: "threat_exposures", name: "Theirs", shared: false, is_default: false, filters: {}, sort: "priority", group_by: null, columns: [], updated_at: "x" },
      { id: "33333333-3333-4333-8333-333333333333", owner: "o2", created_by: "x", scope: "threat_exposures", name: "Elsewhere", shared: true, is_default: false, filters: {}, sort: "priority", group_by: null, columns: [], updated_at: "x" },
    ],
    account_tags: [],
    scheduled_reports: [],
    threat_risk_acceptances: [],
    threat_exposure_mitigations: [],
    threat_exposure_events: [],
  });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const VIEW = "11111111-1111-4111-8111-111111111111";
const input = (over = {}) => scheduleCreateSchema.parse({ view_id: VIEW, sections: ["headline", "by_asset"], format: "csv", frequency: "weekly", recipients: ["Admin@Example.test", "owner@example.test"], ...over });
const create = (over = {}, callerId = ADMIN) => createThreatSchedule(db.client, { ownerId: OWNER, callerId, input: input(over) });
const stored = () => db.rows("scheduled_reports")[0] as unknown as ThreatScheduleRow;
const run = (report = stored(), now = NOW) => runDueThreatReport(db.client, report, { siteUrl: "https://www.example.test", send, planCheck, now });

describe("setting one up", () => {
  it("saves the view, sections and who set it up, and audits it", async () => {
    const r = await create();
    expect(r).toMatchObject({ ok: true, schedule: { viewId: VIEW, sections: ["headline", "by_asset"], format: "csv", recipients: ["admin@example.test", "owner@example.test"], mine: true, needsView: false } });
    expect(stored()).toMatchObject({ kind: "threat_watch", created_by: ADMIN, threat_view_id: VIEW, target_url: null, next_due: null });
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_report.scheduled", metadata: { op: "created" } });
    expect((await listThreatSchedules(db.client, OWNER, OWNER)).ok && (await listThreatSchedules(db.client, OWNER, OWNER) as { schedules: unknown[] }).schedules).toHaveLength(1);
  });

  it("sends only to people on the account", async () => {
    expect(await create({ recipients: ["it@supplier.example"] })).toMatchObject({ ok: false, status: 400, code: "recipient_not_on_account" });
    expect(db.rows("scheduled_reports")).toHaveLength(0);
  });

  it("needs a view the setter can use, on this account", async () => {
    expect(await create({ view_id: "22222222-2222-4222-8222-222222222222" })).toMatchObject({ ok: false, status: 404, code: "view_missing" });
    expect(await create({ view_id: "33333333-3333-4333-8333-333333333333" })).toMatchObject({ ok: false, status: 404 });
    expect(scheduleCreateSchema.safeParse({ ...input(), view_id: undefined }).success).toBe(false);
  });

  it("has a limit, and the scan reports' rows are never touched", async () => {
    db.tables.scheduled_reports = Array.from({ length: THREAT_SCHEDULE_MAX }, (_, i) => ({ id: `s${i}`, owner: OWNER, kind: "threat_watch" }));
    expect(await create()).toMatchObject({ ok: false, status: 409, code: "too_many" });
    db.tables.scheduled_reports = [{ id: "scan1", owner: OWNER, kind: "scan", frequency: "weekly", format: "pdf", recipients: ["x@y.test"], enabled: true }];
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id: "scan1", input: { enabled: false } })).toMatchObject({ ok: false, status: 404 });
    expect(await deleteThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id: "scan1" })).toMatchObject({ ok: false, status: 404 });
    expect(db.rows("scheduled_reports")[0].enabled).toBe(true);
  });

  it("someone else can pause it, but not switch it to a view they can't open", async () => {
    await create();
    const id = stored().id;
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: OWNER, id, input: { enabled: false } })).toMatchObject({ ok: true, schedule: { enabled: false, mine: false } });
    expect(stored().created_by).toBe(ADMIN);
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: OWNER, id, input: { view_id: VIEW } })).toMatchObject({ ok: false, status: 404 });
    // Once shared, choosing it makes them the one it's read as.
    db.rows("saved_views")[0].shared = true;
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: OWNER, id, input: { view_id: VIEW } })).toMatchObject({ ok: true, schedule: { mine: true } });
    expect(stored().created_by).toBe(OWNER);
  });

  it("reads stored sections back safely", () => {
    expect(storedSections(["trends", "nonsense", "headline"])).toEqual(["headline", "trends"]);
    expect(storedSections(null)).toEqual(["headline"]);
  });
});

describe("when the database or the team can't be read", () => {
  it("says so on every change, and a missing table is 'not available yet'", async () => {
    db.fail({ table: "scheduled_reports", op: "select", message: "no table", code: "42P01", once: true });
    expect(await listThreatSchedules(db.client, OWNER, ADMIN)).toMatchObject({ ok: false, status: 503 });
    db.fail({ table: "scheduled_reports", op: "select", message: "boom", once: true });
    expect(await listThreatSchedules(db.client, OWNER, ADMIN)).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "scheduled_reports", op: "select", message: "boom", once: true });
    expect(await create()).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "saved_views", op: "select", message: "boom", once: true });
    expect(await create()).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "team_members", op: "select", message: "boom", once: true });
    expect(await create()).toMatchObject({ ok: false, status: 500, error: "could not read the team" });
    db.fail({ table: "scheduled_reports", op: "insert", message: "boom", once: true });
    expect(await create()).toMatchObject({ ok: false, status: 500 });
    expect(db.rows("scheduled_reports")).toHaveLength(0);
  });

  it("an update or delete that fails changes nothing, and one for a missing row is 404", async () => {
    await create();
    const id = stored().id;
    db.fail({ table: "scheduled_reports", op: "update", message: "boom", once: true });
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id, input: { enabled: false } })).toMatchObject({ ok: false, status: 500 });
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id: "nope", input: { enabled: false } })).toMatchObject({ ok: false, status: 404 });
    expect(await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id, input: { view_id: "22222222-2222-4222-8222-222222222222" } })).toMatchObject({ ok: false, status: 404 });
    db.fail({ table: "scheduled_reports", op: "delete", message: "boom", once: true });
    expect(await deleteThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id })).toMatchObject({ ok: false, status: 500 });
    expect(stored().enabled).toBe(true);
  });

  it("an update can change each part, and needs something to change", async () => {
    await create();
    const r = await updateThreatSchedule(db.client, { ownerId: OWNER, callerId: ADMIN, id: stored().id, input: { sections: ["trends"], format: "json", frequency: "daily", recipients: ["owner@example.test"] } });
    expect(r).toMatchObject({ ok: true, schedule: { sections: ["trends"], format: "json", frequency: "daily", recipients: ["owner@example.test"] } });
    expect(scheduleUpdateSchema.safeParse({}).success).toBe(false);
  });

  it("a team it can't read at send time is an error that leaves it due", async () => {
    await create();
    db.fail({ table: "team_members", op: "select", message: "boom", once: true });
    await expect(run()).rejects.toThrow(/team|people/);
    expect(stored().last_sent ?? null).toBeNull();
  });
});

describe("the file and the email", () => {
  it("JSON for a report the owner set up from a shared view", async () => {
    db.rows("saved_views")[0].shared = true;
    await create({ format: "json" }, OWNER);
    expect(await run()).toMatchObject({ kind: "sent" });
    const json = JSON.parse(sent[0].attachments[0].content.toString("utf8"));
    expect(json.exposures).toHaveLength(1);
    expect(sent[0].attachments[0].filename).toBe("threat-watch-report-2026-12-17.json");
  });

  it("the email names the view safely and says when the report was cut short", async () => {
    db.rows("saved_views")[0].name = "Prod <&> \"live\"";
    list.countExposures.mockResolvedValue(5000);
    list.loadExposureList.mockImplementation(async (_s: unknown, _scope: unknown, input: { cursor?: string | null }) => ({
      ok: true,
      exposures: Array.from({ length: 100 }, (_, i) => row(`${input.cursor ?? "p"}-${i}`, `h${i}.example.test`)),
      nextCursor: String(Number(input.cursor ?? 0) + 1),
    }));
    await create();
    expect(await run()).toMatchObject({ kind: "sent" });
    expect(sent[0].html).toContain("Prod &#60;&#38;&#62; &#34;live&#34;");
    expect(sent[0].html).toContain("The report covers the first 1000 matching rows.");
    expect(sent[0].html).toMatch(/\/dashboard\/threats\/exposures\?account=[^"]+"/);
    expect(sent[0].subject).toBe('Threat Watch report: Prod <&> "live"');
  });
});

describe("sending it", () => {
  it("sends when due, with only the view's rows, and records it", async () => {
    await create();
    expect(isReportDue(stored().next_due, NOW)).toBe(true);
    const outcome = await run();
    expect(outcome).toMatchObject({ kind: "sent", delivered: ["admin@example.test", "owner@example.test"], dropped: [] });
    expect(list.loadExposureList.mock.calls[0][1]).toMatchObject({ ownerId: OWNER, viewerId: ADMIN });
    const csv = sent[0].attachments[0].content.toString("utf8");
    expect(sent[0].attachments[0].filename).toBe("threat-watch-report-2026-12-17.csv");
    expect(csv).toContain("prod.example.test");
    expect(csv).not.toContain("test.example.test");
    expect(sent[0].subject).toBe("Threat Watch report: Production");
    expect(stored()).toMatchObject({ last_sent: NOW.toISOString(), next_due: "2026-12-24T12:00:00.000Z" });
    expect(isReportDue(stored().next_due, NOW)).toBe(false);
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_report.sent", actor: null, metadata: { delivered: 2, rows: 1 } });
  });

  it("draws a PDF without a browser", async () => {
    await create({ format: "pdf" });
    expect(await run()).toMatchObject({ kind: "sent" });
    expect(sent[0].attachments[0].content.subarray(0, 5).toString("latin1")).toBe("%PDF-");
  });

  it("leaves out anyone who has left the account, and waits when nobody is left", async () => {
    await create();
    db.rows("saved_views")[0].shared = true;
    db.tables.team_members = [];
    expect(await run()).toMatchObject({ kind: "sent", delivered: ["owner@example.test"], dropped: ["admin@example.test"] });
    db.rows("scheduled_reports")[0].recipients = ["admin@example.test"];
    db.rows("scheduled_reports")[0].next_due = null;
    expect(await run()).toEqual({ kind: "skipped", reason: "no_recipients" });
  });

  it("a deleted view waits for another, never reports everything", async () => {
    await create();
    db.rows("scheduled_reports")[0].threat_view_id = null;
    expect(await run()).toEqual({ kind: "skipped", reason: "needs_view" });
    expect(list.loadExposureList).not.toHaveBeenCalled();
    expect(sent).toHaveLength(0);
  });

  it("a personal view whose maker has left can't be read for them", async () => {
    await create();
    db.tables.team_members = [];
    db.rows("scheduled_reports")[0].recipients = ["owner@example.test"];
    expect(await run()).toEqual({ kind: "skipped", reason: "setter_gone" });
    expect(sent).toHaveLength(0);
  });

  it("checks the plan and Threat Watch at send time, and stays due", async () => {
    await create();
    planCheck.mockResolvedValueOnce("denied");
    expect(await run()).toEqual({ kind: "skipped", reason: "not_entitled" });
    planCheck.mockResolvedValueOnce("error");
    await expect(run()).rejects.toThrow("plan");
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await run()).toEqual({ kind: "skipped", reason: "threat_watch_off" });
    expect(stored().next_due).toBeNull();
  });

  it("a list it can't read is an error that leaves it due, not an empty report", async () => {
    await create();
    list.loadExposureList.mockResolvedValueOnce({ ok: false, status: 500, error: "boom" });
    await expect(run()).rejects.toThrow("boom");
    expect(sent).toHaveLength(0);
    expect(stored().last_sent ?? null).toBeNull();
  });

  it("nobody received it: not marked sent", async () => {
    await create();
    send.mockResolvedValue({ ok: false, error: "no key" } as never);
    expect(await run()).toMatchObject({ kind: "undelivered" });
    expect(stored().last_sent ?? null).toBeNull();
    send.mockImplementation(async (m) => (sent.push(m), { ok: true }));
  });

  it("a Threat Watch PDF never makes the job install a browser", () => {
    expect(pdfReportDue([{ enabled: true, format: "pdf", next_due: null, kind: "threat_watch" }], NOW)).toBe(false);
    expect(pdfReportDue([{ enabled: true, format: "pdf", next_due: null, kind: "scan" }], NOW)).toBe(true);
    expect(pdfReportDue([{ enabled: true, format: "pdf", next_due: null }], NOW)).toBe(true);
  });
});
