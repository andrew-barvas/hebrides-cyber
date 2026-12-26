import { PDFDocument, PDFPage } from "pdf-lib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Portfolio, PortfolioClient } from "./portfolioView";
import { memoryDb, type MemoryDb } from "./testDb";

const port = vi.hoisted(() => ({ loadPortfolio: vi.fn() }));
vi.mock("./portfolio", async (orig) => ({ ...(await orig<typeof import("./portfolio")>()), ...port }));

import type { PlanCheck } from "../scheduledReports";
import {
  createPortfolioSchedule,
  deletePortfolioSchedule,
  INTERNAL_BANNER,
  listPortfolioSchedules,
  PORTFOLIO_SCHEDULE_MAX,
  portfolioReportHtml,
  portfolioScheduleCreateSchema,
  portfolioScheduleUpdateSchema,
  renderPortfolioReport,
  runDuePortfolioReport,
  updatePortfolioSchedule,
  type PortfolioScheduleRow,
} from "./portfolioReport";

const NOW = new Date("2026-12-17T12:00:00.000Z");
const AGENCY = "o-agency", STAFF = "u-staff";

const client = (n: number, over: Partial<PortfolioClient> = {}): PortfolioClient => ({
  ownerId: `c${n}`,
  label: `client${n}@example.test`,
  own: false,
  role: "admin",
  canAct: true,
  access: "full",
  countsRead: true,
  overdue: "ok",
  cells: { "big-bug": { exposed: n % 2, possibly: 0, notSeen: 1, couldntCheck: 0, checkFailed: 0, fixed: 0, overdue: 0, updatedAt: "x" } },
  totals: { exposed: n % 2, possibly: 0, couldntCheck: 0, checkFailed: 0, overdue: 0, threatsExposed: n % 2, unchecked: 0, checked: 1 },
  ...over,
});
const portfolio = (clients: PortfolioClient[], over: Partial<Portfolio> = {}): Portfolio => ({
  generatedAt: NOW.toISOString(),
  clientsRead: true,
  threats: [{ slug: "big-bug", name: "Big <bug>", severity: "critical", cves: ["CVE-2026-1"], checkable: true }],
  clients,
  ...over,
});

let db: MemoryDb;
let sent: Array<{ to: string; subject: string; html: string; attachments: Array<{ filename: string; content: Buffer }> }>;
const send = vi.fn(async (m: (typeof sent)[number]) => {
  sent.push(m);
  return { ok: true };
});
const planCheck = vi.fn<(ownerId: string) => Promise<PlanCheck>>(async () => "ok");

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  sent = [];
  send.mockClear();
  planCheck.mockReset().mockResolvedValue("ok");
  port.loadPortfolio.mockReset().mockResolvedValue(portfolio([client(1), client(2, { access: "unread", countsRead: false, totals: null })]));
  db = memoryDb({
    users: [{ id: AGENCY, email: "boss@agency.test" }, { id: STAFF, email: "staff@agency.test" }],
    teams: [{ id: "team", owner_id: AGENCY }],
    team_members: [{ team_id: "team", user_id: STAFF, role: "developer" }],
    scheduled_reports: [],
  });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("the report", () => {
  it("says it's internal, lists every client, escapes, and never shows an unread one as zero", () => {
    const html = portfolioReportHtml(portfolio([client(1), client(2, { access: "unread", countsRead: false, totals: null }), client(3, { access: "none" })]));
    expect(html).toContain(INTERNAL_BANNER);
    expect(html).toContain("<title>Internal:");
    expect(html).toContain("client1@example.test");
    expect(html).toContain("Big &lt;bug&gt;");
    expect(html).toMatch(/<td>client2@example\.test<\/td><td>Can make changes<\/td><td>Couldn(&#39;|')t check<\/td>/);
    expect(html).toContain("Not on a paid plan");
    expect(html).not.toMatch(/<img/i);
  });

  it("the PDF has the banner on every page and no logo", async () => {
    const drawn = vi.spyOn(PDFPage.prototype, "drawText");
    const file = await renderPortfolioReport(portfolio(Array.from({ length: 120 }, (_, i) => client(i))), "pdf");
    const doc = await PDFDocument.load(new Uint8Array(file.content));
    expect(file.filename).toBe("internal-threat-watch-all-clients-2026-12-17.pdf");
    expect(doc.getPageCount()).toBeGreaterThan(1);
    expect(drawn.mock.calls.filter(([t]) => t === INTERNAL_BANNER)).toHaveLength(doc.getPageCount());
  });

  it("the CSV is every client and threat, and a list of clients it couldn't read is refused", async () => {
    const csv = await renderPortfolioReport(portfolio([client(1)]), "csv");
    expect(csv.filename).toBe("internal-threat-watch-all-clients-2026-12-17.csv");
    expect(csv.content.toString("utf8")).toContain("client1@example.test");
    await expect(renderPortfolioReport(portfolio([], { clientsRead: false }), "pdf")).rejects.toThrow("clients");
  });

  it("lists 200 clients in the PDF and points to the CSV for the rest", () => {
    expect(portfolioReportHtml(portfolio(Array.from({ length: 230 }, (_, i) => client(i))))).toContain("And 30 more accounts, in the CSV.");
  });
});

describe("schedules", () => {
  const input = (over = {}) => portfolioScheduleCreateSchema.parse({ format: "pdf", frequency: "weekly", recipients: ["Staff@agency.test"], ...over });
  const stored = () => db.rows("scheduled_reports")[0] as unknown as PortfolioScheduleRow;
  const run = () => runDuePortfolioReport(db.client, stored(), { siteUrl: "https://www.example.test", send, planCheck, now: NOW });

  it("are the account's own, to its own people, kept apart from client reports", async () => {
    expect(await createPortfolioSchedule(db.client, AGENCY, input())).toMatchObject({ ok: true, schedule: { format: "pdf", recipients: ["staff@agency.test"] } });
    expect(stored()).toMatchObject({ owner: AGENCY, kind: "threat_portfolio", created_by: AGENCY, threat_view_id: null });
    expect(await createPortfolioSchedule(db.client, AGENCY, input({ recipients: ["someone@client.example"] }))).toMatchObject({ ok: false, status: 400, code: "recipient_not_on_account" });
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_portfolio.scheduled" });
    db.tables.scheduled_reports.push({ id: "tw", owner: AGENCY, kind: "threat_watch", enabled: true });
    const list = await listPortfolioSchedules(db.client, AGENCY);
    expect(list.ok && list.schedules.map((s) => s.id)).toEqual([stored().id]);
    expect(await updatePortfolioSchedule(db.client, AGENCY, "tw", { enabled: false })).toMatchObject({ ok: false, status: 404 });
    expect(await deletePortfolioSchedule(db.client, AGENCY, "tw")).toMatchObject({ ok: false, status: 404 });
  });

  it("have a limit, and can be paused and removed", async () => {
    db.tables.scheduled_reports = Array.from({ length: PORTFOLIO_SCHEDULE_MAX }, (_, i) => ({ id: `p${i}`, owner: AGENCY, kind: "threat_portfolio" }));
    expect(await createPortfolioSchedule(db.client, AGENCY, input())).toMatchObject({ ok: false, status: 409, code: "too_many" });
    db.tables.scheduled_reports = [];
    await createPortfolioSchedule(db.client, AGENCY, input());
    expect(await updatePortfolioSchedule(db.client, AGENCY, stored().id, { enabled: false, recipients: ["outsider@example.test"] })).toMatchObject({ ok: false, code: "recipient_not_on_account" });
    expect(await updatePortfolioSchedule(db.client, AGENCY, stored().id, { enabled: false })).toMatchObject({ ok: true, schedule: { enabled: false } });
    expect(await deletePortfolioSchedule(db.client, AGENCY, stored().id)).toEqual({ ok: true });
  });

  it("sends when due, marked internal, read as the account that day, and records it", async () => {
    await createPortfolioSchedule(db.client, AGENCY, input({ recipients: ["staff@agency.test", "boss@agency.test"] }));
    expect(await run()).toMatchObject({ kind: "sent", delivered: ["staff@agency.test", "boss@agency.test"], dropped: [] });
    expect(port.loadPortfolio).toHaveBeenCalledWith(db.client, AGENCY, { now: NOW });
    expect(sent[0].subject).toBe("Internal: Threat Watch across all your clients");
    expect(sent[0].html).toContain(INTERNAL_BANNER);
    expect(sent[0].attachments[0].filename).toMatch(/^internal-/);
    expect(stored()).toMatchObject({ last_sent: NOW.toISOString(), next_due: "2026-12-24T12:00:00.000Z" });
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_portfolio.sent", actor: null });
  });

  it("drops anyone who left the team, and rechecks the plan and Threat Watch, staying due", async () => {
    await createPortfolioSchedule(db.client, AGENCY, input({ recipients: ["staff@agency.test", "boss@agency.test"] }));
    db.tables.team_members = [];
    expect(await run()).toMatchObject({ kind: "sent", delivered: ["boss@agency.test"], dropped: ["staff@agency.test"] });
    db.rows("scheduled_reports")[0].recipients = ["staff@agency.test"];
    db.rows("scheduled_reports")[0].next_due = null;
    expect(await run()).toEqual({ kind: "skipped", reason: "no_recipients" });
    db.rows("scheduled_reports")[0].recipients = ["boss@agency.test"];
    planCheck.mockResolvedValueOnce("denied");
    expect(await run()).toEqual({ kind: "skipped", reason: "not_entitled" });
    planCheck.mockResolvedValueOnce("error");
    await expect(run()).rejects.toThrow("plan");
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await run()).toEqual({ kind: "skipped", reason: "threat_watch_off" });
    expect(stored().next_due).toBeNull();
  });

  it("a list of clients it can't read fails the send and leaves it due", async () => {
    await createPortfolioSchedule(db.client, AGENCY, input());
    port.loadPortfolio.mockResolvedValueOnce(portfolio([], { clientsRead: false }));
    await expect(run()).rejects.toThrow("clients");
    expect(sent).toHaveLength(0);
    send.mockResolvedValueOnce({ ok: false, error: "no key" } as never);
    expect(await run()).toMatchObject({ kind: "undelivered" });
    expect(stored().last_sent ?? null).toBeNull();
  });

  it("say so when the database or the team can't be read, and change nothing", async () => {
    db.fail({ table: "scheduled_reports", op: "select", message: "no table", code: "42P01", once: true });
    expect(await listPortfolioSchedules(db.client, AGENCY)).toMatchObject({ ok: false, status: 503 });
    db.fail({ table: "scheduled_reports", op: "select", message: "boom", once: true });
    expect(await createPortfolioSchedule(db.client, AGENCY, input())).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "scheduled_reports", op: "insert", message: "boom", once: true });
    expect(await createPortfolioSchedule(db.client, AGENCY, input())).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "team_members", op: "select", message: "boom", once: true });
    expect(await createPortfolioSchedule(db.client, AGENCY, input())).toMatchObject({ ok: false, status: 500 });
    await createPortfolioSchedule(db.client, AGENCY, input());
    const id = stored().id;
    db.fail({ table: "scheduled_reports", op: "update", message: "boom", once: true });
    expect(await updatePortfolioSchedule(db.client, AGENCY, id, { enabled: false })).toMatchObject({ ok: false, status: 500 });
    expect(await updatePortfolioSchedule(db.client, AGENCY, id, { format: "csv", frequency: "monthly", recipients: ["boss@agency.test"] })).toMatchObject({ ok: true, schedule: { format: "csv", frequency: "monthly" } });
    db.fail({ table: "scheduled_reports", op: "delete", message: "boom", once: true });
    expect(await deletePortfolioSchedule(db.client, AGENCY, id)).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "team_members", op: "select", message: "boom", once: true });
    await expect(run()).rejects.toThrow("people");
    expect(stored().last_sent ?? null).toBeNull();
    expect(portfolioScheduleUpdateSchema.safeParse({}).success).toBe(false);
  });
});
