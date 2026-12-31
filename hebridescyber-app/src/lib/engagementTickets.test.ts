import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";
import type { IssueState } from "./ticketIntegrations";
import type { TicketIntegrationRow, TicketProviderClient } from "./ticketLinks";

const m = vi.hoisted(() => ({ integration: vi.fn(), client: vi.fn(), notify: vi.fn(), audit: vi.fn() }));
vi.mock("./ticketLinks", async (o) => ({ ...(await o<typeof import("./ticketLinks")>()), findTicketIntegration: m.integration, buildProviderClient: m.client }));
vi.mock("./engagementNotify", () => ({ notifyCustomer: m.notify }));
vi.mock("./audit", () => ({ logAuditEvent: m.audit }));

import { followTestTickets, followTestTicketsNow, loadTestTickets, makeTestTicket, setAutoTickets, ticketBelongsTo } from "./engagementTickets";
import { loadTestFindings } from "./workList";

const NOW = new Date("2026-12-31T12:00:00.000Z");
const LATER = new Date("2026-12-31T15:00:00.000Z");
const E1 = { id: "e1", owner: "o1", reference: "HC-1" };
const SECRET = "Payload: ' or 1=1 --";
const finding = (n: number, over: Record<string, unknown> = {}) => ({
  id: `f${n}`, engagement_id: "e1", owner: "o1", host: "app.example", check_id: `manual:${n}`, severity: "high", title: `Finding ${n}`, remediation: "Check the owner", business_impact: "Orders are exposed", evidence: SECRET, status: "confirmed", ...over,
});

let db: MemoryDb;
let issues: Map<string, IssueState["status"]>;
let comments: string[];
let client: { [K in Exclude<keyof TicketProviderClient, "provider">]: ReturnType<typeof vi.fn> } & { provider: "jira" };
const work = (n = 1) => db.rows("engagement_finding_work").find((w) => w.check_id === `manual:${n}`);
const run = (now = NOW, over = {}) => followTestTickets(db.client, { now, ...over });

/** The report is published, so the finding now lives there with its retest result. */
function report(result: string, retestedAt: string | null, n = 1) {
  db.tables.engagement_reports = [{ id: "r1", engagement_id: "e1", status: "published" }];
  db.tables.engagement_report_items = [{ ...finding(n), id: `i${n}`, report_id: "r1", included: true, outcome: "confirmed", retest_status: result, retested_at: retestedAt }];
}

beforeEach(() => {
  for (const f of Object.values(m)) f.mockReset();
  issues = new Map();
  comments = [];
  let n = 0;
  client = {
    provider: "jira",
    createIssue: vi.fn(async () => {
      const key = `SEC-${++n}`;
      issues.set(key, "open");
      return { ok: true, url: `https://team.atlassian.net/browse/${key}`, issueKey: key };
    }),
    getIssue: vi.fn(async (key: string) => ({ status: issues.get(key) ?? "missing" })),
    addComment: vi.fn(async (_key: string, text: string) => (comments.push(text), { ok: true })),
    closeIssue: vi.fn(async (key: string) => (issues.set(key, "done"), { ok: true, detail: "Done" })),
  };
  m.integration.mockResolvedValue({ provider: "jira", jira_base_url: "https://team.atlassian.net", jira_project_key: "SEC", auto_close_enabled: false });
  m.client.mockReturnValue(client);
  m.notify.mockResolvedValue(true);
  db = memoryDb({ engagements: [{ ...E1, auto_tickets: true }], engagement_findings: [finding(1)] });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("making tickets", () => {
  it("makes one for each confirmed finding, with the fix and never our evidence, and none the next time", async () => {
    db.tables.engagement_findings.push(finding(2));
    expect(await run()).toMatchObject({ made: 2, errors: [] });
    expect(await run()).toMatchObject({ made: 0 });
    expect(client.createIssue).toHaveBeenCalledTimes(2);
    const sent = client.createIssue.mock.calls[0][0];
    expect(sent).toEqual({ title: "[HIGH] Finding 1", body: "Found on app.example in penetration test HC-1.\n\nOrders are exposed\n\nHow to fix it:\nCheck the owner", reportUrl: "https://www.hebridescyber.co.uk/dashboard/engagements/e1" });
    expect(JSON.stringify(client.createIssue.mock.calls)).not.toContain("1=1");
    expect(work()).toMatchObject({ issue_key: "SEC-1", issue_url: "https://team.atlassian.net/browse/SEC-1", ticket_claimed_at: null });
    expect(m.audit).toHaveBeenCalledWith(db.client, expect.objectContaining({ actorId: null, ownerId: "o1", action: "engagement_finding.ticket_created", resourceId: "e1" }));
  });

  it("makes none while the choice is off, or for one that is only information, a draft, fixed, or a risk they accepted", async () => {
    db.tables.engagements[0].auto_tickets = false;
    await run();
    db.tables.engagements[0].auto_tickets = true;
    db.tables.engagement_findings = [finding(1, { severity: "info" }), finding(2, { status: "draft" }), finding(3)];
    db.tables.engagement_risk_decisions = [{ id: "d1", owner: "o1", engagement_id: "e1", host: "app.example", check_id: "manual:3", review_on: "2027-06-01", created_at: "2026-12-01T00:00:00Z", ended_at: null }];
    await run();
    db.tables.engagement_risk_decisions = [];
    report("fixed", "2026-12-20T00:00:00Z", 4);
    await run();
    expect(client.createIssue).not.toHaveBeenCalled();
  });

  it("tries again later when the tracker says no or can't be reached, and still makes only one", async () => {
    client.createIssue.mockResolvedValueOnce({ ok: false, error: "Jira issue creation failed (503)" });
    expect(await run()).toMatchObject({ made: 0, waiting: 1 });
    expect(work()).toMatchObject({ ticket_claimed_at: null, ticket_failed_at: NOW.toISOString() });
    expect(await run(LATER)).toMatchObject({ made: 1 });
    expect(work()).toMatchObject({ issue_key: "SEC-1", ticket_failed_at: null });
  });

  it("doesn't try again by itself when the tracker may have made one", async () => {
    client.createIssue.mockResolvedValueOnce({ ok: false, error: "timed out", maybeMade: true });
    expect(await run()).toMatchObject({ made: 0, unsure: 1 });
    await run(LATER);
    expect(client.createIssue).toHaveBeenCalledTimes(1);
    const view = await loadTestTickets(db.client, E1, LATER);
    expect(view.tickets).toMatchObject([{ state: "unsure" }]);
    // They looked, and it wasn't there.
    const [f] = await loadTestFindings(db.client, "o1", LATER);
    expect(await makeTestTicket(db.client, client as unknown as TicketProviderClient, "o1", f, { by: "o1", now: LATER })).toMatchObject({ outcome: "made", issueKey: "SEC-1" });
  });

  it("makes one ticket when two of us try at once", async () => {
    const [f] = await loadTestFindings(db.client, "o1", NOW);
    const both = await Promise.all([run(), makeTestTicket(db.client, client as unknown as TicketProviderClient, "o1", f, { by: "o1", now: NOW })]);
    expect(client.createIssue).toHaveBeenCalledTimes(1);
    expect(both[1].outcome).toMatch(/made|busy|has/);
  });

  it("gives up on this account for now after three refusals in a row", async () => {
    db.tables.engagement_findings = [1, 2, 3, 4, 5].map((n) => finding(n));
    client.createIssue.mockResolvedValue({ ok: false, error: "no" });
    expect(await run()).toMatchObject({ waiting: 5 });
    expect(client.createIssue).toHaveBeenCalledTimes(3);
    // The two not tried go first next time, so one bad finding can't hold up the rest.
    client.createIssue.mockClear();
    await run(LATER);
    expect(client.createIssue.mock.calls[0][0].title).toContain("Finding 4");
  });

  it("does nothing without a tracker, and says when the connection couldn't be read", async () => {
    m.integration.mockResolvedValueOnce(null);
    m.client.mockReturnValueOnce(null);
    expect(await run()).toMatchObject({ made: 0, errors: [] });
    m.integration.mockRejectedValueOnce(new Error("down"));
    expect((await run()).errors).toHaveLength(1);
    expect(db.rows("engagement_finding_work")).toEqual([]);
  });

  it("never throws from the page that confirms a finding, and stops at its time limit", async () => {
    db.fail({ table: "engagements", op: "select", message: "down", once: true });
    await expect(followTestTicketsNow(db.client, "e1", "make")).resolves.toBeUndefined();
    expect(await run(NOW, { budgetMs: 0 })).toMatchObject({ made: 0, waiting: 1 });
    expect(client.createIssue).not.toHaveBeenCalled();
  });
});

describe("a ticket somebody closed", () => {
  beforeEach(async () => {
    await run();
    issues.set("SEC-1", "done");
  });

  it("is ready for retest, not fixed, and the owner hears once", async () => {
    expect(await run(LATER)).toMatchObject({ closed: 1 });
    await run(LATER);
    expect(work()).toMatchObject({ ticket_closed_at: LATER.toISOString(), status: "open" });
    expect(m.notify).toHaveBeenCalledTimes(1);
    const [, engagement, what, detail] = m.notify.mock.calls[0];
    expect(engagement.id).toBe("e1");
    expect(`${what} ${detail}`).toMatch(/doesn't count as fixed until we test it again/);
    expect(`${what} ${detail}`).not.toMatch(/Finding 1|app\.example/);
    expect((await loadTestTickets(db.client, E1, LATER)).tickets).toMatchObject([{ state: "ready", url: "https://team.atlassian.net/browse/SEC-1" }]);
  });

  it("puts several in one email", async () => {
    db.tables.engagement_findings.push(finding(2));
    issues.set("SEC-1", "open");
    await run();
    issues.set("SEC-1", "done").set("SEC-2", "done");
    await run(LATER);
    expect(m.notify).toHaveBeenCalledTimes(1);
    expect(m.notify.mock.calls[0][2]).toContain("2 tickets");
  });

  it("goes back when it's opened again, and tells them the next time it's closed", async () => {
    await run(LATER);
    issues.set("SEC-1", "open");
    await run(LATER);
    expect(work()?.ticket_closed_at).toBeNull();
    issues.set("SEC-1", "done");
    await run(LATER);
    expect(m.notify).toHaveBeenCalledTimes(2);
  });

  it.each(["unknown", "missing"] as const)("says nothing when the tracker's answer is %s", async (status) => {
    issues.set("SEC-1", status);
    await run(LATER);
    expect(work()?.ticket_closed_at ?? null).toBeNull();
    expect(m.notify).not.toHaveBeenCalled();
    expect(client.createIssue).toHaveBeenCalledTimes(1);
  });

  it("isn't asked about when it lives in another tracker, or somebody else's project", async () => {
    m.integration.mockResolvedValue({ provider: "jira", jira_base_url: "https://other.atlassian.net" });
    await run(LATER);
    expect(client.getIssue).not.toHaveBeenCalled();
    expect((await loadTestTickets(db.client, E1, LATER)).tickets).toMatchObject([{ state: "elsewhere" }]);
  });
});

describe("a retest", () => {
  const AT = "2026-12-31T14:00:00.000Z";
  beforeEach(async () => {
    await run();
  });

  it("adds the result to the ticket once, and leaves it open unless they asked us to close it", async () => {
    report("fixed", AT);
    expect(await run(LATER)).toMatchObject({ results: 1 });
    await run(LATER);
    expect(comments).toEqual([expect.stringMatching(/^We tested this again on 31 December 2026 and it's fixed\./)]);
    expect(client.closeIssue).not.toHaveBeenCalled();
    expect((await loadTestTickets(db.client, E1, LATER)).tickets).toMatchObject([{ state: "fixed" }]);
  });

  it("closes it when they chose that, and tries again if it wouldn't close", async () => {
    m.integration.mockResolvedValue({ provider: "jira", jira_base_url: "https://team.atlassian.net", auto_close_enabled: true });
    client.closeIssue.mockResolvedValueOnce({ ok: false, error: "no" });
    report("fixed", AT);
    await run(LATER);
    expect(work()?.ticket_closed_at ?? null).toBeNull();
    await run(LATER);
    await run(LATER);
    expect(client.closeIssue).toHaveBeenCalledTimes(2);
    expect(comments).toHaveLength(1);
    expect(m.notify).not.toHaveBeenCalled();
  });

  it("never closes one that is still there, and doesn't call it ready again from the same closing", async () => {
    m.integration.mockResolvedValue({ provider: "jira", jira_base_url: "https://team.atlassian.net", auto_close_enabled: true });
    issues.set("SEC-1", "done");
    report("still_present", AT);
    await run(LATER);
    expect(comments[0]).toMatch(/still there.*reopen it/);
    expect(client.closeIssue).not.toHaveBeenCalled();
    expect(m.notify).not.toHaveBeenCalled();
    expect((await loadTestTickets(db.client, E1, LATER)).tickets).toMatchObject([{ state: "open" }]);
  });

  it("says when only part of it is fixed, and closes nothing", async () => {
    m.integration.mockResolvedValue({ provider: "jira", jira_base_url: "https://team.atlassian.net", auto_close_enabled: true });
    report("partly_fixed", AT);
    await run(LATER);
    expect(comments[0]).toMatch(/part of it is still there.*reopen it/);
    expect(client.closeIssue).not.toHaveBeenCalled();
  });

  it("keeps a closed one ready when we couldn't test it, because that says nothing about the fix", async () => {
    issues.set("SEC-1", "done");
    report("could_not_retest", AT);
    await run(LATER);
    expect(comments[0]).toMatch(/couldn't test this again.*says nothing/i);
    expect(m.notify).toHaveBeenCalledTimes(1);
    report("could_not_retest", "2026-12-31T16:00:00.000Z");
    expect((await loadTestTickets(db.client, E1, LATER)).tickets).toMatchObject([{ state: "ready" }]);
  });

  it("corrects the ticket when we correct the result", async () => {
    report("fixed", AT);
    await run(LATER);
    report("still_present", AT);
    await run(LATER);
    expect(comments[1]).toMatch(/^Correction: /);
  });

  it("keeps the result to add later when the tracker is down", async () => {
    client.addComment.mockResolvedValueOnce({ ok: false, error: "down" });
    report("fixed", AT);
    expect(await run(LATER)).toMatchObject({ results: 0 });
    expect(await run(LATER)).toMatchObject({ results: 1 });
  });
});

describe("turning it on and off", () => {
  it("doesn't tell an existing ticket about an old retest, and makes the rest", async () => {
    db.tables.engagements[0].auto_tickets = false;
    report("still_present", "2026-12-20T00:00:00Z");
    db.tables.engagement_report_items.push({ ...db.tables.engagement_report_items[0], id: "i2", check_id: "manual:2", retest_status: "not_retested", retested_at: null });
    db.tables.engagement_finding_work = [{ id: "w1", engagement_id: "e1", owner: "o1", host: "app.example", check_id: "manual:1", status: "open", status_at: "2026-12-10T00:00:00Z", issue_key: "SEC-77", issue_url: "https://team.atlassian.net/browse/SEC-77" }];
    issues.set("SEC-77", "open");
    expect(await loadTestTickets(db.client, E1, NOW)).toMatchObject({ on: false, toMake: 1, tracker: { provider: "jira", destination: "project SEC" } });
    expect(await setAutoTickets(db.client, E1, true, NOW)).toEqual({ ok: true });
    expect(await run()).toMatchObject({ made: 1, results: 0 });
    expect(comments).toEqual([]);
    expect(await setAutoTickets(db.client, E1, false, NOW)).toEqual({ ok: true });
    await run(LATER);
    expect(client.getIssue).toHaveBeenCalledTimes(1);
  });

  it("stays off when it can't be saved", async () => {
    db.tables.engagements[0].auto_tickets = false;
    db.fail({ table: "engagements", op: "update", message: "down", once: true });
    expect(await setAutoTickets(db.client, E1, true, NOW)).toMatchObject({ ok: false });
    expect(db.tables.engagements[0].auto_tickets).toBe(false);
  });
});

describe("ticketBelongsTo", () => {
  const row = (r: Partial<TicketIntegrationRow>) => r as TicketIntegrationRow;
  it.each([
    [row({ provider: "jira", jira_base_url: "https://team.atlassian.net/" }), "https://team.atlassian.net/browse/SEC-1", true],
    [row({ provider: "jira", jira_base_url: "https://team.atlassian.net" }), "https://team.atlassian.net.evil.test/browse/SEC-1", false],
    [row({ provider: "github", github_owner: "Acme", github_repo: "web" }), "https://github.com/acme/web/issues/12", true],
    [row({ provider: "github", github_owner: "acme", github_repo: "web" }), "https://github.com/acme/website/issues/12", false],
    [row({ provider: "linear" }), "https://linear.app/acme/issue/ENG-1", true],
    [row({ provider: "linear" }), "https://github.com/acme/web/issues/12", false],
    [row({ provider: "servicenow", servicenow_instance_url: "https://acme.service-now.com" }), "https://acme.service-now.com/nav_to.do?uri=x", true],
    [row({ provider: "servicenow" }), "not a url", false],
  ])("%o %s → %s", (integration, url, expected) => {
    expect(ticketBelongsTo(integration, url)).toBe(expected);
  });
});
