// The fix tracker's routes (E-80 phase 5), over the in-memory database with
// the real library behind them: who may do what, and 409 for every move the
// state machine refuses.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, gateMock, recheckMock, holder } = vi.hoisted(() => ({ authMock: vi.fn(), gateMock: vi.fn(), recheckMock: vi.fn(), holder: { db: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: { from: (t: string) => (holder.db as MemoryDb).client.from(t) },
}));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/threatWatch/recheck", async (orig) => ({ ...(await orig<typeof import("@/lib/threatWatch/recheck")>()), requestRecheck: recheckMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
const { mailMock } = vi.hoisted(() => ({ mailMock: vi.fn() }));
vi.mock("@/lib/email", async (orig) => ({ ...(await orig<typeof import("@/lib/email")>()), sendEmail: mailMock }));
// The ticket route's library is tested on its own (threatTickets.test.ts); here only what the route adds.
const { ticketMock, realTicket } = vi.hoisted(() => ({ ticketMock: vi.fn(), realTicket: { fn: null as unknown } }));
vi.mock("@/lib/threatWatch/threatTickets", async (orig) => {
  const real = await orig<typeof import("@/lib/threatWatch/threatTickets")>();
  realTicket.fn = real.createThreatTicket;
  return { ...real, createThreatTicket: ticketMock };
});

import { memoryDb } from "@/lib/threatWatch/testDb";
import ceHandler from "@/pages/api/threats/ce-evidence";
import trackerHandler from "@/pages/api/threats/exposures/[id]";
import notesHandler from "@/pages/api/threats/exposures/[id]/notes";
import checklistHandler from "@/pages/api/threats/exposures/[id]/checklist";
import recheckHandler from "@/pages/api/threats/exposures/[id]/recheck";
import riskHandler from "@/pages/api/threats/exposures/[id]/risk";
import ticketHandler from "@/pages/api/threats/exposures/[id]/ticket";
import threatHandler from "@/pages/api/threats/[slug]";
import timelineHandler from "@/pages/api/threats/[slug]/timeline";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const OWNER = id(1), ADMIN = id(2), DEV = id(3), AUDITOR = id(4), STRANGER = id(5), EXPOSURE = id(6), THREAT = id(7);
const UNTIL = new Date(Date.now() + 30 * 86_400_000).toISOString();
const ASK = { action: "request", reason: "Waiting on the vendor's fix.", until: UNTIL };

let db: MemoryDb;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Reply = { status: number; body: any; headers: (h: string) => unknown };
async function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, method: RequestMethod, opts: { as?: string; body?: unknown; query?: Record<string, string> } = {}): Promise<Reply> {
  if (opts.as) authMock.mockResolvedValueOnce({ ownerId: opts.as, via: "session" });
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: opts.query ?? { id: EXPOSURE }, body: (opts.body ?? {}) as never });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData(), headers: (h) => res.getHeader(h) };
}
const row = () => db.rows("threat_exposures")[0];

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  authMock.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  mailMock.mockReset().mockResolvedValue({ ok: true });
  recheckMock.mockReset().mockResolvedValue({ ok: true, recheck: { id: "r1", status: "queued", requestedAt: "x" }, message: "Queued." });
  ticketMock.mockReset().mockImplementation(realTicket.fn as (...a: unknown[]) => unknown);
  vi.spyOn(console, "error").mockImplementation(() => {});
  const snapshot = {
    schema: 1, version: 1, publishedAt: "2026-12-10T00:00:00Z", changeNote: null, slug: "big-one", name: "Big one", severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null,
    disclosedAt: "2026-12-08", cves: [], rules: [], safeChecks: [], guidance: { fix: [], afterPatch: [{ text: "Rotate the keys.", linkUrl: null }] }, sources: [],
  };
  db = memoryDb({
    users: [OWNER, ADMIN, DEV, AUDITOR, STRANGER].map((u, i) => ({ id: u, email: `${["owner", "admin", "dev", "auditor", "stranger"][i]}@example.test` })),
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [
      { team_id: "team", user_id: ADMIN, role: "admin" },
      { team_id: "team", user_id: DEV, role: "developer" },
      { team_id: "team", user_id: AUDITOR, role: "auditor" },
    ],
    threats: [{ id: THREAT, slug: "big-one", status: "published", current_version: 1, published_at: "2026-12-10T00:00:00Z" }],
    threat_versions: [{ threat_id: THREAT, version: 1, snapshot, published_at: "2026-12-10T00:00:00Z" }],
    threat_assets: [{ id: "a1", owner: OWNER, kind: "web_host", asset_key: "www.example.test", label: "www.example.test" }],
    threat_exposures: [{ id: EXPOSURE, owner: OWNER, threat_id: THREAT, asset_id: "a1", verdict: "exposed", status: "open", assignee: null, patched_at: null, verified_at: null, due_at: null, accepted_until: null, first_alerted_at: null, check_error: null, first_seen_at: "2026-12-11T00:00:00Z", last_checked_at: "2026-12-11T00:00:00Z", last_changed_at: "2026-12-11T00:00:00Z" }],
  });
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("giving a fix to someone", () => {
  it("tells them once, and never the person who did it", async () => {
    expect((await call(trackerHandler, "PATCH", { body: { assignee: DEV } })).status).toBe(200);
    expect(mailMock).toHaveBeenCalledTimes(1);
    expect(mailMock.mock.calls[0][0]).toMatchObject({ to: "dev@example.test", subject: "1 threat exposure assigned to you" });
    await call(trackerHandler, "PATCH", { body: { assignee: DEV } });
    await call(trackerHandler, "PATCH", { body: { status: "in_progress" } });
    await call(trackerHandler, "PATCH", { body: { assignee: OWNER } });
    await call(trackerHandler, "PATCH", { body: { assignee: null } });
    expect(mailMock).toHaveBeenCalledTimes(1);
    expect(db.rows("notices")).toMatchObject([{ person: DEV, kind: "assigned" }]);
  });

  it("still assigns it when the message can't be sent", async () => {
    mailMock.mockRejectedValue(new Error("down"));
    expect((await call(trackerHandler, "PATCH", { body: { assignee: DEV } })).status).toBe(200);
    expect(row().assignee).toBe(DEV);
  });
});

describe("who can reach it", () => {
  const routes = [
    ["tracker", trackerHandler, "GET"],
    ["tracker", trackerHandler, "PATCH"],
    ["risk", riskHandler, "POST"],
    ["checklist", checklistHandler, "PUT"],
    ["recheck", recheckHandler, "POST"],
    ["ticket", ticketHandler, "POST"],
  ] as const;

  it.each(routes)("%s: hidden when off, session only, Pro on the owning account, 404 to strangers (%#)", async (_n, handler, method) => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(handler, method)).status).toBe(404);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    expect((await call(handler, "DELETE")).status).toBe(405);
    authMock.mockResolvedValueOnce(null);
    expect((await call(handler, method)).status).toBe(401);
    authMock.mockResolvedValueOnce({ ownerId: OWNER, via: "key" });
    expect((await call(handler, method)).status).toBe(403);
    expect((await call(handler, method, { as: STRANGER })).status).toBe(404);
    expect((await call(handler, method, { query: { id: "nope" } })).status).toBe(404);
    expect((await call(handler, method, { query: { id: id(9) } })).status).toBe(404);
    gateMock.mockImplementation(async (_s: unknown, _o: string, tier: string) => (tier === "pro" ? "denied" : "ok"));
    const basic = await call(handler, method, { as: ADMIN });
    expect([basic.status, basic.body.code]).toEqual([403, "plan_required"]);
    expect(gateMock.mock.calls.every((c) => c[1] === OWNER)).toBe(true);
  });

  it("an auditor reads it and changes nothing", async () => {
    const r = await call(trackerHandler, "GET", { as: AUDITOR });
    expect(r.status).toBe(200);
    expect(r.body.tracker).toMatchObject({ canAct: false, nextStatuses: [] });
    expect((await call(trackerHandler, "PATCH", { as: AUDITOR, body: { status: "in_progress" } })).status).toBe(403);
    expect((await call(riskHandler, "POST", { as: AUDITOR, body: ASK })).status).toBe(403);
    expect((await call(recheckHandler, "POST", { as: AUDITOR })).status).toBe(403);
    expect((await call(checklistHandler, "PUT", { as: AUDITOR, body: { position: 0, done: true } })).status).toBe(403);
    expect(row().status).toBe("open");
  });

  it("a database error is a fixed message", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "relation secret_table broke", once: true });
    const r = await call(trackerHandler, "GET");
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.body)).not.toContain("secret_table");
    db.fail({ table: "teams", op: "select", message: "boom", once: true });
    expect((await call(trackerHandler, "GET", { as: DEV })).status).toBe(500);
  });
});

describe("GET and PATCH /api/threats/exposures/[id]", () => {
  it("moves the fix along, assigns it and dates the patch", async () => {
    const started = await call(trackerHandler, "PATCH", { as: DEV, body: { status: "in_progress", assignee: DEV } });
    expect(started.status).toBe(200);
    expect(started.body.tracker).toMatchObject({ status: "in_progress", assignee: DEV, nextStatuses: ["open", "patched_unverified"] });
    const patched = await call(trackerHandler, "PATCH", { body: { status: "patched_unverified" } });
    expect(Date.now() - Date.parse(patched.body.tracker.patchedAt)).toBeLessThan(60_000);
    expect(patched.body.tracker.timeline).toMatchObject({ state: "patched", verifiedAt: null });
    // Not patched after all: the date goes with it.
    const back = await call(trackerHandler, "PATCH", { body: { status: "in_progress" } });
    expect(back.body.tracker.patchedAt).toBeNull();
    expect(back.headers("Cache-Control")).toBe("private, no-store");
    expect(db.rows("audit_logs").map((a) => a.action)).toContain("threat_exposure.assigned");
  });

  it("answers 409 for a move the state machine refuses, and nobody can set Verified fixed", async () => {
    const same = await call(trackerHandler, "PATCH", { body: { status: "patched_unverified" } });
    expect(same.status).toBe(200);
    const bad = await call(trackerHandler, "PATCH", { body: { status: "open" } });
    expect([bad.status, bad.body.code]).toEqual([409, "invalid_transition"]);
    expect((await call(trackerHandler, "PATCH", { body: { status: "verified_fixed" } })).status).toBe(400);
    expect((await call(trackerHandler, "PATCH", { body: { assignee: STRANGER } })).status).toBe(400);
    row().status = "verified_fixed";
    expect((await call(trackerHandler, "PATCH", { body: { status: "in_progress" } })).status).toBe(409);
  });
});

describe("notes", () => {
  const notes = async (as = OWNER) => (await call(trackerHandler, "GET", { as })).body.tracker.notes.items;

  it("are read by everyone on the account, written by who can act, and deleted only by their author", async () => {
    const made = await call(notesHandler, "POST", { as: DEV, body: { body: "  Asked the host.\r\nThey patch on Tuesday <b>  " } });
    expect(made.status).toBe(201);
    db.rows("threat_exposure_notes")[0].id = id(8);
    expect(await notes(DEV)).toMatchObject([{ body: "Asked the host.\nThey patch on Tuesday <b>", by: DEV, mine: true }]);
    expect(await notes(AUDITOR)).toMatchObject([{ by: DEV, mine: false }]);
    expect((await call(notesHandler, "POST", { as: AUDITOR, body: { body: "Mine" } })).status).toBe(403);
    expect((await call(notesHandler, "POST", { as: STRANGER, body: { body: "Mine" } })).status).toBe(404);
    for (const as of [OWNER, ADMIN]) expect((await call(notesHandler, "DELETE", { as, body: { id: id(8) } })).status).toBe(404);
    expect((await call(notesHandler, "DELETE", { as: DEV, body: { id: id(8) } })).status).toBe(200);
    expect(await notes()).toEqual([]);
    // That there was one, not what it said.
    const log = db.rows("audit_logs").filter((a) => String(a.action).startsWith("threat_exposure.note_"));
    expect(log.map((a) => a.action)).toEqual(["threat_exposure.note_added", "threat_exposure.note_deleted"]);
    expect(JSON.stringify(log)).not.toContain("Tuesday");
  });

  it("don't move anything, and an empty or endless one is refused", async () => {
    const before = { ...row() };
    await call(notesHandler, "POST", { body: { body: "Looked into it" } });
    expect(row()).toEqual(before);
    for (const body of ["", "   ", "x".repeat(2001)]) expect((await call(notesHandler, "POST", { body: { body } })).status).toBe(400);
    for (let i = 0; i < 200; i++) db.rows("threat_exposure_notes").push({ id: `n${i}`, exposure_id: EXPOSURE, owner: OWNER, author: OWNER, body: "x", created_at: "2026-12-12T00:00:00Z" });
    expect((await call(notesHandler, "POST", { body: { body: "One more" } })).status).toBe(409);
  });

  it("aren't offered before the migration, and the tracker still opens", async () => {
    db.fail({ table: "threat_exposure_notes", op: "select", message: "gone", code: "42P01" });
    expect((await call(trackerHandler, "GET")).body.tracker.notes).toEqual({ available: false, items: [] });
    expect((await call(notesHandler, "POST", { body: { body: "Hello" } })).status).toBe(503);
  });
});

describe("what a security test found", () => {
  beforeEach(() => {
    (db.rows("threat_versions")[0].snapshot as { cves: string[] }).cves = ["CVE-2026-1111"];
    db.rows("engagements").push({ id: "e1", owner: OWNER, reference: "REF-1" });
    db.rows("engagement_findings").push({ id: "f1", engagement_id: "e1", owner: OWNER, host: "www.example.test", check_id: "manual:1", title: "Old Widget", status: "confirmed", confirmed_at: "2026-12-12T00:00:00Z", cve_ids: ["CVE-2026-1111"] });
  });

  it("is for the account owner, never their team, who can't open the test either", async () => {
    expect((await call(trackerHandler, "GET")).body.tracker.tests).toMatchObject([{ reference: "REF-1", title: "Old Widget" }]);
    for (const as of [ADMIN, DEV, AUDITOR]) {
      const got = await call(trackerHandler, "GET", { as });
      expect(got.status).toBe(200);
      expect(got.body.tracker.tests).toEqual([]);
      expect(JSON.stringify(got.body)).not.toMatch(/REF-1|Old Widget/);
    }
  });

  it("never moves the status", async () => {
    await call(trackerHandler, "GET");
    expect(row()).toMatchObject({ status: "open", verdict: "exposed" });
  });
});

describe("POST /risk", () => {
  it("a developer asks and an admin approves; a developer can't approve", async () => {
    expect(await call(riskHandler, "POST", { as: DEV, body: ASK })).toMatchObject({ status: 200, body: { status: "risk_requested" } });
    expect((await call(riskHandler, "POST", { as: DEV, body: { action: "approve" } })).status).toBe(403);
    const seen = await call(trackerHandler, "GET", { as: ADMIN });
    expect(seen.body.tracker.risk).toMatchObject({ canDecide: true, selfApproval: false, pending: { requester: DEV, mine: false } });
    expect(await call(riskHandler, "POST", { as: ADMIN, body: { action: "approve" } })).toMatchObject({ status: 200, body: { status: "risk_accepted" } });
    const after = await call(trackerHandler, "GET");
    expect(after.body.tracker).toMatchObject({ status: "risk_accepted", risk: { accepted: { approver: ADMIN, requester: DEV, selfApproved: false } }, timeline: { state: "accepted" } });
    expect((await call(riskHandler, "POST", { body: { action: "reject" } })).status).toBe(409);
  });

  it("an owner with a team can't approve their own, even with the confirmation", async () => {
    await call(riskHandler, "POST", { body: ASK });
    const r = await call(riskHandler, "POST", { body: { action: "approve", confirmation: "ACCEPT THE RISK" } });
    expect([r.status, r.body.code]).toEqual([409, "same_person"]);
  });

  it("a sole user can, by typing it; a team that can't be read stops it", async () => {
    db.tables.team_members = [];
    await call(riskHandler, "POST", { body: ASK });
    expect((await call(trackerHandler, "GET")).body.tracker.risk.selfApproval).toBe(true);
    expect((await call(riskHandler, "POST", { body: { action: "approve" } })).body.code).toBe("confirmation_required");
    db.fail({ table: "team_members", op: "select", message: "boom", once: true });
    expect((await call(riskHandler, "POST", { body: { action: "approve", confirmation: "ACCEPT THE RISK" } })).status).toBe(500);
    expect((await call(riskHandler, "POST", { body: { action: "approve", confirmation: "ACCEPT THE RISK" } })).status).toBe(200);
    expect((await call(trackerHandler, "GET")).body.tracker.risk.accepted.selfApproved).toBe(true);
  });

  it("a rejection reopens it, and a bad body is 400", async () => {
    await call(riskHandler, "POST", { as: DEV, body: ASK });
    expect(await call(riskHandler, "POST", { body: { action: "reject", note: "Patch it." } })).toMatchObject({ status: 200, body: { status: "open" } });
    expect((await call(riskHandler, "POST", { body: { action: "accept" } })).status).toBe(400);
    expect((await call(riskHandler, "POST", { body: { ...ASK, until: new Date(Date.now() + 200 * 86_400_000).toISOString() } })).status).toBe(400);
  });
});

describe("POST /risk: not affected (phase 7b)", () => {
  const STATEMENT = { action: "request_not_affected", justification: "vulnerable_code_not_in_execute_path", detail: "The affected module is never loaded on this server." };

  it("an admin asks, the owner approves, and it reads as not affected, never fixed", async () => {
    expect((await call(riskHandler, "POST", { as: DEV, body: STATEMENT })).status).toBe(403);
    expect(await call(riskHandler, "POST", { as: ADMIN, body: STATEMENT })).toMatchObject({ status: 200, body: { status: "risk_requested" } });
    const asked = await call(trackerHandler, "GET", { as: ADMIN });
    expect(asked.body.tracker.risk).toMatchObject({ canDecide: false, pending: { kind: "not_affected", justification: "vulnerable_code_not_in_execute_path", mine: true } });
    expect((await call(riskHandler, "POST", { as: ADMIN, body: { action: "approve" } })).body.code).toBe("same_person");
    expect((await call(trackerHandler, "GET")).body.tracker.risk.canDecide).toBe(true);
    expect(await call(riskHandler, "POST", { body: { action: "approve" } })).toMatchObject({ status: 200, body: { status: "not_affected" } });
    const after = (await call(trackerHandler, "GET")).body.tracker;
    expect(after).toMatchObject({ status: "not_affected", risk: { statement: { justification: "vulnerable_code_not_in_execute_path", requester: ADMIN, approver: OWNER }, accepted: null }, timeline: { state: "not_affected", within14: "not_applicable" } });
    expect(after.statusLabel).not.toMatch(/fixed/i);
  });

  it("an owner alone on the account approves their own, recorded as self-approved", async () => {
    db.tables.team_members = [];
    await call(riskHandler, "POST", { body: STATEMENT });
    expect((await call(trackerHandler, "GET")).body.tracker.risk).toMatchObject({ canDecide: true, selfApproval: false, pending: { kind: "not_affected", mine: true } });
    expect(await call(riskHandler, "POST", { body: { action: "approve" } })).toMatchObject({ status: 200, body: { status: "not_affected" } });
    expect((await call(trackerHandler, "GET")).body.tracker.risk.statement).toMatchObject({ requester: OWNER, approver: OWNER, selfApproved: true });
    expect(db.rows("audit_logs").find((a) => a.action === "threat_risk.not_affected_approved")!.metadata).toMatchObject({ self_approved: true });

    // An admin joins: the statement already approved still stands, still marked self-approved.
    db.tables.team_members = [{ team_id: "team", user_id: ADMIN, role: "admin" }];
    expect((await call(trackerHandler, "GET")).body.tracker).toMatchObject({ status: "not_affected", risk: { statement: { selfApproved: true } } });
  });

  it("a team of developers can't approve, so the owner still may", async () => {
    db.tables.team_members = [{ team_id: "team", user_id: DEV, role: "developer" }];
    await call(riskHandler, "POST", { body: STATEMENT });
    expect(await call(riskHandler, "POST", { body: { action: "approve" } })).toMatchObject({ status: 200, body: { status: "not_affected" } });
  });

  it("once the account gains an admin, a new statement needs a second person", async () => {
    db.tables.team_members = [];
    await call(riskHandler, "POST", { body: STATEMENT });
    db.tables.team_members = [{ team_id: "team", user_id: ADMIN, role: "admin" }];
    expect((await call(trackerHandler, "GET")).body.tracker.risk.canDecide).toBe(false);
    expect((await call(riskHandler, "POST", { body: { action: "approve" } })).body.code).toBe("same_person");
    expect(await call(riskHandler, "POST", { as: ADMIN, body: { action: "approve" } })).toMatchObject({ status: 200, body: { status: "not_affected" } });
    expect((await call(trackerHandler, "GET")).body.tracker.risk.statement).toMatchObject({ requester: OWNER, approver: ADMIN, selfApproved: false });
  });
});

describe("POST /ticket", () => {
  it("makes a ticket as the caller, for the owning account, and says when one already exists", async () => {
    ticketMock.mockResolvedValueOnce({ ok: true, created: true, issueKey: "SEC-1", issueUrl: "https://jira.example.test/browse/SEC-1" });
    expect(await call(ticketHandler, "POST", { as: DEV })).toMatchObject({ status: 201, body: { created: true, issueKey: "SEC-1" } });
    expect(ticketMock.mock.calls[0][1]).toEqual({ ownerId: OWNER, actorId: DEV, exposureId: EXPOSURE });
    ticketMock.mockResolvedValueOnce({ ok: true, created: false, issueKey: "SEC-1", issueUrl: "https://jira.example.test/browse/SEC-1" });
    expect((await call(ticketHandler, "POST")).status).toBe(200);
  });

  it("409 with no tracker connected; an auditor can't; a failure is a fixed message", async () => {
    expect(await call(ticketHandler, "POST")).toMatchObject({ status: 409, body: { code: "no_integration" } });
    expect((await call(ticketHandler, "POST", { as: AUDITOR })).status).toBe(403);
    ticketMock.mockResolvedValueOnce({ ok: false, status: 500, error: "relation ticket_links leaked" });
    const r = await call(ticketHandler, "POST");
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.body)).not.toContain("ticket_links");
  });

  it("the tracker view says whether one exists", async () => {
    expect((await call(trackerHandler, "GET")).body.tracker.ticket).toEqual({ available: true, link: null, canCreate: true });
    db.tables.ticket_links = [{ id: "l1", owner: OWNER, provider: "jira", target_host: "www.example.test", check_id: "threat_watch.big-one", exposure_id: EXPOSURE, issue_key: "SEC-9", issue_url: "https://jira.example.test/browse/SEC-9", first_seen_at: "2026-12-12T00:00:00Z", closed_at: null, resolved_seen_at: null }];
    expect((await call(trackerHandler, "GET", { as: AUDITOR })).body.tracker.ticket).toMatchObject({ link: { issueKey: "SEC-9", closedAt: null }, canCreate: false });
  });
});

describe("PUT /checklist", () => {
  it("ticks a step with who and when, and refuses one that isn't there", async () => {
    const r = await call(checklistHandler, "PUT", { as: DEV, body: { position: 0, done: true } });
    expect(r.status).toBe(200);
    expect(r.body.checklist[0]).toMatchObject({ text: "Rotate the keys.", done: { by: DEV } });
    expect((await call(checklistHandler, "PUT", { body: { position: 5, done: true } })).status).toBe(404);
    expect((await call(checklistHandler, "PUT", { body: { position: 0 } })).status).toBe(400);
    db.fail({ table: "threat_checklist_progress", op: "upsert", message: "boom", once: true });
    await call(checklistHandler, "PUT", { body: { position: 0, done: false } });
    expect((await call(checklistHandler, "PUT", { body: { position: 0, done: true } })).status).toBe(500);
  });

  it("an asset that was never Exposed has none", async () => {
    row().verdict = "possibly_exposed";
    const r = await call(checklistHandler, "PUT", { body: { position: 0, done: true } });
    expect([r.status, r.body.code]).toEqual([409, "no_checklist"]);
  });
});

describe("POST /recheck", () => {
  it("queues it as the caller, for the owning account", async () => {
    expect((await call(recheckHandler, "POST", { as: DEV })).status).toBe(202);
    expect(recheckMock).toHaveBeenCalledWith(expect.anything(), { ownerId: OWNER, actorId: DEV, exposureId: EXPOSURE });
  });

  it("passes on when to try again", async () => {
    recheckMock.mockResolvedValueOnce({ ok: false, status: 429, error: "Checked in the last hour.", code: "rate_limited", retryAfterSeconds: 120 });
    const r = await call(recheckHandler, "POST");
    expect([r.status, r.headers("Retry-After"), r.body.retryAfterSeconds]).toEqual([429, "120", 120]);
  });
});

describe("a team's threats with ?account=", () => {
  it("shows the team's, on the team owner's plan", async () => {
    gateMock.mockImplementation(async (_s: unknown, o: string) => (o === OWNER ? "ok" : "denied"));
    expect((await call(threatHandler, "GET", { as: ADMIN, query: { slug: "big-one", account: OWNER } })).status).toBe(200);
    expect((await call(threatHandler, "GET", { as: ADMIN, query: { slug: "big-one" } })).status).toBe(403);
    expect((await call(threatHandler, "GET", { as: STRANGER, query: { slug: "big-one", account: OWNER } })).status).toBe(404);
  });
});

describe("GET /api/threats/[slug]/timeline", () => {
  const get = (query = {}, as?: string) => call(timelineHandler, "GET", { as, query: { slug: "big-one", ...query } });
  it("reports each asset's times, or that it never affected you", async () => {
    const r = await get();
    expect(r.status).toBe(200);
    expect(r.body.report).toMatchObject({ slug: "big-one", metrics: { total: 1, open: 1 }, assets: [{ label: "www.example.test", timeline: { openedAt: "2026-12-11T00:00:00Z" } }] });
    expect((await get({ account: OWNER }, AUDITOR)).body.report.metrics.total).toBe(1);
    row().status = null;
    expect((await get()).body).toEqual({ report: null });
  });

  it("404 for a threat that isn't there, 500 when the answer can't be read", async () => {
    expect((await get({ slug: "other" })).status).toBe(404);
    expect((await get({ slug: "NO!" })).status).toBe(404);
    db.fail({ table: "threat_assets", op: "select", message: "boom", once: true });
    expect((await get()).status).toBe(500);
    db.fail({ table: "threats", op: "select", message: "boom", once: true });
    expect((await get()).status).toBe(500);
  });
});

describe("GET /api/threats/ce-evidence", () => {
  const get = () => call(ceHandler, "GET", { query: {} });

  it("counts the caller's fixes for the Cyber Essentials page, an accepted risk apart", async () => {
    row().status = "risk_accepted";
    expect(await get()).toMatchObject({ status: 200, body: { evidence: { accepted: 1, fixedInWindow: 0 } } });
    db.tables.threat_exposures = [];
    expect((await get()).body).toEqual({ evidence: null });
  });

  it("is off with the flag and refused below Pro, and a failed read is a 500, not an empty record", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "boom: secret_column", once: true });
    const failed = await get();
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret_column");
    gateMock.mockResolvedValue("denied");
    expect((await get()).status).toBe(403);
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await get()).status).toBeGreaterThanOrEqual(404);
  });
});
