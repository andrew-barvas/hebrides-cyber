import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, logAuditEventMock, canActMock, canViewMock } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  logAuditEventMock: vi.fn(),
  canActMock: vi.fn(),
  canViewMock: vi.fn(),
}));

type DbError = { code?: string; message: string } | null;
type Op = { table: string; kind: "select" | "upsert" | "delete"; payload?: Record<string, unknown>; filters: Array<[string, unknown]> };

let rows: Record<string, Record<string, unknown> | null>;
let readErrors: Record<string, DbError>;
let writeErrors: Record<string, DbError>;
let ops: Op[];

function builder(table: string) {
  const op: Op = { table, kind: "select", filters: [] };
  ops.push(op);
  const result = () => {
    if (op.kind === "upsert") return { data: writeErrors[table] ? null : { id: "x", created_at: "2026-12-01T00:00:00Z", ...op.payload }, error: writeErrors[table] ?? null };
    if (op.kind === "delete") return { data: null, error: writeErrors[table] ?? null };
    return { data: rows[table] ?? null, error: readErrors[table] ?? null };
  };
  const b: Record<string, unknown> = {
    select: () => b,
    eq: (col: string, val: unknown) => (op.filters.push([col, val]), b),
    upsert: (payload: Record<string, unknown>) => ((op.kind = "upsert"), (op.payload = payload), b),
    delete: () => ((op.kind = "delete"), b),
    maybeSingle: () => Promise.resolve(result()),
    then: (resolve: (v: unknown) => unknown) => Promise.resolve(result()).then(resolve),
  };
  return b;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (t: string) => builder(t) },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: logAuditEventMock }));
vi.mock("@/lib/teamAccess", () => ({ callerCanActFor: canActMock, callerCanView: canViewMock }));

import handler from "@/pages/api/findings/status";

const TEAM_OWNER = "22222222-2222-4222-8222-222222222222";
const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

type Body = { error?: string; code?: string; current?: string; item?: { status: string; stillDetected: boolean; targetHost: string; since: string | null } };
const json = (res: { _getJSONData(): unknown }) => res._getJSONData() as Body;

function call(body: unknown, method: RequestMethod = "PUT") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  return handler(req, res).then(() => res);
}

const base = { targetHost: "https://Shop.Example/", checkId: "headers.csp-absent" };
const writes = () => ops.filter((o) => o.kind !== "select").map((o) => `${o.kind} ${o.table}`);

describe("PUT /api/findings/status", () => {
  beforeEach(() => {
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    logAuditEventMock.mockReset();
    canActMock.mockReset().mockResolvedValue(false);
    canViewMock.mockReset().mockResolvedValue(false);
    ops = [];
    readErrors = {};
    writeErrors = {};
    rows = {
      finding_lifecycle: { resolved_at: null, last_seen_at: inDays(-2) },
      finding_triage: null,
      finding_work_status: null,
    };
  });

  it("requires PUT and authentication", async () => {
    const get = await call(undefined, "GET");
    expect(get._getStatusCode()).toBe(405);
    expect(get.getHeader("Allow")).toBe("PUT");
    authenticateApiRequestMock.mockResolvedValue(null);
    expect((await call({ ...base, status: "in_progress" }))._getStatusCode()).toBe(401);
  });

  it("validates the body", async () => {
    expect((await call({ ...base, status: "fixed" }))._getStatusCode()).toBe(400);
    expect((await call({ checkId: "x", status: "open" }))._getStatusCode()).toBe(400);
    const badHost = await call({ ...base, targetHost: "   ", status: "open" });
    expect(badHost._getStatusCode()).toBe(400);
  });

  it("moves an open finding to in progress, writing only the work status", async () => {
    const res = await call({ ...base, status: "in_progress", from: "open" });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).item).toMatchObject({ targetHost: "shop.example", status: "in_progress", stillDetected: false });
    expect(writes()).toEqual(["upsert finding_work_status"]);
    const upsert = ops.find((o) => o.kind === "upsert")!;
    expect(upsert.payload).toMatchObject({ owner: "o1", target_host: "shop.example", check_id: "headers.csp-absent", status: "in_progress", set_by: "o1" });
    expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      action: "finding.status_changed",
      resourceId: "shop.example/headers.csp-absent",
      metadata: expect.objectContaining({ from: "open", to: "in_progress", owner: "o1" }),
    }));
  });

  it("clears a triage decision before setting a work status", async () => {
    rows.finding_triage = { state: "accepted_risk", reason: "ok", expires_at: null, updated_at: inDays(-3) };
    const res = await call({ ...base, status: "awaiting_validation" });
    expect(res._getStatusCode()).toBe(200);
    expect(writes()).toEqual(["delete finding_triage", "upsert finding_work_status"]);
  });

  it("writes a triage decision before clearing the work status", async () => {
    rows.finding_work_status = { status: "in_progress", set_at: inDays(-3) };
    const res = await call({ ...base, status: "not_applicable", reason: "  Internal-only host  " });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).item?.status).toBe("not_applicable");
    expect(writes()).toEqual(["upsert finding_triage", "delete finding_work_status"]);
    expect(ops.find((o) => o.kind === "upsert")!.payload).toMatchObject({ state: "not_applicable", reason: "Internal-only host", expires_at: null, created_by: "o1" });
    expect(logAuditEventMock.mock.calls[0][1].metadata).toMatchObject({ from: "in_progress", to: "not_applicable", reason: "Internal-only host" });
  });

  it("stores a snooze's expiry", async () => {
    const until = inDays(7);
    const res = await call({ ...base, status: "snoozed", reason: "next sprint", expiresAt: until });
    expect(res._getStatusCode()).toBe(200);
    expect(ops.find((o) => o.kind === "upsert")!.payload).toMatchObject({ state: "snoozed", expires_at: until });
  });

  it("moves back to open by removing both rows", async () => {
    rows.finding_work_status = { status: "mitigated", set_at: inDays(-3) };
    const res = await call({ ...base, status: "open" });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).item).toMatchObject({ status: "open", since: null });
    expect(writes()).toEqual(["delete finding_work_status"]);
  });

  it("refuses a stale move without writing", async () => {
    rows.finding_work_status = { status: "in_progress", set_at: inDays(-1) };
    const res = await call({ ...base, status: "mitigated", from: "open" });
    expect(res._getStatusCode()).toBe(409);
    expect(json(res)).toMatchObject({ code: "stale", current: "in_progress" });
    expect(writes()).toEqual([]);
    expect(logAuditEventMock).not.toHaveBeenCalled();
  });

  it("refuses to move a finding a scan resolved, or to resolve one by hand", async () => {
    expect(json(await call({ ...base, status: "resolved" }))).toMatchObject({ code: "scanner_only" });
    rows.finding_lifecycle = { resolved_at: inDays(-1), last_seen_at: inDays(-3) };
    const res = await call({ ...base, status: "in_progress" });
    expect(res._getStatusCode()).toBe(409);
    expect(json(res).code).toBe("resolved_by_scan");
    expect(writes()).toEqual([]);
  });

  it("refuses an unchanged status with 409 and a missing reason with 400", async () => {
    rows.finding_work_status = { status: "in_progress", set_at: inDays(-1) };
    expect((await call({ ...base, status: "in_progress" }))._getStatusCode()).toBe(409);
    const res = await call({ ...base, status: "false_positive", reason: "x" });
    expect(res._getStatusCode()).toBe(400);
    expect(json(res).code).toBe("reason");
  });

  it("reports a work status a later scan still saw", async () => {
    rows.finding_lifecycle = { resolved_at: null, last_seen_at: inDays(1) };
    const res = await call({ ...base, status: "awaiting_validation" });
    expect(json(res).item?.stillDetected).toBe(true);
  });

  it("acts on a team owner's finding only for an acting role", async () => {
    canViewMock.mockResolvedValue(true);
    const denied = await call({ ...base, status: "in_progress", account: TEAM_OWNER });
    expect(denied._getStatusCode()).toBe(403);
    canActMock.mockResolvedValue(true);
    const ok = await call({ ...base, status: "in_progress", account: TEAM_OWNER });
    expect(ok._getStatusCode()).toBe(200);
    expect(ops.find((o) => o.kind === "upsert")!.payload).toMatchObject({ owner: TEAM_OWNER, set_by: "o1" });
    canViewMock.mockResolvedValue(false);
    expect((await call({ ...base, status: "open", account: TEAM_OWNER }))._getStatusCode()).toBe(404);
    authenticateApiRequestMock.mockResolvedValue({ ownerId: "o1", via: "api_key" });
    expect((await call({ ...base, status: "open", account: TEAM_OWNER }))._getStatusCode()).toBe(403);
    expect((await call({ ...base, status: "open", account: "not-a-uuid" }))._getStatusCode()).toBe(403);
  });

  it("answers 503 before migration 091", async () => {
    readErrors.finding_work_status = { code: "42P01", message: 'relation "finding_work_status" does not exist' };
    expect((await call({ ...base, status: "in_progress" }))._getStatusCode()).toBe(503);
    readErrors = {};
    writeErrors.finding_work_status = { code: "PGRST205", message: "Could not find the table" };
    expect((await call({ ...base, status: "in_progress" }))._getStatusCode()).toBe(503);
  });

  it("hides database errors behind a fixed message", async () => {
    readErrors.finding_lifecycle = { message: 'permission denied for table "finding_lifecycle"' };
    const read = await call({ ...base, status: "in_progress" });
    expect(read._getStatusCode()).toBe(500);
    expect(json(read).error).not.toMatch(/finding_lifecycle/);
    readErrors = {};
    writeErrors.finding_work_status = { message: 'violates check constraint "finding_work_status_status_check"' };
    const write = await call({ ...base, status: "in_progress" });
    expect(write._getStatusCode()).toBe(500);
    expect(json(write).error).toBe("Could not save the status");
    expect(logAuditEventMock).not.toHaveBeenCalled();
  });
});
