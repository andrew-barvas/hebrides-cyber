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
type Op = { table: string; kind: "select" | "insert" | "delete"; payload?: Record<string, unknown>; filters: Array<[string, unknown]>; order?: unknown; limit?: number };

let results: Record<string, { data: unknown; error: DbError }>;
let insertError: DbError;
let deleteError: DbError;
let ops: Op[];

function builder(table: string) {
  const op: Op = { table, kind: "select", filters: [] };
  ops.push(op);
  const result = () => {
    if (op.kind === "insert") return { data: insertError ? null : { id: "c-new", created_at: "2026-12-14T10:00:00Z", ...op.payload }, error: insertError };
    if (op.kind === "delete") return { data: null, error: deleteError };
    return results[table] ?? { data: [], error: null };
  };
  const b: Record<string, unknown> = {
    select: () => b,
    eq: (col: string, val: unknown) => (op.filters.push([col, val]), b),
    in: (col: string, val: unknown) => (op.filters.push([col, val]), b),
    order: (col: string, o: unknown) => ((op.order = [col, o]), b),
    limit: (n: number) => ((op.limit = n), b),
    insert: (payload: Record<string, unknown>) => ((op.kind = "insert"), (op.payload = payload), b),
    delete: () => ((op.kind = "delete"), b),
    single: () => Promise.resolve(result()),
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

import handler from "@/pages/api/findings/comments";

const TEAM_OWNER = "22222222-2222-4222-8222-222222222222";
const COMMENT_ID = "33333333-3333-4333-8333-333333333333";

type Body = {
  available?: boolean;
  canAct?: boolean;
  items?: Array<{ id: string; body: string; mine: boolean; authorEmail: string | null; createdAt: string }>;
  item?: { id: string; body: string; mine: boolean; authorEmail: string | null };
  error?: string;
  deleted?: number;
};
const json = (res: { _getJSONData(): unknown }) => res._getJSONData() as Body;

function call(method: RequestMethod, body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown>, query });
  return handler(req, res).then(() => res);
}

const comment = (id: string, author: string | null, created_at: string, body = "note") => ({
  id, owner: "o1", target_host: "shop.example", check_id: "headers.csp-absent", author, body, created_at,
});

describe("/api/findings/comments", () => {
  beforeEach(() => {
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    logAuditEventMock.mockReset();
    canActMock.mockReset().mockResolvedValue(false);
    canViewMock.mockReset().mockResolvedValue(false);
    insertError = null;
    deleteError = null;
    ops = [];
    results = {
      finding_comments: { data: [], error: null },
      users: { data: [{ id: "o1", email: "owner@shop.example" }, { id: "u2", email: "dev@shop.example" }], error: null },
    };
  });

  it("requires a supported method and authentication", async () => {
    const put = await call("PUT");
    expect(put._getStatusCode()).toBe(405);
    expect(put.getHeader("Allow")).toBe("GET, POST, DELETE");
    authenticateApiRequestMock.mockResolvedValue(null);
    expect((await call("GET"))._getStatusCode()).toBe(401);
  });

  describe("GET", () => {
    it("lists a finding's comments oldest first, marking the caller's own", async () => {
      // The route reads newest first (to keep the newest 200), then reverses.
      results.finding_comments.data = [comment("c2", "u2", "2026-12-02T00:00:00Z", "second"), comment("c1", "o1", "2026-12-01T00:00:00Z", "<b>first</b>"), comment("c0", null, "2026-11-30T00:00:00Z")];
      const res = await call("GET", undefined, { host: "SHOP.example", checkId: "headers.csp-absent" });
      expect(res._getStatusCode()).toBe(200);
      const body = json(res);
      expect(body).toMatchObject({ available: true, canAct: true });
      expect(body.items!.map((c) => [c.id, c.mine, c.authorEmail])).toEqual([["c0", false, null], ["c1", true, "owner@shop.example"], ["c2", false, "dev@shop.example"]]);
      // Returned as typed: rendering it as text is the client's job.
      expect(body.items![1].body).toBe("<b>first</b>");
      const read = ops.find((o) => o.table === "finding_comments")!;
      expect(read.filters).toEqual([["owner", "o1"], ["target_host", "shop.example"], ["check_id", "headers.csp-absent"]]);
      expect(read.limit).toBe(200);
    });

    it("validates the finding", async () => {
      expect((await call("GET", undefined, { checkId: "x" }))._getStatusCode()).toBe(400);
      expect((await call("GET", undefined, { host: "shop.example" }))._getStatusCode()).toBe(400);
    });

    it("lets any team member read the owner's comments, saying whether they can write", async () => {
      canViewMock.mockResolvedValue(true);
      const res = await call("GET", undefined, { host: "shop.example", checkId: "a", account: TEAM_OWNER });
      expect(json(res)).toMatchObject({ available: true, canAct: false });
      expect(ops.find((o) => o.table === "finding_comments")!.filters[0]).toEqual(["owner", TEAM_OWNER]);
      canViewMock.mockResolvedValue(false);
      expect((await call("GET", undefined, { host: "shop.example", checkId: "a", account: TEAM_OWNER }))._getStatusCode()).toBe(404);
    });

    it("answers unavailable before migration 091, and hides other errors", async () => {
      results.finding_comments = { data: null, error: { code: "42P01", message: "missing" } };
      expect(json(await call("GET", undefined, { host: "shop.example", checkId: "a" }))).toEqual({ available: false, canAct: false, items: [] });
      results.finding_comments = { data: null, error: { message: 'relation "finding_comments" is broken' } };
      const res = await call("GET", undefined, { host: "shop.example", checkId: "a" });
      expect(res._getStatusCode()).toBe(500);
      expect(json(res).error).not.toMatch(/finding_comments/);
    });
  });

  describe("POST", () => {
    it("adds a trimmed plain-text comment and audits it", async () => {
      const res = await call("POST", { targetHost: "https://shop.example/x", checkId: "headers.csp-absent", body: "  Raised with the web team\r\nTicket 42  " });
      expect(res._getStatusCode()).toBe(201);
      expect(json(res).item).toMatchObject({ id: "c-new", body: "Raised with the web team\nTicket 42", mine: true, authorEmail: "owner@shop.example" });
      expect(ops.find((o) => o.kind === "insert")!.payload).toEqual({ owner: "o1", target_host: "shop.example", check_id: "headers.csp-absent", author: "o1", body: "Raised with the web team\nTicket 42" });
      expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
        action: "finding.comment_added",
        resourceId: "shop.example/headers.csp-absent",
        metadata: expect.objectContaining({ comment_id: "c-new", length: 34 }),
      }));
    });

    it("refuses empty, oversized or invalid input", async () => {
      expect((await call("POST", { targetHost: "shop.example", checkId: "a", body: "   " }))._getStatusCode()).toBe(400);
      expect((await call("POST", { targetHost: "shop.example", checkId: "a", body: "x".repeat(2001) }))._getStatusCode()).toBe(400);
      expect((await call("POST", { targetHost: "shop.example", checkId: "a" }))._getStatusCode()).toBe(400);
      expect((await call("POST", { targetHost: "  ", checkId: "a", body: "hi" }))._getStatusCode()).toBe(400);
      expect(ops.some((o) => o.kind === "insert")).toBe(false);
    });

    it("lets an acting team role comment on the owner's finding, as themselves", async () => {
      canViewMock.mockResolvedValue(true);
      expect((await call("POST", { targetHost: "shop.example", checkId: "a", body: "hi", account: TEAM_OWNER }))._getStatusCode()).toBe(403);
      canActMock.mockResolvedValue(true);
      const res = await call("POST", { targetHost: "shop.example", checkId: "a", body: "hi", account: TEAM_OWNER });
      expect(res._getStatusCode()).toBe(201);
      expect(ops.find((o) => o.kind === "insert")!.payload).toMatchObject({ owner: TEAM_OWNER, author: "o1" });
    });

    it("answers 503 before migration 091 and a fixed message on other errors", async () => {
      insertError = { code: "PGRST205", message: "missing" };
      expect((await call("POST", { targetHost: "shop.example", checkId: "a", body: "hi" }))._getStatusCode()).toBe(503);
      insertError = { message: 'violates check constraint "finding_comments_body_check"' };
      const res = await call("POST", { targetHost: "shop.example", checkId: "a", body: "hi" });
      expect(res._getStatusCode()).toBe(500);
      expect(json(res).error).toBe("Could not save the comment");
      expect(logAuditEventMock).not.toHaveBeenCalled();
    });
  });

  describe("DELETE", () => {
    it("lets the author delete their comment, and audits it", async () => {
      results.finding_comments = { data: comment(COMMENT_ID, "o1", "2026-12-01T00:00:00Z"), error: null };
      const res = await call("DELETE", undefined, { id: COMMENT_ID });
      expect(res._getStatusCode()).toBe(200);
      expect(json(res)).toEqual({ deleted: 1 });
      const del = ops.find((o) => o.kind === "delete")!;
      expect(del.filters).toEqual([["id", COMMENT_ID], ["author", "o1"]]);
      expect(logAuditEventMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "finding.comment_deleted" }));
    });

    it("refuses anyone else, including the account owner", async () => {
      results.finding_comments = { data: comment(COMMENT_ID, "u2", "2026-12-01T00:00:00Z"), error: null };
      const res = await call("DELETE", { id: COMMENT_ID });
      expect(res._getStatusCode()).toBe(403);
      expect(ops.some((o) => o.kind === "delete")).toBe(false);
      results.finding_comments = { data: comment(COMMENT_ID, null, "2026-12-01T00:00:00Z"), error: null };
      expect((await call("DELETE", undefined, { id: COMMENT_ID }))._getStatusCode()).toBe(403);
    });

    it("answers 400 for a bad id and 404 for a missing comment", async () => {
      expect((await call("DELETE", undefined, { id: "nope" }))._getStatusCode()).toBe(400);
      results.finding_comments = { data: null, error: null };
      expect((await call("DELETE", undefined, { id: COMMENT_ID }))._getStatusCode()).toBe(404);
    });

    it("lets a team member delete their own comment on the owner's finding", async () => {
      canViewMock.mockResolvedValue(true);
      results.finding_comments = { data: { ...comment(COMMENT_ID, "o1", "2026-12-01T00:00:00Z"), owner: TEAM_OWNER }, error: null };
      const res = await call("DELETE", undefined, { id: COMMENT_ID, account: TEAM_OWNER });
      expect(res._getStatusCode()).toBe(200);
      expect(ops.find((o) => o.table === "finding_comments")!.filters).toEqual([["id", COMMENT_ID], ["owner", TEAM_OWNER]]);
    });

    it("handles database errors", async () => {
      results.finding_comments = { data: null, error: { code: "42P01", message: "missing" } };
      expect((await call("DELETE", undefined, { id: COMMENT_ID }))._getStatusCode()).toBe(503);
      results.finding_comments = { data: null, error: { message: "boom" } };
      expect((await call("DELETE", undefined, { id: COMMENT_ID }))._getStatusCode()).toBe(500);
      results.finding_comments = { data: comment(COMMENT_ID, "o1", "2026-12-01T00:00:00Z"), error: null };
      deleteError = { message: "boom" };
      const res = await call("DELETE", undefined, { id: COMMENT_ID });
      expect(res._getStatusCode()).toBe(500);
      expect(json(res).error).toBe("Could not delete the comment");
    });
  });
});
