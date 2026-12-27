// A read that fails returns no rows, and Supabase doesn't throw. A route that
// ignores the error answers as if there were nothing: "completed, no findings"
// once let a CI check pass on a scan nobody had read. For each route here,
// failing any one table must give a 500: never a success, never "not found".
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeSupabase, type FakeCall, type FakeResult } from "@/lib/phishing/testFixtures";

const db = vi.hoisted(() => ({ from: null as unknown as (table: string) => unknown, caller: "owner-1" as string | null, via: "session" }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: vi.fn(async () => (db.caller ? { ownerId: db.caller, via: db.via } : null)),
  requireApiScope: vi.fn(async (_req: unknown, res: NextApiResponse) => {
    if (db.caller) return { ownerId: db.caller, via: db.via };
    res.status(401).json({ error: "Use: Authorization: Bearer <api-key>" });
    return null;
  }),
  supabaseAdmin: { from: (table: string) => db.from(table) },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: vi.fn(async () => {}) }));

import ceReadiness from "@/pages/api/scans/[id]/ce-readiness";
import screenshots from "@/pages/api/scans/[id]/screenshots";
import scan from "@/pages/api/v1/scans/[id]";
import compliance from "@/pages/api/v1/scans/[id]/compliance";
import exportFindings from "@/pages/api/v1/scans/[id]/export";
import plan from "@/pages/api/v1/scans/[id]/plan";
import remediationPack from "@/pages/api/v1/scans/[id]/remediation-pack";
import sbom from "@/pages/api/v1/scans/[id]/sbom";
import dmarcReports from "@/pages/api/dmarc/reports";
import lookoutReports from "@/pages/api/lookout/reports";
import invites from "@/pages/api/team/invites";

const FINDING = { checkId: "headers.missing-csp", severity: "medium", title: "No CSP", detail: "d" };
const DEPENDENCY = { checkId: "dependency-manifest.vulnerable:lodash", severity: "high", title: "lodash", detail: "d" };
const ROWS: Record<string, unknown> = {
  scans: { id: "scan-1", owner: "owner-1", target_url: "https://a.example", status: "completed", created_at: "2026-12-01T00:00:00Z" },
  scan_results: { score: 70, summary: "s", created_at: "2026-12-01T00:01:00Z", results: { findings: [FINDING, DEPENDENCY] } },
  teams: { id: "t1", owner_id: "owner-1" },
  dmarc_reports: [{ id: "r1" }],
  lookout_reports: [{ id: "l1" }],
  team_invites: [{ id: "i1" }],
};

/** Tables whose rows are only extras (triage notes, the previous scan's list): the report stands without them. */
let failing: string | null;
let rows: Record<string, unknown>;
const answer = (c: FakeCall): FakeResult => {
  if (c.table === failing) return { error: { message: "connection reset", code: "08006" } };
  // The list read behind "what changed since the previous scan".
  if (c.table === "scans" && c.filters.some((f) => f[0] === "neq" || f[0] === "lt")) return { data: [] };
  return { data: rows[c.table] ?? null };
};

async function call(handler: NextApiHandler, query: Record<string, string> = { id: "scan-1", team_id: "t1" }, method: "GET" | "POST" | "DELETE" = "GET", body = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  failing = null;
  rows = { ...ROWS };
  db.caller = "owner-1";
  db.via = "session";
  const { client } = fakeSupabase(answer);
  db.from = (table) => client.from(table);
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "");
  vi.spyOn(console, "error").mockImplementation(() => {});
});

const ROUTES: Array<[string, NextApiHandler, string[]]> = [
  ["v1/scans/[id]", scan, ["scans", "scan_results"]],
  ["v1/scans/[id]/compliance", compliance, ["scans", "scan_results"]],
  ["v1/scans/[id]/export", exportFindings, ["scans", "scan_results"]],
  ["v1/scans/[id]/plan", plan, ["scans", "scan_results"]],
  ["v1/scans/[id]/remediation-pack", remediationPack, ["scans", "scan_results"]],
  ["v1/scans/[id]/sbom", sbom, ["scans", "scan_results"]],
  ["scans/[id]/ce-readiness", ceReadiness, ["scans", "scan_results"]],
  ["scans/[id]/screenshots", screenshots, ["scans"]],
  ["dmarc/reports", dmarcReports, ["dmarc_reports"]],
  ["lookout/reports", lookoutReports, ["lookout_reports"]],
  ["team/invites", invites, ["teams", "team_invites"]],
];

describe.each(ROUTES)("GET /api/%s", (_name, handler, tables) => {
  it("answers when everything can be read", async () => {
    expect((await call(handler))._getStatusCode()).toBe(200);
  });

  it.each(tables)("is a 500 with no database text when %s can't be read", async (table) => {
    failing = table;
    const res = await call(handler);
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("connection reset");
  });

  it("is a 401 for a stranger and a 405 for another method", async () => {
    expect((await call(handler, undefined, "POST"))._getStatusCode()).toBe(405);
    db.caller = null;
    expect((await call(handler))._getStatusCode()).toBe(401);
  });
});

describe.each(ROUTES.filter(([, , tables]) => tables[0] === "scans"))("GET /api/%s for the wrong scan", (_name, handler) => {
  it("is a 403 for someone else's and a 404 for none", async () => {
    db.caller = "someone-else";
    expect((await call(handler))._getStatusCode()).toBe(403);
    rows.scans = null;
    expect((await call(handler))._getStatusCode()).toBe(404);
  });
});

describe("GET /api/v1/scans/[id]", () => {
  it("reports a scan still in progress as such, with no results yet", async () => {
    rows.scans = { ...(ROWS.scans as object), status: "running" };
    rows.scan_results = null;
    const res = await call(scan);
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toMatchObject({ status: "running", score: null, findings: [] });
  });

  it("never reports a completed scan whose results are missing as one with no findings", async () => {
    rows.scan_results = null;
    expect((await call(scan))._getStatusCode()).toBe(500);
  });
});

describe("/api/team/invites", () => {
  it("lets an admin cancel an invitation, but not a member or an API key", async () => {
    const cancel = () => call(invites, {}, "DELETE", { team_id: "t1", id: "i1" });
    db.caller = "admin-1";
    rows.team_members = { role: "admin" };
    expect((await cancel())._getJSONData()).toEqual({ cancelled: true });
    rows.team_members = { role: "member" };
    expect((await cancel())._getStatusCode()).toBe(403);
    failing = "team_members";
    expect((await cancel())._getStatusCode()).toBe(500);
    db.via = "api_key";
    expect((await cancel())._getStatusCode()).toBe(403);
  });
});
