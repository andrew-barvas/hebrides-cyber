// The rule in failedReads.contract.test.ts, for routes that do something and
// for ones where only some of the reads were checked: a table that can't be
// read is a 500 that says so, never "not found", "none" or a report with
// parts quietly missing.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeSupabase } from "@/lib/phishing/testFixtures";

const db = vi.hoisted(() => ({ from: null as unknown as (table: string) => unknown }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: vi.fn(async () => ({ ownerId: "owner-1", via: "session" })),
  supabaseAdmin: { from: (table: string) => db.from(table) },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: vi.fn(async () => {}) }));
// Nothing here may leave the machine: no look-ups, emails, browsers or workflow starts.
vi.mock("@/lib/ownership", async (orig) => ({ ...(await orig<object>()), validateNoSsrf: vi.fn(async () => {}) }));
vi.mock("@/lib/email", async (orig) => ({ ...(await orig<object>()), sendEmail: vi.fn(async () => ({ ok: true })) }));
vi.mock("@/lib/htmlPdf", async (orig) => ({ ...(await orig<object>()), renderHtmlPdf: vi.fn(async () => Buffer.from("%PDF")) }));
vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: vi.fn(async () => {}), triggerPortToolsWorkflow: vi.fn(async () => {}) }));
vi.mock("@/lib/scanners/loginRecorder", () => ({ recordLogin: vi.fn(async () => ({ status: "error", note: "not run" })), playwrightLoginRun: vi.fn() }));

import apiSpec from "@/pages/api/account/api-spec";
import cloudCredentials from "@/pages/api/account/cloud-credentials";
import partnerPortal from "@/pages/api/account/partner-portal";
import recordLogin from "@/pages/api/account/record-login";
import requestAudit from "@/pages/api/account/request-audit";
import targetAuth from "@/pages/api/account/target-auth";
import workspaceConnect from "@/pages/api/account/workspace-connect";
import fixPlans from "@/pages/api/fix-plans";
import fixPlan from "@/pages/api/fix-plans/[id]";
import generateReport from "@/pages/api/generate-report";
import keys from "@/pages/api/keys";
import benchmark from "@/pages/api/scans/[id]/benchmark";
import createTicket from "@/pages/api/scans/[id]/create-ticket";
import replay from "@/pages/api/scans/[id]/replay";
import retestFinding from "@/pages/api/scans/[id]/retest-finding";
import screenshotFile from "@/pages/api/scans/[id]/screenshots/[file]";
import shares from "@/pages/api/scans/[id]/shares";
import verifyOwnership from "@/pages/api/verify-ownership";
import webhooks from "@/pages/api/webhooks";

const SITE = "https://a.example";
const UUID = "11111111-1111-4111-8111-111111111111";
const FINDING = { checkId: "headers.missing-csp", severity: "medium", title: "No CSP", detail: "d" };
const SCAN = { scans: { id: "scan-1", owner: "owner-1", target_url: SITE, status: "completed" }, scan_results: { score: 70, results: { findings: [FINDING] } } };
const AGENCY = { plan: "agency", status: "active", brand_name: "Harbour IT", brand_logo_url: null };
const TARGET = { id: "m1", owner: "owner-1", target_url: SITE, scan_profile: "safe" };
const PROVEN = { id: "v1", token: "tok", verified_at: "2026-12-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z" };
const PLAN = { id: "p1", owner: "owner-1", target_host: "a.example", title: "Plan", created_at: "2026-12-01T00:00:00Z", expires_at: null, revoked_at: null };
const report = (owner: string) => ({ score: 70, results: { findings: [] }, scans: { owner, target_url: SITE } });

type Ask = { method: "GET" | "POST" | "DELETE"; query?: Record<string, string>; body?: object; rows?: Record<string, unknown> };

/** What must be readable: a table, or `table:column` for only the reads that ask for that column. */
const ASKS: Array<[string, NextApiHandler, Ask, string[]]> = [
  ["POST scans/[id]/create-ticket", createTicket, { method: "POST", body: { checkId: FINDING.checkId } }, ["scans", "scan_results"]],
  ["POST scans/[id]/replay", replay, { method: "POST", rows: { verifications: PROVEN, monitored_targets: TARGET, subscriptions: AGENCY } }, ["scans", "monitored_targets:scan_profile"]],
  ["POST scans/[id]/retest-finding", retestFinding, { method: "POST", body: { checkId: FINDING.checkId } }, ["scans", "scan_results"]],
  ["GET scans/[id]/screenshots/[file]", screenshotFile, { method: "GET", query: { id: "scan-1", file: "a.example.jpg" } }, ["scans"]],
  ["GET scans/[id]/shares", shares, { method: "GET", rows: { report_shares: [] } }, ["scans"]],
  ["POST scans/[id]/shares", shares, { method: "POST", rows: { report_shares: [] } }, ["scans", "report_shares"]],
  ["GET scans/[id]/benchmark", benchmark, { method: "GET" }, ["scan_results"]],
  ["GET generate-report", generateReport, { method: "GET", query: { scan_id: "scan-1" }, rows: { scan_results: report("owner-1"), subscriptions: AGENCY } }, ["scan_results", "subscriptions:brand_name"]],
  ["GET generate-report for another account", generateReport, { method: "GET", query: { scan_id: "scan-1" }, rows: { scan_results: report("other") } }, ["users"]],
  ["GET fix-plans", fixPlans, { method: "GET", rows: { subscriptions: AGENCY, fix_plans: [PLAN], fix_plan_items: [] } }, ["fix_plan_items"]],
  ["DELETE fix-plans/[id]", fixPlan, { method: "DELETE", query: { id: UUID }, rows: { fix_plans: [] } }, ["fix_plans"]],
  ["POST keys", keys, { method: "POST", body: { name: "CI" }, rows: { api_keys: { id: "k1", scopes: [] } } }, ["api_keys"]],
  ["POST webhooks", webhooks, { method: "POST", body: { url: "https://hooks.a.example/x" }, rows: { webhooks: { id: "w1" } } }, ["webhooks"]],
  ["POST verify-ownership", verifyOwnership, { method: "POST", body: { targetUrl: SITE }, rows: { verifications: PROVEN } }, ["verifications"]],
  ["GET account/partner-portal", partnerPortal, { method: "GET", rows: { subscriptions: AGENCY, scan_results: [{ score: 70 }] } }, ["subscriptions:brand_name", "monitored_targets", "scans", "scan_results"]],
  ["POST account/api-spec", apiSpec, { method: "POST", body: { target_url: SITE, spec_content: { openapi: "3.0.0", paths: { "/a": {} } } }, rows: { api_specs: { id: UUID } } }, ["api_specs"]],
  ["DELETE account/cloud-credentials", cloudCredentials, { method: "DELETE", body: { id: UUID }, rows: { subscriptions: AGENCY, cloud_credentials: { id: UUID, owner: "owner-1" } } }, ["cloud_credentials"]],
  ["DELETE account/target-auth", targetAuth, { method: "DELETE", body: { monitoredTargetId: "m1" }, rows: { monitored_targets: TARGET } }, ["monitored_targets"]],
  ["POST account/record-login", recordLogin, { method: "POST", body: { monitoredTargetId: "m1", loginUrl: SITE, username: "u", password: "p", acknowledged: true }, rows: { monitored_targets: TARGET } }, ["monitored_targets"]],
  ["POST account/request-audit", requestAudit, { method: "POST", body: { tier: "small" }, rows: { users: { email: "a@a.example", company_name: null } } }, ["users"]],
  ["DELETE account/workspace-connect", workspaceConnect, { method: "DELETE", rows: { workspace_connections: { refresh_token: "x" } } }, ["workspace_connections"]],
];

let failing: string | null;

beforeEach(() => {
  failing = null;
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "");
  vi.stubEnv("SCORE_BENCHMARK_ENABLED", "true");
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}")));
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe.each(ASKS)("%s", (_name, handler, ask, tables) => {
  const go = async () => {
    const rows: Record<string, unknown> = { ...SCAN, ...ask.rows };
    const { client } = fakeSupabase((c) => {
      const [table, column] = (failing ?? "").split(":");
      const unread = c.table === table && c.op === "select" && (!column || c.columns?.includes(column));
      // A count of one, so a route that counts first goes on to read.
      return unread ? { error: { message: "connection reset", code: "08006" } } : { data: rows[c.table] ?? null, count: 1 };
    });
    db.from = (table) => client.from(table);
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: ask.method, query: ask.query ?? { id: "scan-1" }, body: ask.body ?? {} });
    await handler(req, res);
    return res;
  };

  it("isn't stopped by a 500 when everything can be read", async () => {
    const res = await go();
    expect(res._getStatusCode(), String(res._getData())).not.toBe(500);
  });

  it.each(tables)("is a 500 with no database text when %s can't be read", async (table) => {
    failing = table;
    const res = await go();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("connection reset");
  });
});
