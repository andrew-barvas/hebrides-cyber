// The pages hide what a role can't do using src/lib/accountRights.ts. This runs
// the real routes as each role, so that list can't drift from what the server allows.
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { NextApiRequest, NextApiResponse } from "next";
import { canEditField } from "@/lib/assetRegister/access";
import { rightsFor, type AccountAction } from "@/lib/accountRights";

const SCAN = "33333333-3333-4333-8333-333333333333";
const { state, OWNER } = vi.hoisted(() => ({ state: { role: null as string | null }, OWNER: "11111111-1111-4111-8111-111111111111" }));

// Only what the ownership check reads. Anything after it finds nothing, or throws.
vi.mock("@/lib/apiAuth", () => {
  const rows = (table: string): unknown => {
    if (table === "scans") return { id: SCAN, owner: OWNER, target_url: "https://example.test", status: "running" };
    if (table === "scan_results") return { id: "r1", scan_id: SCAN, results: { findings: [] }, scans: { owner: OWNER, target_url: "https://example.test" } };
    if (table === "repo_connections") return { github_repo: "acme/site" };
    if (table === "teams") return { id: "team-1", two_step_required_from: null };
    if (table === "team_members") return state.role && state.role !== "owner" ? { role: state.role } : null;
    return null;
  };
  const from = (table: string) => {
    const row = rows(table);
    const chain: Record<string, unknown> = {
      maybeSingle: async () => ({ data: row, error: null }),
      single: async () => ({ data: row, error: null }),
      then: (done: (v: unknown) => unknown) => done({ data: row ? [row] : [], error: null }),
    };
    for (const m of ["select", "eq", "neq", "in", "is", "not", "gt", "order", "limit", "insert", "update", "upsert", "delete"]) chain[m] = () => chain;
    return chain;
  };
  const caller = async () => ({ ownerId: state.role === "owner" ? OWNER : "caller-1", via: "session" });
  return {
    supabaseAdmin: { from, rpc: async () => ({ data: null, error: null }) },
    authenticateApiRequest: caller,
    requireApiScope: caller,
  };
});
vi.mock("@/lib/rateLimit", async (original) => ({ ...(await original<object>()), checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@/lib/planAccess", async (original) => ({ ...(await original<object>()), planGate: async () => "ok", hasProAccess: async () => true }));

// Stops a permitted rescan before it looks anything up on the network.
vi.mock("@/lib/ownership", () => ({ validateNoSsrf: async () => Promise.reject(new Error("not in this test")), isDomainVerified: async () => true }));

// A connected, proved repository, and no way to reach GitHub with it.
vi.mock("@/lib/githubApp", () => ({ resolveGithubAuth: async () => ({ token: "test" }) }));
vi.mock("@/lib/repoProof", async (original) => ({ ...(await original<object>()), checkRepoProof: async () => "proved" }));
vi.stubGlobal("fetch", async () => Promise.reject(new Error("not in this test")));

type Route = { path: string; load: () => Promise<{ default: unknown }>; method: string; body?: object; query?: object };
const ROUTES: Partial<Record<AccountAction, Route>> = {
  rescan: { path: "scans/[id]/replay", load: () => import("@/pages/api/scans/[id]/replay"), method: "POST" },
  cancel: { path: "scans/[id]/cancel", load: () => import("@/pages/api/scans/[id]/cancel"), method: "POST" },
  retest: { path: "scans/[id]/retest-finding", load: () => import("@/pages/api/scans/[id]/retest-finding"), method: "POST", body: { checkId: "tls.expiry" } },
  ticket: { path: "scans/[id]/create-ticket", load: () => import("@/pages/api/scans/[id]/create-ticket"), method: "POST", body: { checkId: "tls.expiry" } },
  triage: { path: "findings/triage", load: () => import("@/pages/api/findings/triage"), method: "DELETE", body: { scanId: SCAN, checkId: "tls.expiry" } },
  aiFix: { path: "scans/[id]/ai-fix", load: () => import("@/pages/api/scans/[id]/ai-fix"), method: "POST", body: { checkId: "tls.expiry" } },
  fixPr: { path: "generate-fix-pr", load: () => import("@/pages/api/generate-fix-pr"), method: "POST", body: { scanId: SCAN, githubRepo: "acme/site" } },
  share: { path: "scans/[id]/shares", load: () => import("@/pages/api/scans/[id]/shares"), method: "GET" },
  clients: { path: "clients/index", load: () => import("@/pages/api/clients/index"), method: "GET", query: { account: OWNER } },
  export: { path: "v1/scans/[id]/export", load: () => import("@/pages/api/v1/scans/[id]/export"), method: "GET", query: { format: "csv" } },
};

async function refused(route: Route): Promise<boolean> {
  const handler = (await route.load()).default as (req: NextApiRequest, res: NextApiResponse) => unknown;
  let status = 0;
  const res = { status: (s: number) => ((status = s), res), json: () => res, send: () => res, end: () => res, setHeader: () => res } as unknown as NextApiResponse;
  try {
    await handler({ method: route.method, query: { id: SCAN, ...route.query }, body: route.body ?? {}, headers: {}, socket: {} } as unknown as NextApiRequest, res);
  } catch {
    // Past the ownership check and into work this test doesn't set up.
  }
  return status === 403;
}

// The routes bring in most of the app, so load them outside the timed cases.
beforeAll(async () => {
  for (const route of Object.values(ROUTES)) await route.load();
}, 180_000);

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe.each(Object.entries(ROUTES))("%s", (action, route) => {
  it.each(["owner", "admin", "developer", "auditor", "member"])("the page offers it to a team's %s exactly when the server allows it", async (role) => {
    state.role = role;
    expect(await refused(route)).toBe(!rightsFor(role)[action as AccountAction]);
  });
});

describe("a monitored site's importance", () => {
  it.each(["owner", "admin", "developer", "auditor", "member"] as const)("is offered to a team's %s exactly when the asset register lets them change it", (role) => {
    expect(rightsFor(role).siteImportance).toBe(canEditField(role, "criticality"));
  });
});

describe("someone with no role", () => {
  it("is offered nothing", () => {
    expect(Object.values(rightsFor(null)).some(Boolean)).toBe(false);
    expect(Object.values(rightsFor("something-new")).some(Boolean)).toBe(false);
  });
});
