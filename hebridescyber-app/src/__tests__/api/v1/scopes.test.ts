// Every /api/v1 route tells a real key without the scope apart from a bad key:
// 403 insufficient_scope, naming the scope, against 401. The real key check
// over an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { OPERATIONS } from "@/lib/apiContract/openapi";
import { errorSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { API_SCOPES } from "@/lib/apiScopes";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }), getClientIp: () => null }));

type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
const MODULES = import.meta.glob<{ default: Handler }>("../../../pages/api/v1/**/*.ts");
const fileFor = (path: string) => {
  const base = `../../../pages${path.replace(/\{(\w+)\}/g, "[$1]")}`;
  return MODULES[`${base}.ts`] ?? MODULES[`${base}/index.ts`];
};

// One key per scope left out: it holds every other one.
const keys = new Map(API_SCOPES.map((scope) => [scope, mintApiKey()]));

async function call(path: string, method: string, key: string) {
  const { default: handler } = await fileFor(path)();
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({
    method: method.toUpperCase() as RequestMethod,
    query: Object.fromEntries([...path.matchAll(/\{(\w+)\}/g)].map(([, name]) => [name, "x"])),
    headers: { authorization: `Bearer ${key}` },
    body: {},
  });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  m.db = memoryDb({
    api_keys: API_SCOPES.map((scope, i) => ({ id: `k${i}`, owner: "o1", key_hash: keys.get(scope)!.key_hash, revoked_at: null, scopes: API_SCOPES.filter((s) => s !== scope) })),
    tool_kill_switches: [],
  });
});

describe.each(OPERATIONS.map((o) => [`${o.method.toUpperCase()} ${o.path}`, o] as const))("%s", (_name, op) => {
  it("says which scope a real key lacks", async () => {
    const res = await call(op.path, op.method, keys.get(op.scope)!.plaintext);
    expect(res.statusCode).toBe(403);
    const body = res._getJSONData() as { error: string; code: string };
    expect(body.code).toBe("insufficient_scope");
    expect(body.error).toContain(op.scope);
    expectContract(errorSchema, body);
  });

  it("answers 401 to a key it doesn't know", async () => {
    const res = await call(op.path, op.method, mintApiKey().plaintext);
    expect(res.statusCode).toBe(401);
    expect(res._getJSONData()).not.toHaveProperty("code");
  });
});
