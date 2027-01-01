// Calls every API route, with every method, as someone who isn't signed in:
// first with no credentials, then with a made-up token. Each must refuse
// before it reads or writes anything. The check in rate-limit-coverage.test.ts
// only looks for the sign-in call in the source; this one proves it works.
//
// A new route is covered as soon as its file exists. One that is meant to be
// open fails here until it is in OPEN with the reason. What another customer
// can reach is tests/db/secondAccount.db.test.ts.
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { createMocks, type RequestMethod } from "node-mocks-http";

const { used } = vi.hoisted(() => {
  // Switched on, so that a route refuses the caller and not the feature.
  for (const flag of ["THREAT_WATCH", "ASSET_REGISTER", "EXPLOIT_REQUESTS", "SCORE_BENCHMARK", "PHISHING"]) process.env[`${flag}_ENABLED`] = "true";
  return { used: [] as string[] };
});

/** A database that knows nobody, answers everything with nothing, and notes what was asked of it. */
const stranger = vi.hoisted(() => {
  const answer = { data: null, error: null, count: 0 };
  const query: unknown = new Proxy(() => query, { get: (_t, p) => (p === "then" ? (done: (v: unknown) => unknown) => Promise.resolve(answer).then(done) : query), apply: () => query });
  const note = (what: string) => (name: unknown) => {
    used.push(`${what} ${String(name)}`);
    return query;
  };
  return {
    from: note("table"),
    rpc: note("function"),
    schema: note("schema"),
    storage: { from: note("storage") },
    auth: { getUser: async () => ({ data: { user: null }, error: { message: "bad token" } }), admin: new Proxy({}, { get: (_t, p) => note("accounts")(p) }) },
  };
});
vi.mock("@/lib/supabaseAdmin", () => ({ getSupabaseAdmin: () => stranger, supabaseAdmin: stranger }));
vi.mock("@supabase/supabase-js", async (original) => ({ ...(await original<object>()), createClient: () => stranger }));
vi.mock("@/lib/rateLimit", async (original) => ({ ...(await original<object>()), checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));

const files = (import.meta as unknown as { glob: (p: string) => Record<string, () => Promise<{ default: NextApiHandler }>> }).glob("../../pages/api/**/*.ts");
const routes = Object.fromEntries(Object.entries(files).map(([file, load]) => [file.replace("../../pages/api/", "").replace(/\.ts$/, ""), load]));

/** Meant to answer someone who isn't signed in, and what protects it instead. */
const OPEN: Record<string, string> = {
  "account/m365-callback": "Microsoft sends the browser back here; our signed state and cookie prove who started it.",
  "account/workspace-callback": "Google sends the browser back here; our signed state and cookie prove who started it.",
  "badge/[scanId]": "A public badge: only a grade, and only if the owner turned it on.",
  "client-ip": "Tells the caller their own address.",
  "clock/tick": "The database's scheduler, by signature.",
  contact: "The contact form.",
  health: "The health check.",
  "instant-check": "The free website check.",
  "phishing/event": "The lesson page, by the token in its link.",
  "phishing/report-inbound": "The mail provider, by a shared secret.",
  "plans/[token]": "The secret link is the permission.",
  "plans/[token]/done": "The secret link is the permission.",
  "profile-badge/[slug]": "Published by the owner.",
  "profile/[slug]/documents/[id]": "Published by the owner; on-request files need an approved link.",
  "profile/[slug]/documents/[id]/request": "Anyone may ask for a published profile's document.",
  "reports/[token]": "The secret link is the permission.",
  "stripe/open-plans": "Which plans can be bought, for the pricing page.",
  "stripe/webhook": "Stripe, by signature.",
  "threat-follows/confirm": "No account: the token we emailed is the key.",
  "threat-follows/index": "Signing up for threat emails, with no account.",
  "threat-follows/stop": "No account: the token we emailed is the key.",
  "training/complete": "A course, by the token in its link.",
  "trust-download": "The link the owner approved is the permission.",
};

const METHODS: RequestMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const ID = "00000000-0000-4000-8000-000000000001";

async function call(route: string, method: RequestMethod, authorization?: string) {
  const params = Object.fromEntries([...route.matchAll(/\[(\w+)\]/g)].map(([, name]) => [name, ID]));
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: params, body: {}, headers: authorization ? { authorization } : {} });
  await (await routes[route]()).default(req, res);
  return res._getStatusCode();
}

const realFetch = globalThis.fetch;
globalThis.fetch = async (input) => {
  used.push(`network ${new URL(input instanceof Request ? input.url : input).hostname}`);
  throw new Error("no network in this test");
};
afterAll(() => {
  globalThis.fetch = realFetch;
});
beforeEach(() => {
  used.length = 0;
});

describe("someone who isn't signed in", () => {
  const closed = Object.keys(routes).filter((r) => !(r in OPEN));

  it("is tried on every route, and the open ones all exist", () => {
    expect(closed.length).toBeGreaterThan(270);
    expect(Object.keys(OPEN).filter((r) => !(r in routes))).toEqual([]);
  });

  it.each(closed)("is refused by %s", async (route) => {
    for (const authorization of [undefined, "Bearer made-up"]) {
      const answers: Record<string, number> = {};
      for (const method of METHODS) answers[method] = await call(route, method, authorization);
      const wrong = Object.entries(answers).filter(([, status]) => ![401, 403, 405].includes(status));
      expect(Object.fromEntries(wrong), "answered something other than a refusal").toEqual({});
      // 405 alone would only say that no method was tried.
      expect(Object.values(answers).some((s) => s === 401 || s === 403), JSON.stringify(answers)).toBe(true);
    }
    expect(used, "used before the refusal").toEqual([]);
  });
});
