// POST /api/clock/tick: only the database's scheduler can call it, and an old
// call can't be sent again.
import type { NextApiRequest, NextApiResponse } from "next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSignatureHeader } from "@/lib/webhooks";

const { runClockTick } = vi.hoisted(() => ({ runClockTick: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/jobClock", () => ({ runClockTick, clockStore: vi.fn(() => ({})), CLOCK_MESSAGE: "job-clock" }));
import handler from "@/pages/api/clock/tick";

const SECRET = "s".repeat(40);
const nowSeconds = () => Math.floor(Date.now() / 1000);
async function call(signature: string | undefined, method = "POST") {
  const res = { statusCode: 0, body: undefined as unknown, headers: {} as Record<string, string> };
  const api = {
    status(c: number) { res.statusCode = c; return api; },
    json(b: unknown) { res.body = b; return api; },
    end() { return api; },
    setHeader(k: string, v: string) { res.headers[k] = v; return api; },
  };
  await handler({ method, headers: signature ? { "x-clock-signature": signature } : {}, body: {} } as unknown as NextApiRequest, api as unknown as NextApiResponse);
  return res;
}

beforeEach(() => {
  vi.stubEnv("JOB_CLOCK_SECRET", SECRET);
  runClockTick.mockReset().mockResolvedValue({ started: ["uptime.yml"], failed: [] });
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("/api/clock/tick", () => {
  it("runs the tick for a call signed just now", async () => {
    expect(await call(buildSignatureHeader(SECRET, "job-clock", nowSeconds()))).toMatchObject({ statusCode: 200, body: { started: 1, failed: 0 } });
    expect(runClockTick).toHaveBeenCalledOnce();
  });

  it.each([
    ["no signature", () => undefined],
    ["the wrong secret", () => buildSignatureHeader("x".repeat(40), "job-clock", nowSeconds())],
    ["another message", () => buildSignatureHeader(SECRET, "something-else", nowSeconds())],
    ["an old call", () => buildSignatureHeader(SECRET, "job-clock", nowSeconds() - 3600)],
    ["a call from the future", () => buildSignatureHeader(SECRET, "job-clock", nowSeconds() + 3600)],
  ])("refuses %s", async (_name, signature) => {
    expect((await call(signature())).statusCode).toBe(401);
    expect(runClockTick).not.toHaveBeenCalled();
  });

  it("is off without a secret, or with a short one", async () => {
    for (const secret of ["", "short"]) {
      vi.stubEnv("JOB_CLOCK_SECRET", secret);
      expect((await call(buildSignatureHeader(secret || "x", "job-clock", nowSeconds()))).statusCode).toBe(503);
    }
    expect(runClockTick).not.toHaveBeenCalled();
  });

  it("says so when a job couldn't be started", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    runClockTick.mockResolvedValue({ started: [], failed: ["uptime.yml"] });
    expect(await call(buildSignatureHeader(SECRET, "job-clock", nowSeconds()))).toMatchObject({ statusCode: 502, body: { started: 0, failed: 1 } });
  });

  it("takes only POST", async () => {
    expect((await call(undefined, "GET")).statusCode).toBe(405);
  });
});
