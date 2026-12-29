import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { deleteExpiredIdempotencyKeys, IDEMPOTENCY_KEEP_MS, IDEMPOTENCY_STALE_MS, requestHash, withIdempotency, type Answer } from "./idempotency";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const TABLE = "api_idempotency_keys";
const BODY = { target_url: "https://user:hunter2@shop.example.com" };
const MADE: Answer = { status: 202, body: { scan_id: "s1", status: "queued", ...BODY } };

let db: MemoryDb;
beforeEach(() => {
  db = memoryDb();
  vi.spyOn(console, "error").mockImplementation(() => {});
});

type Call = { key?: string | string[]; body?: Record<string, unknown>; ownerId?: string; route?: string };
async function call(run: (res: NextApiResponse) => Promise<Answer | null>, { key = "key-1", body = BODY, ownerId = "o1", route = "/r" }: Call = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", body });
  req.headers["idempotency-key"] = key as string;
  await withIdempotency(db.client, req, res, { ownerId, route, store: ["scan_id", "status"], fromRequest: { target_url: body.target_url } }, () => run(res));
  return { status: res.statusCode, body: res._getJSONData() as Record<string, unknown>, header: (name: string) => res.getHeader(name) };
}
const work = () => vi.fn(async (): Promise<Answer | null> => structuredClone(MADE));
/** Moves the one stored claim into the past. */
const age = (ms: number) => {
  db.rows(TABLE)[0].created_at = new Date(Date.now() - ms).toISOString();
};

describe("withIdempotency", () => {
  it("does nothing without the header", async () => {
    const run = work();
    for (let i = 0; i < 2; i++) {
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", body: BODY });
      await withIdempotency(db.client, req, res, { ownerId: "o1", route: "/r", store: [], fromRequest: {} }, run);
      expect(res._getJSONData()).toEqual(MADE.body);
    }
    expect(run).toHaveBeenCalledTimes(2);
    expect(db.rows(TABLE)).toEqual([]);
  });

  it.each([["empty", ""], ["too long", "x".repeat(201)], ["a control character", "a\tb"], ["not ASCII", "caf\u00e9"], ["sent twice", ["a", "b"]]])("refuses a key that is %s", async (_name, key) => {
    const run = work();
    expect((await call(run, { key })).status).toBe(400);
    expect(run).not.toHaveBeenCalled();
  });

  it("accepts 200 characters", async () => {
    expect((await call(work(), { key: "x".repeat(200) })).status).toBe(202);
  });

  it("does the work once and repeats the first answer", async () => {
    const run = work();
    const first = await call(run);
    expect(first.header("Idempotency-Replayed")).toBeUndefined();
    const second = await call(run);
    expect(second).toMatchObject({ status: first.status, body: first.body });
    expect(second.header("Idempotency-Replayed")).toBe("true");
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("stores hashes and the named fields only: not the key, the request, or a field nobody named", async () => {
    await call(async () => ({ status: 202, body: { ...MADE.body, proof_token: "tok-secret" } }), { key: "my-key" });
    expect(db.rows(TABLE)[0]).toMatchObject({ state: "done", response_status: 202, response_body: { scan_id: "s1", status: "queued" } });
    expect(JSON.stringify(db.rows(TABLE))).not.toMatch(/my-key|hunter2|shop\.example|tok-secret/);
  });

  it("lets only one of two simultaneous requests do the work", async () => {
    let finish = () => {};
    const run = vi.fn(() => new Promise<Answer>((resolve) => (finish = () => resolve(MADE))));
    const both = [call(run), call(run)];
    const loser = await Promise.race(both);
    expect(loser.status).toBe(409);
    expect(Number(loser.header("Retry-After"))).toBeGreaterThan(0);
    finish();
    expect((await Promise.all(both)).map((r) => r.status).sort()).toEqual([202, 409]);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("422s for a different request, finished or not", async () => {
    const other = { body: { target_url: "https://other.example.com" } };
    await call(async () => {
      expect((await call(work(), other)).status).toBe(422);
      return MADE;
    });
    expect((await call(work(), other)).status).toBe(422);
  });

  it("keeps accounts and routes apart", async () => {
    const run = work();
    await call(run);
    expect((await call(run, { ownerId: "o2" })).header("Idempotency-Replayed")).toBeUndefined();
    expect((await call(run, { route: "/other" })).header("Idempotency-Replayed")).toBeUndefined();
    expect(run).toHaveBeenCalledTimes(3);
  });

  it("releases the key after an error answer, a non-2xx answer or a throw", async () => {
    const refused = await call(async (res) => {
      res.status(500).json({ error: "no" });
      return null;
    });
    expect(refused.status).toBe(500);
    expect((await call(async () => ({ status: 409, body: {} }))).status).toBe(409);
    await expect(call(async () => Promise.reject(new Error("boom")))).rejects.toThrow("boom");
    expect(db.rows(TABLE)).toEqual([]);
    expect((await call(work())).status).toBe(202);
  });

  it("frees a claim left by a crash after a few minutes, not before", async () => {
    await call(work());
    Object.assign(db.rows(TABLE)[0], { state: "running", response_status: null, response_body: null });
    age(IDEMPOTENCY_STALE_MS - 60_000);
    const waiting = await call(work());
    expect(waiting.status).toBe(409);
    expect(Number(waiting.header("Retry-After"))).toBeGreaterThan(50);
    age(IDEMPOTENCY_STALE_MS + 1);
    const run = work();
    // Two retries at once: one takes the claim over, the other waits or gets its answer.
    await Promise.all([call(run), call(run)]);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("doesn't let a request that lost its claim change the next one's", async () => {
    const slow = (late: Answer | null) =>
      call(async (res) => {
        age(IDEMPOTENCY_STALE_MS + 1);
        await call(async () => ({ status: 202, body: { scan_id: "s2" } }));
        if (!late) res.status(500).json({});
        return late;
      });
    await slow(MADE);
    expect(db.rows(TABLE)).toMatchObject([{ state: "done", response_body: { scan_id: "s2" } }]);
    db.tables[TABLE] = [];
    await slow(null);
    expect(db.rows(TABLE)).toMatchObject([{ state: "done", response_body: { scan_id: "s2" } }]);
  });

  it("forgets an answer after 24 hours", async () => {
    const run = work();
    await call(run);
    age(IDEMPOTENCY_KEEP_MS - 60_000);
    await call(run);
    expect(run).toHaveBeenCalledTimes(1);
    age(IDEMPOTENCY_KEEP_MS + 1);
    await call(run, { body: { target_url: "https://new.example.com" } });
    expect(run).toHaveBeenCalledTimes(2);
  });

  it.each(["insert", "select"])("503s without doing the work when the store can't %s", async (op) => {
    await call(work());
    db.fail({ table: TABLE, op, message: 'relation "secret_name" is down' });
    const run = work();
    const res = await call(run);
    expect(res.status).toBe(503);
    expect(res.header("Retry-After")).toBeDefined();
    expect(JSON.stringify(res.body)).not.toContain("secret_name");
    expect(run).not.toHaveBeenCalled();
  });

  it("still answers when the answer can't be stored, and refuses retries rather than run them", async () => {
    db.fail({ table: TABLE, op: "update", message: "down", once: true });
    expect((await call(work())).status).toBe(202);
    const run = work();
    expect((await call(run)).status).toBe(409);
    expect(run).not.toHaveBeenCalled();
  });
});

describe("requestHash", () => {
  it("ignores the order of fields, and nothing else", () => {
    const base = requestHash("POST", "/r", { a: 1, b: { c: [1, 2], d: 2 } });
    expect(requestHash("POST", "/r", { b: { d: 2, c: [1, 2] }, a: 1 })).toBe(base);
    for (const other of [requestHash("PUT", "/r", { a: 1, b: { c: [1, 2], d: 2 } }), requestHash("POST", "/x", { a: 1, b: { c: [1, 2], d: 2 } }), requestHash("POST", "/r", { a: 1, b: { c: [2, 1], d: 2 } })]) expect(other).not.toBe(base);
  });
});

describe("deleteExpiredIdempotencyKeys", () => {
  it("deletes keys past 24 hours only", async () => {
    await call(work(), { key: "old" });
    age(IDEMPOTENCY_KEEP_MS + 1000);
    await call(work(), { key: "new" });
    expect((await deleteExpiredIdempotencyKeys(db.client)).error).toBeNull();
    expect(db.rows(TABLE)).toHaveLength(1);
  });

  it("reports a failure, but not a table that isn't there yet", async () => {
    db.fail({ table: TABLE, op: "delete", message: "missing", code: "PGRST205", once: true });
    expect((await deleteExpiredIdempotencyKeys(db.client)).error).toBeNull();
    db.fail({ table: TABLE, op: "delete", message: "down", once: true });
    expect((await deleteExpiredIdempotencyKeys(db.client)).error).toBe("down");
  });
});
