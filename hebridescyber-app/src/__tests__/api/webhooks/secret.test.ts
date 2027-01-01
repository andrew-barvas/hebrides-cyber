// POST /api/webhooks/secret: a new signing secret is made first, tried, and only
// then used, so a receiver never meets a signature it can't check.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, auth, audit } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, auth: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));

import list from "@/pages/api/webhooks";
import handler from "@/pages/api/webhooks/secret";

const OWNER = "11111111-1111-4111-8111-111111111111";
const HOOK = "aaaaaaaa-1111-4111-8111-111111111111";
const THEIRS = "aaaaaaaa-2222-4222-8222-222222222222";
const CHAT = "aaaaaaaa-3333-4333-8333-333333333333";

const row = (id: string, owner: string, url = `https://hooks.example.test/${id}`) => ({ id, owner, name: null, url, secret: `whsec_old_${id}`, next_secret: null, next_secret_at: null, events: ["scan.completed"], failure_count: 0, disabled_at: null, created_at: "2026-12-01T00:00:00Z" });

beforeEach(() => {
  holder.db = memoryDb({ webhooks: [row(HOOK, OWNER), row(THEIRS, "22222222-2222-4222-8222-222222222222"), row(CHAT, OWNER, "https://hooks.slack.com/services/T000/B000/xxxx")] });
  auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  audit.mockReset();
});

async function call(body: Record<string, unknown>, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as { error?: string; secret?: string; ok?: boolean } };
}
const stored = (id = HOOK) => holder.db!.tables.webhooks.find((w) => w.id === id)!;
const actions = () => audit.mock.calls.map(([, e]) => e.action);

describe("replacing a webhook's signing secret", () => {
  it("makes the new one without using it yet", async () => {
    const made = await call({ id: HOOK, step: "prepare" });
    expect(made.status).toBe(201);
    expect(made.body.secret).toMatch(/^whsec_.{32}$/);
    expect(stored()).toMatchObject({ secret: `whsec_old_${HOOK}`, next_secret: made.body.secret });
    expect(actions()).toEqual(["webhook.secret_prepared"]);
    expect(JSON.stringify(audit.mock.calls.map(([, e]) => e))).not.toContain("whsec_");
  });

  it("switches to it only when told, and once", async () => {
    const { body } = await call({ id: HOOK, step: "prepare" });
    expect(await call({ id: HOOK, step: "switch" })).toEqual({ status: 200, body: { ok: true } });
    expect(stored()).toMatchObject({ secret: body.secret, next_secret: null, next_secret_at: null });
    expect((await call({ id: HOOK, step: "switch" })).status).toBe(409);
    expect(stored().secret).toBe(body.secret);
    expect(actions()).toEqual(["webhook.secret_prepared", "webhook.secret_switched"]);
  });

  it("can be dropped, leaving the old one in use", async () => {
    await call({ id: HOOK, step: "prepare" });
    expect((await call({ id: HOOK, step: "cancel" })).status).toBe(200);
    expect(stored()).toMatchObject({ secret: `whsec_old_${HOOK}`, next_secret: null, next_secret_at: null });
    expect((await call({ id: HOOK, step: "cancel" })).status).toBe(409);
  });

  it("never touches another account's webhook, and tells nobody it's there", async () => {
    for (const step of ["prepare", "switch", "cancel"]) expect((await call({ id: THEIRS, step })).status).toBe(404);
    expect(stored(THEIRS)).toMatchObject({ secret: `whsec_old_${THEIRS}`, next_secret: null });
    expect(audit).not.toHaveBeenCalled();
  });

  it("refuses a chat channel, an API key, a visitor and anything made up", async () => {
    const chat = await call({ id: CHAT, step: "prepare" });
    expect([chat.status, chat.body.error]).toEqual([400, "Slack and Microsoft Teams messages aren't signed, so there is no secret to replace."]);
    expect((await call({ id: HOOK, step: "peek" })).status).toBe(400);
    expect((await call({ id: HOOK, step: "prepare" }, "GET")).status).toBe(405);
    auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call({ id: HOOK, step: "prepare" })).status).toBe(403);
    auth.mockResolvedValue(null);
    expect((await call({ id: HOOK, step: "prepare" })).status).toBe(401);
    expect(stored().next_secret).toBeNull();
  });

  it("shows on the list that one is waiting, never the secret itself", async () => {
    await call({ id: HOOK, step: "prepare" });
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET" });
    await list(req, res);
    const hooks = (res._getJSONData() as { webhooks: Array<Record<string, unknown>> }).webhooks;
    expect(hooks.find((h) => h.id === HOOK)?.next_secret_at).toEqual(expect.any(String));
    expect(res._getData()).not.toContain("whsec_");
  });
});
