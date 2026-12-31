// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpegDataUrl } from "@/__tests__/helpers/screenshots";

const h = vi.hoisted(() => ({ auth: vi.fn(), audit: vi.fn(), canAct: vi.fn(), canView: vi.fn(), gate: vi.fn(), admin: {} as Record<string, unknown> }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.admin }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));
vi.mock("@/lib/teamAccess", () => ({ callerCanActFor: h.canAct, callerCanView: h.canView }));
vi.mock("@/lib/planAccess", () => ({ planGate: h.gate }));

import handler from "@/pages/api/findings/files";

const OWNER = "11111111-1111-4111-8111-111111111111";
const DEV = "22222222-2222-4222-8222-222222222222";
const finding = { targetHost: "https://Shop.example/", checkId: "headers.csp" };
const text = (s: string) => `data:text/plain;base64,${Buffer.from(s).toString("base64")}`;
let db: ReturnType<typeof fakeDb>;
let files: ReturnType<typeof fakeBucket>;

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  db = fakeDb({ finding_files: [], users: [{ id: OWNER, email: "owner@shop.example" }, { id: DEV, email: "dev@shop.example" }] });
  files = fakeBucket();
  Object.assign(h.admin, { from: db.from, storage: files.storage });
  h.auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  h.audit.mockReset();
  h.canAct.mockReset().mockResolvedValue(true);
  h.canView.mockReset().mockResolvedValue(true);
  h.gate.mockReset().mockResolvedValue("ok");
});

async function call(method: RequestMethod, { body, query = {} }: { body?: object; query?: Record<string, string> } = {}) {
  const { req, res } = createMocks({ method, body, query });
  await handler(req as never, res as never);
  return res;
}
const as = (id: string) => h.auth.mockResolvedValue({ ownerId: id, via: "session" });
const add = (over: object = {}) => call("POST", { body: { ...finding, name: "firewall.txt", dataUrl: text("rule added"), ...over } });
const list = async (query: Record<string, string> = {}) => (await call("GET", { query: { host: "shop.example", checkId: "headers.csp", ...query } }))._getJSONData();

describe("/api/findings/files", () => {
  it("attaches a file, lists it and gives it back as a download", async () => {
    const added = await add();
    expect(added.statusCode).toBe(201);
    const { item } = added._getJSONData();
    expect(item).toMatchObject({ name: "firewall.txt", size: 10, addedByEmail: "owner@shop.example", canDelete: true });
    expect(await list()).toEqual({ available: true, canAct: true, items: [item] });
    expect(h.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "finding.file_added", ownerId: OWNER, metadata: expect.objectContaining({ host: "shop.example", check_id: "headers.csp" }) }));

    const got = await call("GET", { query: { id: item.id } });
    expect(got._getData().toString()).toBe("rule added");
    expect(got.getHeaders()).toMatchObject({ "content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff", "cache-control": "private, no-store", "content-security-policy": "sandbox; default-src 'none'" });
    expect(got.getHeader("content-disposition")).toMatch(/^attachment; filename="firewall.txt"/);
  });

  it("serves a name in any language without breaking the header", async () => {
    const { item } = (await add({ name: 'café "№1".txt' }))._getJSONData();
    const header = (await call("GET", { query: { id: item.id } })).getHeader("content-disposition") as string;
    expect(header).toMatch(/^[\x20-\x7e]+$/);
    expect(header).toContain(`filename*=UTF-8''caf%C3%A9`);
  });

  it("needs a logged-in session, not an API key", async () => {
    h.auth.mockResolvedValue(null);
    expect((await add()).statusCode).toBe(401);
    h.auth.mockResolvedValue({ ownerId: OWNER, via: "api_key" });
    expect((await add()).statusCode).toBe(403);
    expect((await call("GET", { query: { id: "33333333-3333-4333-8333-333333333333" } })).statusCode).toBe(403);
  });

  it("needs a paid plan to add, but not to open or delete what is there", async () => {
    const { item } = (await add())._getJSONData();
    h.gate.mockResolvedValue("denied");
    expect((await add()).statusCode).toBe(403);
    h.gate.mockResolvedValue("error");
    expect((await add()).statusCode).toBe(500);
    expect((await call("GET", { query: { id: item.id } })).statusCode).toBe(200);
    expect((await call("DELETE", { query: { id: item.id } })).statusCode).toBe(200);
    expect(files.objects.size).toBe(0);
    expect(h.gate).toHaveBeenCalledWith(expect.anything(), OWNER, "pro");
  });

  it("refuses what isn't a picture, PDF or text, and says which limit is in the way", async () => {
    expect((await add({ name: "x.exe" })).statusCode).toBe(400);
    expect((await add({ dataUrl: "not a file" })).statusCode).toBe(400);
    expect((await add({ name: "x.png", dataUrl: jpegDataUrl() })).statusCode).toBe(201);
    for (let i = 0; i < 9; i++) await add();
    const full = await add();
    expect(full.statusCode).toBe(409);
    expect(full._getJSONData().error).toMatch(/10 files/);
  });

  it("lets a team member who can act add, and only they or the owner delete", async () => {
    as(DEV);
    const { item } = (await add({ account: OWNER }))._getJSONData();
    expect(db.tables.finding_files[0]).toMatchObject({ owner: OWNER, added_by: DEV });
    as("44444444-4444-4444-8444-444444444444");
    expect((await list({ account: OWNER })).items).toMatchObject([{ canDelete: false }]);
    expect((await call("DELETE", { query: { id: item.id, account: OWNER } })).statusCode).toBe(403);
    as(OWNER);
    expect((await call("DELETE", { query: { id: item.id } })).statusCode).toBe(200);
    expect(h.audit).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ action: "finding.file_deleted", actorId: OWNER, ownerId: OWNER }));
  });

  it("keeps a viewer to reading, and a stranger out", async () => {
    const { item } = (await add())._getJSONData();
    as(DEV);
    h.canAct.mockResolvedValue(false);
    expect((await add({ account: OWNER })).statusCode).toBe(403);
    expect((await call("GET", { query: { id: item.id, account: OWNER } })).statusCode).toBe(200);
    h.canView.mockResolvedValue(false);
    for (const query of [{ id: item.id }, { id: item.id, account: OWNER }] as Array<Record<string, string>>) {
      expect((await call("GET", { query })).statusCode).toBe(404);
      expect((await call("DELETE", { query })).statusCode).toBe(404);
    }
    expect(files.objects.size).toBe(1);
  });

  it("isn't offered before the migration, and is an error when a read fails", async () => {
    db.failing.finding_files = { code: "42P01", message: "no such table" };
    expect(await list()).toEqual({ available: false, canAct: false, items: [] });
    expect((await add()).statusCode).toBe(503);
    db.failing.finding_files = { message: "down" };
    expect((await call("GET", { query: { host: "shop.example", checkId: "headers.csp" } })).statusCode).toBe(500);
    delete db.failing.finding_files;
    db.failing.users = { message: "down" };
    await add();
    expect((await call("GET", { query: { host: "shop.example", checkId: "headers.csp" } })).statusCode).toBe(500);
  });

  it("refuses a bad request", async () => {
    expect((await call("PUT")).statusCode).toBe(405);
    expect((await call("GET", { query: { host: "shop.example" } })).statusCode).toBe(400);
    expect((await call("GET", { query: { id: "nope" } })).statusCode).toBe(404);
    expect((await add({ targetHost: "not a host" })).statusCode).toBe(400);
  });
});
