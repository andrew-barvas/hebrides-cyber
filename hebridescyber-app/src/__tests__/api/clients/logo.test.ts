// @vitest-environment node
// A client's logo (/api/clients/:id/logo): what is accepted, who may change it,
// that old files go, and which reports show it.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: null as unknown, files: new Map<string, { data: Buffer; type: string }>(), broken: { upload: false, remove: false } }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: m.auth,
  supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) },
}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@azure/storage-blob", () => ({
  BlobServiceClient: {
    fromConnectionString: () => ({
      getContainerClient: () => ({
        url: "https://files.test/public",
        createIfNotExists: async () => {},
        getBlockBlobClient: (name: string) => ({
          url: `https://files.test/public/${name}`,
          uploadData: async (data: Buffer, o: { blobHTTPHeaders: { blobContentType: string } }) => {
            if (m.broken.upload) throw new Error("storage down");
            m.files.set(name, { data, type: o.blobHTTPHeaders.blobContentType });
          },
          deleteIfExists: async () => {
            if (m.broken.remove) throw new Error("storage down");
            m.files.delete(name);
          },
          downloadToBuffer: async () => m.files.get(name)!.data,
        }),
      }),
    }),
  },
}));

import list from "@/pages/api/clients/index";
import one from "@/pages/api/clients/[id]";
import logo from "@/pages/api/clients/[id]/logo";
import portfolio from "@/pages/api/portfolio-report";

const AGENCY = "00000000-0000-4000-8000-0000000000a1";
const OTHER = "00000000-0000-4000-8000-0000000000a2";
const STAFF = "00000000-0000-4000-8000-0000000000b1";
const BAKERY = "00000000-0000-4000-8000-000000000001";
const GARAGE = "00000000-0000-4000-8000-000000000002";
const THEIRS = "00000000-0000-4000-8000-000000000003";
const now = new Date().toISOString();
// One pixel.
const PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
const png = `data:image/png;base64,${PNG}`;

let db: MemoryDb;
const as = (ownerId: string, via = "session") => m.auth.mockResolvedValue({ ownerId, via });
async function call(handler: NextApiHandler, method: RequestMethod, query: Record<string, string> = {}, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body });
  await handler(req, res);
  const data = (res._isJSON() ? res._getJSONData() : null) as any; // eslint-disable-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), body: data, text: String(res._getData()), type: res.getHeader("content-type") };
}
const put = (id = BAKERY, dataUrl = png, query = {}) => call(logo, "PUT", { id, ...query }, { dataUrl });
const urlOf = (id = BAKERY) => db.rows("clients").find((c) => c.id === id)!.logo_url as string | null;

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "test");
  m.files.clear();
  m.broken = { upload: false, remove: false };
  m.auth.mockReset();
  as(AGENCY);
  db = memoryDb({
    users: [AGENCY, OTHER, STAFF].map((id, i) => ({ id, email: `u${i}@example.test`, is_admin: false })),
    subscriptions: [{ id: "s1", owner: AGENCY, plan: "agency", status: "active" }, { id: "s2", owner: OTHER, plan: "agency", status: "active" }],
    teams: [{ id: "team", owner_id: AGENCY, two_step_required_from: null }],
    team_members: [{ id: "tm", team_id: "team", user_id: STAFF, role: "developer" }],
    ticket_integrations: [],
    audit_logs: [],
    scheduled_reports: [],
    finding_triage: [],
    scans: [],
    scan_results: [],
    monitored_targets: [
      { id: "t1", owner: AGENCY, target_url: "https://bakery.test/" },
      { id: "t2", owner: AGENCY, target_url: "https://garage.test/" },
    ],
    clients: [
      { id: BAKERY, owner: AGENCY, name: "Bakery", archived_at: null, logo_url: null, created_at: now },
      { id: GARAGE, owner: AGENCY, name: "Garage", archived_at: null, logo_url: null, created_at: now },
      { id: THEIRS, owner: OTHER, name: "Not yours", archived_at: null, logo_url: null, created_at: now },
    ],
    client_sites: [
      { id: "l1", owner: AGENCY, host: "bakery.test", client_id: BAKERY },
      { id: "l2", owner: AGENCY, host: "garage.test", client_id: GARAGE },
    ],
  });
  m.db = db;
});

describe("a client's logo", () => {
  it("is stored under the account, listed, shown back and logged", async () => {
    expect((await put()).status).toBe(200);
    const [name] = [...m.files.keys()];
    expect(name).toMatch(new RegExp(`^branding/${AGENCY}/clients/[0-9a-f-]{36}\\.png$`));
    expect(m.files.get(name)!.type).toBe("image/png");
    expect(urlOf()).toBe(`https://files.test/public/${name}`);
    const { body } = await call(list, "GET");
    expect(body.clients.map((c: { name: string; logo: string | null }) => [c.name, c.logo])).toEqual(expect.arrayContaining([["Bakery", urlOf()], ["Garage", null]]));
    const shown = await call(logo, "GET", { id: BAKERY });
    expect([shown.status, shown.type]).toEqual([200, "image/png"]);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "client.logo_changed", owner: AGENCY, resource_id: BAKERY }]);
  });

  it("takes a JPEG, and goes by what the file is rather than what it's called", async () => {
    const JPEG = "/9j/2wBDAFA3PEY8MlBGQUZaVVBfeMiCeG5uePWvuZHI////////////////////////////////////////////////////2wBDAVVaWnhpeOuCguv/////////////////////////////////////////////////////////////////////////wAARCAABAAIDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAH/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEBAAAAAAAAAAAAAAAAAAAAAP/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AKAD/9k=";
    expect((await put(BAKERY, `data:image/png;base64,${JPEG}`)).status).toBe(200);
    expect([...m.files].map(([name, f]) => [name.slice(-4), f.type])).toEqual([[".jpg", "image/jpeg"]]);
    expect((await call(logo, "GET", { id: BAKERY })).type).toBe("image/jpeg");
  });

  it("replaces and removes, leaving no old file behind", async () => {
    await put();
    const first = urlOf();
    await put();
    expect(urlOf()).not.toBe(first);
    expect(m.files.size).toBe(1);
    expect((await call(logo, "DELETE", { id: BAKERY })).status).toBe(200);
    expect(urlOf()).toBeNull();
    expect(m.files.size).toBe(0);
    expect((await call(logo, "GET", { id: BAKERY })).status).toBe(404);
  });

  it("goes with the client", async () => {
    expect((await put()).status).toBe(200);
    expect(m.files.size).toBe(1);
    expect((await call(one, "DELETE", { id: BAKERY })).status).toBe(200);
    expect(m.files.size).toBe(0);
  });

  it.each([
    ["an SVG", `data:image/svg+xml;base64,${Buffer.from("<svg/>").toString("base64")}`],
    ["something else called a PNG", `data:image/png;base64,${Buffer.from("<script>alert(1)</script>").toString("base64")}`],
    ["a PNG that is cut short", `data:image/png;base64,${Buffer.from(PNG, "base64").subarray(0, 30).toString("base64")}`],
    ["not a file at all", "hello"],
    ["more than 1 MB", `data:image/png;base64,${Buffer.concat([Buffer.from(PNG, "base64"), Buffer.alloc(1024 * 1024)]).toString("base64")}`],
  ])("refuses %s and stores nothing", async (_n, dataUrl) => {
    expect((await put(BAKERY, dataUrl)).status).toBe(400);
    expect(m.files.size).toBe(0);
    expect(urlOf()).toBeNull();
  });

  it("refuses a picture with huge sides before unpacking it", async () => {
    const huge = Buffer.from(PNG, "base64");
    huge.writeUInt32BE(50_000, 16);
    huge.writeUInt32BE(50_000, 20);
    const { status, body } = await put(BAKERY, `data:image/png;base64,${huge.toString("base64")}`);
    expect(status).toBe(400);
    expect(body.error).toMatch(/pixels/);
  });

  it("keeps the old logo when the new one can't be stored or saved", async () => {
    await put();
    const first = urlOf();
    m.broken.upload = true;
    expect((await put()).status).toBe(500);
    m.broken.upload = false;
    db.fail({ table: "clients", op: "update", message: "down", once: true });
    expect((await put()).status).toBe(500);
    expect(urlOf()).toBe(first);
    expect(m.files.size).toBe(1);
  });

  it("still saves when the old file can't be deleted", async () => {
    expect((await put()).status).toBe(200);
    m.broken.remove = true;
    expect((await call(logo, "DELETE", { id: BAKERY })).status).toBe(200);
    expect(urlOf()).toBeNull();
  });

  it("is refused for another account's client, whoever asks", async () => {
    for (const method of ["PUT", "DELETE", "GET"] as const) expect((await call(logo, method, { id: THEIRS }, { dataUrl: png })).status).toBe(404);
    expect(m.files.size).toBe(0);
    as(AGENCY, "key");
    expect((await put()).status).toBe(403);
    as(STAFF);
    db.rows("team_members")[0].role = "auditor";
    expect((await put(BAKERY, png, { account: AGENCY })).status).toBe(403);
    db.rows("team_members")[0].role = "developer";
    expect((await put(BAKERY, png, { account: AGENCY })).status).toBe(200);
    expect([...m.files.keys()][0]).toContain(`branding/${AGENCY}/`);
  });

  it("says when storage isn't set up", async () => {
    vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "");
    expect((await put()).status).toBe(503);
  });

  it("is on that client's report and nobody else's", async () => {
    await put();
    const theirs = await call(portfolio, "GET", { client: BAKERY, format: "html" });
    expect(theirs.text).toContain(urlOf()!);
    for (const query of [{ client: GARAGE, format: "html" }, { format: "html" }] as Record<string, string>[]) {
      expect((await call(portfolio, "GET", query)).text).not.toContain(urlOf()!);
    }
  });
});
