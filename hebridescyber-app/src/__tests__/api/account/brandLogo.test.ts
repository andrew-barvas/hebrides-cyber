// @vitest-environment node
// The agency's own logo (/api/account/branding-logo): only what a report can
// draw is taken, the page can show it, and it can be taken off again.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), db: null as unknown, files: new Map<string, Buffer>(), down: false }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { from: (table: string) => (m.db as MemoryDb).client.from(table) } }));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));
vi.mock("@azure/storage-blob", () => ({
  BlobServiceClient: {
    fromConnectionString: () => ({
      getContainerClient: () => ({
        url: "https://files.test/public",
        createIfNotExists: async () => {},
        getBlockBlobClient: (name: string) => ({
          url: `https://files.test/public/${name}`,
          uploadData: async (data: Buffer) => {
            if (m.down) throw new Error("storage down");
            m.files.set(name, data);
          },
          downloadToBuffer: async () => {
            if (m.down) throw new Error("storage down");
            return m.files.get(name)!;
          },
        }),
      }),
    }),
  },
}));

import handler from "@/pages/api/account/branding-logo";

const AGENCY = "00000000-0000-4000-8000-0000000000a1";
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");
const png = `data:image/png;base64,${PNG.toString("base64")}`;
const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>');

let db: MemoryDb;
async function call(method: RequestMethod, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), text: String(res._getData()), type: res.getHeader("content-type"), json: () => res._getJSONData() as any };
}
const sub = () => db.rows("subscriptions")[0];
const keep = (name: string, data: Buffer) => {
  m.files.set(name, data);
  sub().brand_logo_url = `https://files.test/public/${name}`;
};

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "test");
  m.files.clear();
  m.down = false;
  m.auth.mockReset().mockResolvedValue({ ownerId: AGENCY, via: "session" });
  db = memoryDb({ subscriptions: [{ id: "s", owner: AGENCY, plan: "agency", status: "active", brand_logo_url: null, brand_name: "Harbour IT" }], audit_log: [] });
  m.db = db;
});

describe("the agency's own logo", () => {
  it("is kept under the account's folder, shown back, and leaves the name alone", async () => {
    const saved = await call("POST", { dataUrl: png });
    expect(saved.status).toBe(200);
    expect(sub().brand_logo_url).toMatch(new RegExp(`^https://files.test/public/branding/${AGENCY}/[0-9a-f-]+\\.png$`));
    expect(saved.json()).toEqual({ brand_logo_url: sub().brand_logo_url, brand_name: "Harbour IT" });
    expect(await call("GET")).toMatchObject({ status: 200, type: "image/png" });
  });

  it.each([
    ["an SVG", `data:image/svg+xml;base64,${svg.toString("base64")}`],
    ["a WebP", "data:image/webp;base64,UklGRg=="],
    ["an SVG called a PNG", `data:image/png;base64,${svg.toString("base64")}`],
  ])("refuses %s, which a report would leave out", async (_what, dataUrl) => {
    const refused = await call("POST", { dataUrl });
    expect(refused.status).toBe(400);
    expect(refused.json().error).toBe("The logo must be a PNG or JPG file.");
    expect(m.files.size).toBe(0);
    expect(sub().brand_logo_url).toBeNull();
  });

  it("says so when a logo saved before this can't be put on reports, and never sends the file", async () => {
    keep(`branding/${AGENCY}/old.svg`, svg);
    const old = await call("GET");
    expect(old.status).toBe(415);
    expect(old.json().error).toMatch(/isn't a PNG or JPG, so reports leave it out/);
  });

  it("goes by what the file is, not what it was called", async () => {
    keep(`branding/${AGENCY}/old.svg`, PNG);
    expect(await call("GET")).toMatchObject({ status: 200, type: "image/png" });
  });

  it("never opens a file outside the account's folder", async () => {
    keep("branding/00000000-0000-4000-8000-0000000000a2/theirs.png", PNG);
    expect((await call("GET")).status).toBe(404);
  });

  it("can be taken off, keeping the file for emails already sent", async () => {
    keep(`branding/${AGENCY}/a.png`, PNG);
    expect((await call("DELETE")).status).toBe(200);
    expect(sub()).toMatchObject({ brand_logo_url: null, brand_name: "Harbour IT" });
    expect(m.files.size).toBe(1);
    expect((await call("GET")).status).toBe(404);
  });

  it("answers an error, not a missing logo, when storage is down", async () => {
    keep(`branding/${AGENCY}/a.png`, PNG);
    m.down = true;
    expect((await call("GET")).status).toBe(500);
    expect((await call("POST", { dataUrl: png })).status).toBe(500);
    expect(sub().brand_logo_url).toContain("a.png");
  });

  it("answers 503 when there's nowhere to keep it", async () => {
    vi.stubEnv("AZURE_STORAGE_CONNECTION_STRING", "");
    expect((await call("POST", { dataUrl: png })).status).toBe(503);
  });

  it.each(["GET", "DELETE"] as const)("%s needs a signed-in Agency account", async (method) => {
    sub().plan = "pro";
    expect((await call(method)).status).toBe(403);
    m.auth.mockResolvedValue({ ownerId: AGENCY, via: "key" });
    expect((await call(method)).status).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call(method)).status).toBe(401);
  });
});
