import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ on: null as { pages: boolean; list: boolean } | null, advisory: {} as unknown, versions: [] as unknown[] }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/threatWatch/publicVulns", () => ({ publicSwitches: async () => state.on }));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({ loadPublicAdvisory: async () => state.advisory }));
vi.mock("@/lib/threatWatch/csaf", async (original) => ({ ...(await original<typeof import("@/lib/threatWatch/csaf")>()), advisoryVersions: async () => state.versions }));
import { GET } from "./route";

const get = (file = "hc-nemesiis.json") => GET(new Request("https://x.test"), { params: Promise.resolve({ file }) });
const value = { slug: "nemesiis", name: "NemesIIS", severity: "high", summary: "S.", affectedText: "", fixText: "", mitigationText: null, version: 1, cves: [], guidance: { fix: [], afterPatch: [] }, sources: [] };

beforeEach(() => {
  Object.assign(state, { on: { pages: true, list: false }, advisory: { ok: true, value }, versions: [{ version: 1, publishedAt: "2026-12-10T09:00:00Z" }] });
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

describe("GET /threats/csaf/<file>", () => {
  it("answers with the document", async () => {
    const res = await get();
    expect(res.status).toBe(200);
    expect((await res.json()).document.tracking.id).toBe("hc-nemesiis");
  });
  it("is not found for a name that isn't ours, no such advisory, or while the pages are off", async () => {
    expect((await get("nemesiis.json")).status).toBe(404);
    state.advisory = { ok: true, value: null };
    expect((await get()).status).toBe(404);
    state.on = { pages: false, list: false };
    expect((await get()).status).toBe(404);
  });
  it("answers 503 when something can't be read or is incomplete", async () => {
    state.versions = [];
    expect((await get()).status).toBe(503);
    state.advisory = { ok: false, error: "down" };
    expect((await get()).status).toBe(503);
    state.on = null;
    expect((await get()).status).toBe(503);
  });
});
