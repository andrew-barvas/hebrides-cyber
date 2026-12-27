// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ListItem } from "./vulnFilter";

const state = vi.hoisted(() => ({ on: null as { pages: boolean; list: boolean } | null, items: {} as unknown }));
vi.mock("./publicVulns", () => ({ publicSwitches: async () => state.on }));
vi.mock("./publicItems", () => ({ loadPublicItems: async () => state.items }));
import { listDownload } from "./listDownload";

const NOW = new Date("2026-12-27T10:00:00Z");
const item = (over: Partial<ListItem> = {}): ListItem => ({ key: "CVE-2026-1", href: "/threats/cve-2026-1", cves: ["CVE-2026-1"], vendor: "Cisco", product: "Cisco Widget", name: "Widget flaw", kind: "other", date: "2026-12-24", exploited: true, ransomware: false, critical: true, score: 9.8, cwes: ["CWE-79"], epss: 0.12, sources: ["cisa", "nvd"], ...over });
const OURS = item({ key: "nemesiis", href: "/threats/nemesiis", cves: ["CVE-2026-2", "CVE-2026-3"], vendor: null, product: "NemesIIS", name: "NemesIIS", score: null, epss: null, cwes: [], sources: ["ours"] });
const get = (format: "json" | "csv", query = "") => listDownload({} as SupabaseClient, new Request(`https://x.test/threats/list.${format}${query}`), format, NOW);

beforeEach(() => {
  state.on = { pages: true, list: true };
  state.items = { ok: true, value: [item(), OURS] };
});

describe("the list as data", () => {
  it("gives each entry with its sources, and our own a CSAF address", async () => {
    const res = await get("json");
    const body = await res.json();
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(body).toMatchObject({ count: 2, generatedAt: NOW.toISOString() });
    expect(body.notice).toContain("not endorsed or certified by the NVD");
    const byId = Object.fromEntries(body.items.map((i: { id: string }) => [i.id, i]));
    expect(byId["CVE-2026-1"]).toMatchObject({ vendor: "Cisco", exploited: true, cvss: 9.8, epss: 0.12, sources: ["CISA", "NVD"], url: "https://www.hebridescyber.co.uk/threats/cve-2026-1", csaf: null });
    expect(byId.nemesiis.csaf).toBe("https://www.hebridescyber.co.uk/threats/csaf/hc-nemesiis.json");
  });

  it("takes the page's filters", async () => {
    const ids = async (q: string) => (await (await get("json", q)).json()).items.map((i: { id: string }) => i.id);
    expect(await ids("?vendor=Cisco")).toEqual(["CVE-2026-1"]);
    expect(await ids("?vendor=Nobody")).toEqual([]);
  });

  it("is a file a spreadsheet opens safely", async () => {
    state.items = { ok: true, value: [item({ name: '=HYPERLINK("http://x")', product: "A, B" }), OURS] };
    const res = await get("csv");
    expect(res.headers.get("content-disposition")).toBe('attachment; filename="threats-2026-12-27.csv"');
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect([...bytes.slice(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    const lines = new TextDecoder().decode(bytes).trim().split("\r\n");
    expect(lines[0]).toBe("id,cves,title,vendor,product,date,exploited,ransomware,cvss,epss,cwes,sources,url,csaf");
    expect(lines).toHaveLength(3);
    const cisco = lines.find((l) => l.startsWith("CVE-2026-1"));
    expect(cisco).toContain(`"'=HYPERLINK(""http://x"")",Cisco,"A, B",2026-12-24,yes,no,9.8,0.12,CWE-79,CISA ; NVD`);
  });

  it("is not found while the list is off, and says when it can't be read", async () => {
    state.on = { pages: true, list: false };
    expect((await get("csv")).status).toBe(404);
    state.on = null;
    expect((await get("json")).status).toBe(503);
    state.on = { pages: true, list: true };
    state.items = { ok: false, error: "secret detail" };
    const res = await get("json");
    expect(res.status).toBe(503);
    expect(await res.text()).not.toContain("secret detail");
  });
});
