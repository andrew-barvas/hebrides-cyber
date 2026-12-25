import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import type { PublicVuln } from "@/lib/threatWatch/publicVulns";

const state = vi.hoisted(() => ({ pages: true, auto: true, advisories: {} as unknown, vulns: {} as unknown }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({ publicAdvisoriesEnabled: async () => state.pages, listPublicAdvisories: async () => state.advisories }));
vi.mock("@/lib/threatWatch/publicVulns", async (original) => ({ ...(await original<typeof import("@/lib/threatWatch/publicVulns")>()), autoListEnabled: async () => state.auto, listVulns: async () => state.vulns }));

import { GET, threatItems } from "./route";

const advisory = (slug: string, over: Partial<PublicAdvisory> = {}) => ({ slug, name: slug, summary: "First. Second.", status: "published", versionPublishedAt: "2026-12-20T09:00:00Z", cves: [], ...over }) as unknown as PublicAdvisory;
const vuln = (cveId: string, over: Partial<PublicVuln> = {}) => ({ cveId, vendor: "Acme", product: "Widget", name: "Widget flaw", date: "2026-12-22", exploited: false, ransomware: false, score: 9.8, ...over }) as unknown as PublicVuln;

beforeEach(() => {
  Object.assign(state, { pages: true, auto: true, advisories: { ok: true, value: [advisory("one")] }, vulns: { ok: true, value: { vulns: [vuln("CVE-2026-1111")] } } });
});

describe("the threats feed", () => {
  it("lists advisories and vulnerabilities, one item each, newest first", async () => {
    const res = await GET();
    const xml = await res.text();
    expect(res.headers.get("content-type")).toContain("application/rss+xml");
    expect([...xml.matchAll(/<guid[^>]*>([^<]*)/g)].map((m) => m[1])).toEqual(["https://www.hebridescyber.co.uk/threats/cve-2026-1111", "https://www.hebridescyber.co.uk/threats/one"]);
    expect(xml).toContain("<description>Affects Acme Widget. CVSS 9.8.</description>");
    expect(xml).not.toContain("/blog/");
  });

  it("says what is being exploited, and doesn't repeat the vendor", () => {
    const [item] = threatItems([], [vuln("CVE-2026-1", { product: "Acme Widget", exploited: true, ransomware: true, score: null })]);
    expect(item.description).toBe("Being exploited. Used in ransomware attacks. Affects Acme Widget.");
  });

  it("shows a vulnerability with an advisory of ours once, and leaves out retired advisories", () => {
    const cves = [{ cveId: "CVE-2026-1111" }] as unknown as PublicAdvisory["cves"];
    expect(threatItems([advisory("one", { cves })], [vuln("CVE-2026-1111")]).map((i) => i.title)).toEqual(["Advisory: one"]);
    expect(threatItems([advisory("one", { cves, status: "retired" })], [vuln("CVE-2026-1111")]).map((i) => i.title)).toEqual(["CVE-2026-1111: Widget flaw"]);
  });

  it("is not found while the pages are off, and has advisories only while the list is", async () => {
    state.auto = false;
    expect(await (await GET()).text()).not.toContain("CVE-2026-1111");
    state.pages = false;
    expect((await GET()).status).toBe(404);
  });

  it("answers 503, never an empty feed, when either read fails", async () => {
    state.vulns = { ok: false, error: "down" };
    expect((await GET()).status).toBe(503);
    state.vulns = { ok: true, value: { vulns: [] } };
    state.advisories = { ok: false, error: "down" };
    const res = await GET();
    expect(res.status).toBe(503);
    expect(await res.text()).not.toContain("down");
  });
});
