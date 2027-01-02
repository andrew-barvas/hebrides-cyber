import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";

const state = vi.hoisted(() => ({
  enabled: true,
  result: { ok: true, value: [] } as { ok: true; value: unknown[] } | { ok: false; error: string },
}));

vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
const exploited = vi.hoisted(() => ({ enabled: false, result: { ok: true, value: null } as { ok: boolean; value?: unknown; error?: string } }));
vi.mock("@/lib/threatWatch/publicVulns", async (original) => ({
  ...(await original<typeof import("@/lib/threatWatch/publicVulns")>()),
  autoListEnabled: () => Promise.resolve(exploited.enabled),
  listVulns: () => Promise.resolve(exploited.result),
}));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({
  publicAdvisoriesEnabled: () => Promise.resolve(state.enabled),
  listPublicAdvisories: () => Promise.resolve(state.result),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: vi.fn() }),
  notFound: () => {
    throw new Error("NEXT_NOT_FOUND");
  },
}));

import ThreatAdvisoriesPage, { metadata } from "./page";

const advisory = (slug: string, over: Partial<PublicAdvisory> = {}): PublicAdvisory => ({
  slug,
  name: slug.toUpperCase(),
  severity: "high",
  summary: `${slug} summary first. Then more.`,
  affectedText: "",
  fixText: "",
  mitigationText: null,
  disclosedAt: null,
  publishedAt: "2026-12-10T00:00:00Z",
  versionPublishedAt: "2026-12-12T00:00:00Z",
  version: 1,
  cves: [],
  guidance: { fix: [], afterPatch: [] },
  sources: [],
  checks: [],
  status: "published",
  retiredAt: null,
  ...over,
});

const vuln = (cveId: string, over: Record<string, unknown> = {}) => ({ cveId, vendor: "Mitel", product: "Mitel MiCollab", name: "Mitel MiCollab SQL Injection Vulnerability", kind: "sql-injection", date: "2026-12-18", exploited: true, ransomware: false, score: null, cwes: [], epss: null, sources: ["cisa"], description: "CISA words.", vendorLinks: ["https://www.mitel.com/advisory"], vendorFacts: [], ...over });

beforeEach(() => {
  exploited.enabled = false;
  state.enabled = true;
  state.result = {
    ok: true,
    value: [
      advisory("nemesiis", { cves: [{ cveId: "CVE-2026-1", kevDateAdded: "2026-12-09", kevRansomware: null, epss: null, epssPercentile: null, publicExploit: "unknown", publicExploitSeenAt: null, intelRefreshedAt: null }] }),
      advisory("iis2bleed"),
      advisory("old-one", { status: "retired", retiredAt: "2026-12-01T00:00:00Z" }),
    ],
  };
});

describe("/threats", () => {
  it("lists published advisories, then retired ones under their own heading", async () => {
    const { container } = render(await ThreatAdvisoriesPage({}));
    const links = [...container.querySelectorAll('a[href^="/threats/"]:not([href$=".xml"])')].map((a) => a.getAttribute("href"));
    expect(links).toEqual(["/threats/nemesiis", "/threats/iis2bleed", "/threats/old-one"]);
    expect(screen.getByRole("heading", { name: "No longer tracked" })).toBeInTheDocument();
    expect(container.textContent).toContain("nemesiis summary first.");
    expect(container.textContent).not.toContain("Then more.");
    expect(container.textContent).toContain("Known exploited");
    expect(screen.getByRole("link", { name: /RSS/ })).toHaveAttribute("href", "/threats/feed.xml");
    expect(screen.getByText(/^\/feed subscribe https:\/\/.+\/threats\/feed\.xml$/)).toBeInTheDocument();
    expect(container.textContent).toContain("Serious software vulnerabilities, including the ones attackers are using now, with what to do about each.");
    expect(screen.queryByRole("heading", { name: "Latest vulnerabilities" })).toBeNull();
  });

  it("has no retired heading when nothing is retired", async () => {
    state.result = { ok: true, value: [advisory("only")] };
    render(await ThreatAdvisoriesPage({}));
    expect(screen.queryByRole("heading", { name: "No longer tracked" })).toBeNull();
  });

  it("is not found when switched off, and errors on a failed read", async () => {
    state.enabled = false;
    await expect(ThreatAdvisoriesPage({})).rejects.toThrow("NEXT_NOT_FOUND");
    state.enabled = true;
    state.result = { ok: false, error: "boom" };
    await expect(ThreatAdvisoriesPage({})).rejects.toThrow(/advisories/i);
  });

  it("has its own title and canonical URL", () => {
    expect(metadata.title).toBe("Threat advisories | Hebrides Cyber");
    expect(metadata.alternates?.canonical).toBe("https://www.hebridescyber.co.uk/threats");
  });
});

describe("the automatic list", () => {
  const show = async (value: Record<string, unknown>, params: Record<string, string | string[]> = {}) => {
    exploited.enabled = true;
    exploited.result = { ok: true, value: { vulns: [], lastCheckedAt: new Date().toISOString(), lastCheckFailed: false, ...value } };
    return render(await ThreatAdvisoriesPage({ searchParams: Promise.resolve(params) }));
  };

  it("comes before our advisories, and links to our own page for a CVE we've covered", async () => {
    const { container } = await show({ vulns: [vuln("CVE-2026-10002"), vuln("CVE-2026-1", { product: "Microsoft Windows", date: "2026-12-16" })] });
    expect(screen.getAllByRole("heading").map((h) => h.textContent)).toEqual(["Threat advisories", "Latest vulnerabilities", "18 Dec 2026", "16 Dec 2026", "Our advisories", "No longer tracked"]);
    expect(container.textContent).toContain("Added automatically from CISA's list");
    expect(container.textContent).toMatch(/Last checked \d+ \w+ \d{4}/);
    expect(screen.getByRole("link", { name: "CVE-2026-10002" })).toHaveAttribute("href", "/threats/cve-2026-10002");
    expect(screen.getByRole("link", { name: "CVE-2026-1" })).toHaveAttribute("href", "/threats/nemesiis");
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("arrives already filtered from a shared address", async () => {
    await show({ vulns: [vuln("CVE-2026-10002"), vuln("CVE-2026-10003", { vendor: "Drupal", product: "Drupal Core" })] }, { q: ["drupal", "x"] });
    expect(screen.getByRole("link", { name: "CVE-2026-10003" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "CVE-2026-10002" })).toBeNull();
  });

  it("says when the last check failed", async () => {
    await show({ lastCheckFailed: true });
    expect(screen.getByRole("note")).toHaveTextContent("the newest entries may be missing");
  });

  it("stays hidden until the first check, and keeps our advisories when the list can't be read", async () => {
    await show({ lastCheckedAt: null });
    expect(screen.queryByRole("heading", { name: "Latest vulnerabilities" })).toBeNull();
    exploited.result = { ok: false, error: "down" };
    render(await ThreatAdvisoriesPage({}));
    expect(screen.getByRole("note")).toHaveTextContent("couldn't load");
    expect(screen.getAllByRole("link", { name: "NEMESIIS" }).length).toBeGreaterThan(0);
  });
});
