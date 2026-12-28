import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";

const state = vi.hoisted(() => ({
  enabled: true,
  result: { ok: true, value: null } as { ok: true; value: unknown } | { ok: false; error: string },
  list: { ok: true, value: [] } as { ok: boolean; value?: unknown; error?: string },
}));

vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
const exploited = vi.hoisted(() => ({ enabled: false, result: { ok: true, value: null } as { ok: boolean; value?: unknown; error?: string } }));
vi.mock("@/lib/threatWatch/publicVulns", async (original) => ({
  ...(await original<typeof import("@/lib/threatWatch/publicVulns")>()),
  autoListEnabled: () => Promise.resolve(exploited.enabled),
  loadVuln: () => Promise.resolve(exploited.result),
}));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({
  listPublicAdvisories: () => Promise.resolve(state.list),
  publicAdvisoriesEnabled: () => Promise.resolve(state.enabled),
  loadPublicAdvisory: () => Promise.resolve(state.result),
}));
vi.mock("next/navigation", () => ({
  notFound: () => {
    throw new Error("NEXT_NOT_FOUND");
  },
  redirect: (to: string) => {
    throw new Error(`REDIRECT ${to}`);
  },
}));
vi.mock("next/headers", () => ({ headers: () => Promise.resolve(new Map([["x-nonce", "test-nonce"]])) }));
vi.mock("@/lib/auth", () => ({ getSession: () => Promise.resolve(null) }));

import ThreatAdvisoryPage, { generateMetadata } from "./page";

const advisory = (over: Partial<PublicAdvisory> = {}): PublicAdvisory => ({
  slug: "nemesiis",
  name: "NemesIIS",
  severity: "critical",
  summary: "Remote code execution in Microsoft IIS. Attackers are using it.",
  affectedText: "Windows servers running IIS 10.",
  fixText: "Install the December update.",
  mitigationText: "Block the vulnerable handler.",
  disclosedAt: "2026-12-09",
  publishedAt: "2026-12-10T00:00:00Z",
  versionPublishedAt: "2026-12-14T00:00:00Z",
  version: 2,
  cves: [
    { cveId: "CVE-2026-142748", kevDateAdded: "2026-12-09", kevRansomware: true, epss: 0.99, epssPercentile: 0.99987, publicExploit: "yes", publicExploitSeenAt: "2026-12-14T06:00:00Z", intelRefreshedAt: "2026-12-14T06:00:00Z" },
  ],
  guidance: {
    fix: [{ text: "Apply KB5050000.", linkUrl: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748" }],
    afterPatch: [{ text: "Check for new local admin accounts.", linkUrl: null }],
  },
  sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/x", title: "Microsoft Security Update Guide", retrievedAt: "2026-12-10" } as never],
  checks: ["web_host"],
  status: "published",
  retiredAt: null,
  ...over,
});

const page = async (slug = "nemesiis") => render(await ThreatAdvisoryPage({ params: Promise.resolve({ slug }) }));

beforeEach(() => {
  state.enabled = true;
  state.result = { ok: true, value: advisory() };
});

describe("/threats/[slug]", () => {
  it("lists what changed and when, and leaves the section out when there's no log", async () => {
    state.result = { ok: true, value: advisory({ changeLog: [{ date: "2026-12-14", changes: ["Updated how to fix it."] }, { date: "2026-12-10", changes: ["First published."] }] }) };
    const { unmount } = await page();
    expect(screen.getByRole("heading", { name: "What's changed" })).toBeInTheDocument();
    expect(screen.getByText("Updated how to fix it.")).toBeInTheDocument();
    expect(screen.getByText("14 Dec 2026", { selector: "time" })).toHaveAttribute("datetime", "2026-12-14");
    unmount();
    state.result = { ok: true, value: advisory({ changeLog: null }) };
    await page();
    expect(screen.queryByRole("heading", { name: "What's changed" })).toBeNull();
  });

  it("shows the sections in order, the KEV and ransomware markers, and the update date", async () => {
    const { container } = await page();
    const headings = [...container.querySelectorAll("h2")].map((h) => h.textContent);
    expect(headings.slice(0, 7)).toEqual(["What's happening", "Who's affected", "How to fix it", "If you can't patch yet", "After patching", "Likelihood", "Sources"]);
    expect(screen.getByRole("heading", { level: 1, name: "NemesIIS" })).toBeInTheDocument();
    expect(container.textContent).toContain("Known exploited (CISA, 9 Dec 2026)");
    expect(container.textContent).toContain("Used in ransomware");
    expect(container.textContent).toContain("Updated 14 Dec 2026");
    expect(container.textContent).toContain("Exploitation in the next 30 days: high (top 1% of CVEs)");
    expect(container.textContent).toContain("Public exploit code seen: yes");
    expect(screen.getByRole("link", { name: "CVE-2026-142748" })).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2026-142748");
    expect(screen.getByRole("link", { name: "Microsoft Security Update Guide" })).toHaveAttribute("rel", "noopener noreferrer nofollow");
  });

  it("leaves out sections with nothing in them, and the update date when there is only one version", async () => {
    state.result = {
      ok: true,
      value: advisory({ mitigationText: null, cves: [], guidance: { fix: [], afterPatch: [] }, sources: [], versionPublishedAt: "2026-12-10T00:00:00Z" }),
    };
    const { container } = await page();
    const headings = [...container.querySelectorAll("h2")].map((h) => h.textContent);
    for (const gone of ["If you can't patch yet", "After patching", "Likelihood", "Sources"]) expect(headings).not.toContain(gone);
    expect(headings).toContain("How to fix it");
    expect(container.textContent).not.toContain("Updated");
    expect(container.textContent).not.toContain("Known exploited");
  });

  it("shows the retired banner", async () => {
    state.result = { ok: true, value: advisory({ status: "retired", retiredAt: "2026-12-20T10:00:00Z" }) };
    const { container } = await page();
    expect(container.textContent).toContain("No longer tracked since 20 Dec 2026. This advice may be out of date.");
  });

  it("renders curator text as text, never as HTML", async () => {
    state.result = { ok: true, value: advisory({ summary: "<b>x</b> & *y*" }) };
    const { container } = await page();
    expect(container.querySelector("b")).toBeNull();
    expect(container.textContent).toContain("<b>x</b> & *y*");
  });

  it("is not found when switched off or when there is no such advisory, and errors on a failed read", async () => {
    state.enabled = false;
    await expect(page()).rejects.toThrow("NEXT_NOT_FOUND");
    state.enabled = true;
    state.result = { ok: true, value: null };
    await expect(page()).rejects.toThrow("NEXT_NOT_FOUND");
    state.result = { ok: false, error: "boom" };
    await expect(page()).rejects.toThrow(/advisory/i);
    await expect(page()).rejects.not.toThrow("NEXT_NOT_FOUND");
  });

  it("carries Article JSON-LD with the request's nonce", async () => {
    const { container } = await page();
    const script = container.querySelector('script[type="application/ld+json"]');
    expect(script).not.toBeNull();
    expect(script?.getAttribute("nonce")).toBe("test-nonce");
    const data = JSON.parse(script?.textContent ?? "{}");
    expect(data).toMatchObject({ "@type": "Article", headline: "NemesIIS", datePublished: "2026-12-10T00:00:00Z", dateModified: "2026-12-14T00:00:00Z" });
  });

  it("builds the title, description and canonical URL", async () => {
    const meta = await generateMetadata({ params: Promise.resolve({ slug: "nemesiis" }) });
    expect(meta.title).toBe("NemesIIS: what it is and how to fix it | Hebrides Cyber");
    expect(meta.description).toBe("Remote code execution in Microsoft IIS.");
    expect(meta.alternates?.canonical).toBe("https://www.hebridescyber.co.uk/threats/nemesiis");
  });
});

const vuln = (cveId: string, over: Record<string, unknown> = {}) => ({ cveId, vendor: "Mitel", product: "Mitel MiCollab", name: "Mitel MiCollab SQL Injection Vulnerability", kind: "sql-injection", date: "2026-12-18", exploited: true, ransomware: false, score: null, cwes: [], epss: null, sources: ["cisa"], description: "CISA words.", vendorLinks: ["https://www.mitel.com/advisory"], vendorFacts: [], ...over });

describe("/threats/cve-...", () => {
  beforeEach(() => {
    state.result = { ok: true, value: null };
    state.list = { ok: true, value: [advisory()] };
    exploited.enabled = true;
    exploited.result = { ok: true, value: vuln("CVE-2026-10001") };
  });

  it("shows the entry, labelled automatic, with a summary, a fix and its sources", async () => {
    const { container } = await page("cve-2026-10001");
    expect(screen.getByRole("heading", { level: 1, name: "Mitel MiCollab SQL Injection Vulnerability" })).toBeInTheDocument();
    expect(container.querySelector("blockquote")?.textContent).toBe("CISA words.");
    expect(container.textContent).toContain("Automatic, from CISA");
    expect(container.textContent).toContain("We haven't reviewed it.");
    expect(container.textContent).toContain("It could let an attacker read or change the database behind it.");
    expect(container.textContent).toContain("install the vendor's security update as soon as you can");
    expect(container.textContent).not.toContain("Used in ransomware");
    expect(screen.getByRole("link", { name: "Vendor information (mitel.com)" })).toHaveAttribute("rel", "noopener noreferrer nofollow");
    expect(screen.getByRole("link", { name: /US National Vulnerability Database/ })).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2026-10001");
    const meta = await generateMetadata({ params: Promise.resolve({ slug: "cve-2026-10001" }) });
    expect(meta.title).toBe("Mitel MiCollab: CVE-2026-10001 is being exploited | Hebrides Cyber");
    expect(meta.alternates?.canonical).toBe("https://www.hebridescyber.co.uk/threats/cve-2026-10001");
  });

  it("shows the weakness and likelihood only when a source states them", async () => {
    exploited.result = { ok: true, value: vuln("CVE-2026-10001") };
    const silent = await page("cve-2026-10001");
    expect(silent.container.textContent).not.toMatch(/Type of weakness|Chance that attackers/);
    silent.unmount();
    exploited.result = { ok: true, value: vuln("CVE-2026-10001", { cwes: ["CWE-89"], epss: 0.004 }) };
    const { container } = await page("cve-2026-10001");
    expect(container.textContent).toContain("CWE-89");
    expect(container.textContent).toContain("in the next 30 days: under 1%");
  });

  it("shows a vendor's score, affected versions and updates", async () => {
    const facts = { feed: "msrc", url: "https://msrc.microsoft.com/x", exploited: false, exploitability: "less_likely", remote: true, affected: ["Exchange SE RTM"], affectedTotal: 3, fixes: [{ kb: "5133455", build: "15.2", restart: "yes", products: ["Exchange SE RTM"] }] };
    exploited.result = { ok: true, value: vuln("CVE-2026-10001", { product: "Microsoft Exchange Server", exploited: false, ransomware: true, score: 9.8, sources: ["msrc"], description: null, vendorLinks: [], vendorFacts: [facts] }) };
    const { container } = await page("cve-2026-10001");
    expect(container.querySelector("blockquote")).toBeNull();
    for (const text of ["Severity 9.8", "Used in ransomware", "published 18 Dec 2026", "And 2 more, listed", "KB5133455 (build 15.2): Exchange SE RTM", "You'll need to restart afterwards."]) expect(container.textContent).toContain(text);
    expect(screen.queryByRole("link", { name: /on CISA's list/ })).toBeNull();
    expect(screen.getByRole("link", { name: "Microsoft's advisory" })).toHaveAttribute("href", "https://msrc.microsoft.com/x");
    expect((await generateMetadata({ params: Promise.resolve({ slug: "cve-2026-10001" }) })).title).toBe("Microsoft Exchange Server: CVE-2026-10001 | Hebrides Cyber");
  });

  it("goes to our own advisory for the CVE when there is one", async () => {
    exploited.result = { ok: true, value: vuln("CVE-2026-142748") };
    await expect(page("cve-2026-142748")).rejects.toThrow("REDIRECT /threats/nemesiis");
  });

  it("is not found when off or not listed, and errors on a failed read", async () => {
    exploited.result = { ok: true, value: null };
    await expect(page("cve-2026-10001")).rejects.toThrow("NEXT_NOT_FOUND");
    exploited.result = { ok: false, error: "down" };
    await expect(page("cve-2026-10001")).rejects.toThrow(/vulnerability: down/);
    exploited.enabled = false;
    await expect(page("cve-2026-10001")).rejects.toThrow("NEXT_NOT_FOUND");
  });
});
