import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";

const state = vi.hoisted(() => ({
  enabled: true,
  result: { ok: true, value: null } as { ok: true; value: unknown } | { ok: false; error: string },
}));

vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({
  publicAdvisoriesEnabled: () => Promise.resolve(state.enabled),
  loadPublicAdvisory: () => Promise.resolve(state.result),
}));
vi.mock("next/navigation", () => ({
  notFound: () => {
    throw new Error("NEXT_NOT_FOUND");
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
