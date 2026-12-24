import { describe, expect, it } from "vitest";
import { publicFindingTitle, scrubBlogBody } from "./blogSafety";

describe("publicFindingTitle", () => {
  it("keeps ordinary finding titles as they are", () => {
    for (const t of ["DNSSEC not detected", "MTA-STS not configured", "DMARC policy is 'none' — no enforcement", "TLS 1.0 still enabled", "jQuery 3.4.1 is out of date"]) {
      expect(publicFindingTitle(t)).toBe(t);
    }
  });

  it("drops titles that name a site, address, email or IP", () => {
    expect(publicFindingTitle("Subdomain: www.example-church.org")).toBeNull();
    expect(publicFindingTitle("Mixed content on https://shop.example.com")).toBeNull();
    expect(publicFindingTitle("Exposed admin panel at admin.example.co.uk")).toBeNull();
    expect(publicFindingTitle("Contact address info@example.com published")).toBeNull();
    expect(publicFindingTitle("Open port on 203.0.113.7")).toBeNull();
  });

  it("drops findings about one site by their nature, even without a domain in them", () => {
    expect(publicFindingTitle("Subdomain discovered")).toBeNull();
  });

  it("drops scanner noise and takes tool names off the rest", () => {
    expect(publicFindingTitle("[ZAP] User Agent Fuzzer")).toBeNull();
    expect(publicFindingTitle("[ZAP] Missing Anti-clickjacking Header")).toBe("Missing Anti-clickjacking Header");
    expect(publicFindingTitle("[ZAP] ")).toBeNull();
  });

  it("keeps file names and technology names that only look like hostnames", () => {
    expect(publicFindingTitle("robots.txt lists private paths")).toBe("robots.txt lists private paths");
    expect(publicFindingTitle("wp-config.php backup readable")).toBe("wp-config.php backup readable");
    expect(publicFindingTitle("Outdated Node.js runtime")).toBe("Outdated Node.js runtime");
    expect(publicFindingTitle("security.txt missing")).toBe("security.txt missing");
  });
});

const post = (issues: string, footer = true) =>
  [
    "A roundup of what's actually happened in security over the last couple of days.",
    "",
    "## Known exploited vulnerabilities to know about",
    "",
    "- Something added to KEV. *Per [CISA's catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).*",
    "",
    "## How our own customers' sites are doing",
    "",
    "We ran **9** Security Score scans across our customers in the past 7 days.",
    "",
    issues,
    "",
    "If any of the above sounds familiar, the fix is usually quick.",
    "",
    "*This brief is generated daily from CISA's KEV",
    "catalog, NIST's NVD, a small set of established security news feeds, and",
    footer
      ? "Hebrides Cyber's own (anonymised) scan data. Set\nAZURE_OPENAI_ENDPOINT/KEY/DEPLOYMENT for a narrative AI write-up instead of\nthis templated summary — see src/lib/newsletter.ts.*"
      : "Hebrides Cyber's own (anonymised) scan data.*",
  ].join("\n");

describe("publicFindingTitle and scanner codes", () => {
  it("drops a raw scanner code, which means nothing to a reader", () => {
    expect(publicFindingTitle("cert_trust_wildcard")).toBeNull();
    expect(publicFindingTitle("[testssl] FS_TLS12_sig_algs")).toBeNull();
    expect(publicFindingTitle("DNSSEC not detected")).toBe("DNSSEC not detected");
  });
});

describe("scrubBlogBody", () => {
  it("removes per-site and noise lines, takes tool names off, and removes the developer note", () => {
    const issues = [
      "Most common issues:",
      "",
      "1. [ZAP] User Agent Fuzzer (seen 180x)",
      "1. DNSSEC not detected (seen 9x)",
      "1. [ZAP] Missing Anti-clickjacking Header (seen 6x)",
      "1. Subdomain: www.example-church.org (seen 5x)",
    ].join("\n");
    const result = scrubBlogBody(post(issues));

    expect(result.removedLines).toBe(2);
    expect(result.renamedLines).toBe(1);
    expect(result.removedDevNote).toBe(true);
    expect(result.body).not.toContain("example-church");
    expect(result.body).not.toContain("[ZAP]");
    expect(result.body).not.toContain("AZURE_OPENAI");
    expect(result.body).toContain("1. DNSSEC not detected (seen 9x)\n1. Missing Anti-clickjacking Header (seen 6x)");
    expect(result.body).toContain("Hebrides Cyber's own (anonymised) scan data.*");
    // The KEV source link (an address on purpose) is untouched.
    expect(result.body).toContain("https://www.cisa.gov/known-exploited-vulnerabilities-catalog");
  });

  it("replaces the list with the 'nothing stood out' sentence when nothing survives", () => {
    const result = scrubBlogBody(post("Most common issues:\n\n1. [ZAP] User Agent Fuzzer (seen 180x)\n1. Subdomain: a.example.org (seen 5x)", false));
    expect(result.body).not.toContain("Most common issues:");
    expect(result.body).toContain("Nothing stood out — most sites checked out clean.");
  });

  it("removes the developer note in the first newsletters' wording, wrapped after \"see\"", () => {
    const body = "*This newsletter is generated automatically from real (anonymised)\nHebrides Cyber scan data. Set AZURE_OPENAI_ENDPOINT/KEY/DEPLOYMENT for a\nnarrative AI write-up instead of this templated summary — see\nsrc/lib/newsletter.ts.*";
    const result = scrubBlogBody(body);
    expect(result.removedDevNote).toBe(true);
    expect(result.body).toBe("*This newsletter is generated automatically from real (anonymised)\nHebrides Cyber scan data.*");
  });

  it("leaves a clean post exactly as it is, and keeps Windows line endings", () => {
    const clean = post("Most common issues:\n\n1. DNSSEC not detected (seen 9x)", false);
    expect(scrubBlogBody(clean)).toEqual({ body: clean, removedLines: 0, renamedLines: 0, removedDevNote: false });
    const crlf = post("Most common issues:\n\n1. [ZAP] Missing Anti-clickjacking Header (seen 6x)", false).replace(/\n/g, "\r\n");
    const result = scrubBlogBody(crlf);
    expect(result.body).toContain("1. Missing Anti-clickjacking Header (seen 6x)\r\n");
    expect(result.body.replace(/\r\n/g, "")).not.toContain("\n");
  });
});
