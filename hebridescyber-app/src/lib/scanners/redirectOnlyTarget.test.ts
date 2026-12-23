import { describe, expect, it } from "vitest";
import { redirectOnlyFindings } from "./redirectOnlyTarget";

const crawl = (startUrl: string, status = 200) => ({ status: "checked" as const, startUrl, truncated: false, pages: [{ url: startUrl, status, contentType: null, title: null, depth: 0 }] });

describe("redirectOnlyFindings", () => {
  it("names the host to scan instead when www redirects to the bare domain", () => {
    const [f] = redirectOnlyFindings("https://www.x.test/", crawl("https://x.test/"));
    expect(f).toMatchObject({ checkId: "zap.redirect-only-target", severity: "info", detail: expect.stringContaining("on to x.test") });
    expect(f.remediation).toContain("https://x.test");
  });

  it("reports a redirect to another site without guessing where", () => {
    const [f] = redirectOnlyFindings("https://x.test/", crawl("https://x.test/", 302));
    expect(f.detail).toContain("another site");
    expect(f.remediation).not.toContain("https://");
  });

  it("says nothing for a site that answers itself, http to https included, or with no crawl to go on", () => {
    expect(redirectOnlyFindings("http://x.test/", crawl("https://x.test/home"))).toEqual([]);
    expect(redirectOnlyFindings("https://x.test/", { ...crawl("https://x.test/"), pages: [] })).toEqual([]);
    expect(redirectOnlyFindings("https://x.test/", { status: "error", note: "n" })).toEqual([]);
    expect(redirectOnlyFindings("https://x.test/", undefined)).toEqual([]);
  });
});
