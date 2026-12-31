import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// Stub the signed-in crawl so no real browser launches; checkAuthenticated
// only needs its return value threaded through.
const { crawlMock, crawlFindingsMock } = vi.hoisted(() => ({
  crawlMock: vi.fn(),
  crawlFindingsMock: vi.fn(),
}));
vi.mock("./authenticatedCrawl", () => ({
  checkAuthenticatedCrawl: crawlMock,
  refusedUs: () => false,
  openSignedIn: (url: string, headers: Record<string, string>) => fetch(url, { headers }),
  buildAuthenticatedCrawlFindings: crawlFindingsMock,
}));

import {
  checkAuthenticated,
  buildAuthenticatedFindings,
  type AuthenticatedCheckResult,
} from "./authenticatedCheck";
import { buildHeaderAnalysis } from "./headers";

describe("checkAuthenticated", () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    crawlMock.mockReset().mockResolvedValue({ status: "not_applicable", note: "x" });
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("is not_applicable with no credential, and never calls the network", async () => {
    const result = await checkAuthenticated("https://example.com", null);
    expect(result.status).toBe("not_applicable");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("attaches a Cookie header for a cookie credential and returns the header analysis + crawl", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 200, headers: { "x-frame-options": "DENY" } }));
    const result = await checkAuthenticated("https://example.com", { type: "cookie", cookieValue: "session=abc" });
    expect(result.status).toBe("checked");
    const req = fetchMock.mock.calls[0];
    expect((req[1] as RequestInit).headers).toMatchObject({ Cookie: "session=abc" });
    if (result.status !== "checked") return;
    expect(result.crawl).toEqual({ status: "not_applicable", note: "x" });
    expect(result.owasp).toBeDefined();
  });

  it("attaches a Basic Authorization header for a basic credential", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 200 }));
    await checkAuthenticated("https://example.com", { type: "basic", username: "u", password: "p" });
    const headers = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(headers.Authorization).toBe(`Basic ${Buffer.from("u:p").toString("base64")}`);
  });

  it("returns a status:error result (never throws) when the fetch fails", async () => {
    fetchMock.mockRejectedValue(new Error("ECONNREFUSED"));
    const result = await checkAuthenticated("https://example.com", { type: "cookie", cookieValue: "x" });
    expect(result.status).toBe("error");
    if (result.status === "error") expect(result.note).toContain("ECONNREFUSED");
  });
});

describe("buildAuthenticatedFindings", () => {
  beforeEach(() => crawlFindingsMock.mockReset().mockReturnValue([]));

  function checked(headers: Record<string, string>): AuthenticatedCheckResult {
    return { status: "checked", ...buildHeaderAnalysis(new Response(null, { status: 200, headers })) };
  }

  it("returns nothing for a non-checked result", () => {
    expect(buildAuthenticatedFindings({ status: "not_applicable", note: "x" })).toEqual([]);
    expect(buildAuthenticatedFindings({ status: "error", note: "x" })).toEqual([]);
  });

  it("reports missing security headers under the auth-check namespace", () => {
    const findings = buildAuthenticatedFindings(checked({}));
    const missing = findings.find((f) => f.checkId === "auth-check.missing-headers");
    expect(missing).toBeDefined();
    expect(missing!.severity).toBe("medium");
    expect(missing!.detail).toContain("saved authentication credential");
  });

  it("grades an insecure authenticated session cookie as high, distinct from headers.*", () => {
    const findings = buildAuthenticatedFindings(checked({ "set-cookie": "SID=abc123; Path=/" }));
    const cookie = findings.find((f) => f.checkId === "auth-check.session-cookie-insecure:SID");
    expect(cookie).toBeDefined();
    expect(cookie!.severity).toBe("high");
    expect(cookie!.detail).toContain("only observed after authenticating");
  });

  it("flags a CORS wildcard on an authenticated response as critical", () => {
    const findings = buildAuthenticatedFindings(checked({ "access-control-allow-origin": "*" }));
    const cors = findings.find((f) => f.checkId === "auth-check.cors-wildcard");
    expect(cors).toBeDefined();
    expect(cors!.severity).toBe("critical");
  });

  it("flags an absent CSP (grade F) on the authenticated page", () => {
    // No CSP header at all → grade F.
    const findings = buildAuthenticatedFindings(checked({}));
    expect(findings.some((f) => f.checkId === "auth-check.csp-absent" && f.severity === "high")).toBe(true);
  });

  it("appends the signed-in crawl's findings", () => {
    crawlFindingsMock.mockReturnValue([{ checkId: "crawl.auth.header-gap:x", severity: "medium", title: "t", detail: "d" }]);
    const findings = buildAuthenticatedFindings(checked({ "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'" }));
    expect(findings.some((f) => f.checkId === "crawl.auth.header-gap:x")).toBe(true);
  });
});
