import { afterEach, describe, expect, it, vi } from "vitest";
import { gatherWafEvidence } from "./wafEvidence";

type Reply = { status: number; headers?: Record<string, string> };
/** Replies, in order, to the plain, harmless and attack requests. */
function site(...replies: Reply[]) {
  const fetchMock = vi.fn<(url: URL, init: RequestInit) => Promise<Response>>(async () => {
    const { status, headers } = replies[fetchMock.mock.calls.length - 1];
    return new Response(null, { status, headers });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const OK: Reply = { status: 200 };
const URL_ = "https://www.example.com/#top";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("gatherWafEvidence", () => {
  it("confirms a WAF that refuses only the attack", async () => {
    site(OK, OK, { status: 403 });
    expect(await gatherWafEvidence(URL_)).toMatchObject({ status: "confirmed", name: null, evidence: expect.stringContaining("HTTP 403") });
  });

  it.each([
    ["Cloudflare", { "cf-ray": "abc" }],
    ["Imperva Incapsula", { "set-cookie": "visid_incap_123=x" }],
    ["ModSecurity", { server: "Apache mod_security/2.9" }],
  ])("confirms %s from its own header, even when it refuses ordinary requests", async (name, headers) => {
    site({ status: 403, headers }, OK, OK);
    expect(await gatherWafEvidence(URL_)).toMatchObject({ status: "confirmed", name });
  });

  it("refutes a WAF when the attack is served, or redirected like everything else", async () => {
    site(OK, OK, OK);
    expect((await gatherWafEvidence(URL_)).status).toBe("refuted");
    const redirect = { status: 301, headers: { location: "https://example.com/" } };
    const fetchMock = site(redirect, redirect, redirect);
    expect((await gatherWafEvidence(URL_)).status).toBe("refuted");
    for (const [url, init] of fetchMock.mock.calls) {
      expect(url.hostname).toBe("www.example.com");
      expect(init.redirect).toBe("manual");
    }
  });

  it.each([404, 429, 500])("doesn't take HTTP %i for a block", async (status) => {
    site(OK, OK, { status });
    expect((await gatherWafEvidence(URL_)).status).toBe("refuted");
  });

  it("doesn't know when ordinary requests are refused too, or a request fails", async () => {
    site({ status: 403 }, OK, { status: 403 });
    expect((await gatherWafEvidence(URL_)).status).toBe("unknown");
    site(OK, { status: 403 }, { status: 403 });
    expect((await gatherWafEvidence(URL_)).status).toBe("unknown");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("reset")));
    expect(await gatherWafEvidence(URL_)).toEqual({ status: "unknown", note: expect.stringContaining("reset") });
  });
});
