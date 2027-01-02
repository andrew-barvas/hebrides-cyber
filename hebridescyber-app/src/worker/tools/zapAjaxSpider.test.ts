import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { runZapAjaxSpider } from "./zapAjaxSpider";

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.ZAP_API_URL;
  delete process.env.ZAP_API_KEY;
});

describe("runZapAjaxSpider", () => {
  it("returns not_configured when ZAP_API_URL is not set", async () => {
    delete process.env.ZAP_API_URL;
    const result = await runZapAjaxSpider("https://example.com");
    expect(result).toEqual({ status: "not_configured" });
  });

  it("starts the crawl with only the address, which is what keeps ZAP on that host", async () => {
    process.env.ZAP_API_URL = "http://localhost:8090";
    process.env.ZAP_API_KEY = "testkey";
    // ZAP answers 500 to inScope unless a scope was set first, and we set none.
    fetchMock.mockImplementation(async (url: string, init?: { body?: string }) => {
      if (url.includes("/action/scan/")) {
        const asked = new URLSearchParams(init?.body);
        return asked.get("inScope") === "true" ? { ok: false, status: 500 } : { ok: true, json: async () => ({ Result: "OK" }) };
      }
      return { ok: true, json: async () => (url.includes("/view/status/") ? { status: "stopped" } : { fullResults: { inScope: [], outOfScope: [], errors: [] } }) };
    });

    expect(await runZapAjaxSpider("https://example.com")).toEqual({ status: "completed", urls: [] });
    const sent = new URLSearchParams(fetchMock.mock.calls[0][1].body);
    expect(Object.fromEntries(sent)).toEqual({ url: "https://example.com", apikey: "testkey" });
  });

  it("reports an error, not an empty crawl, when ZAP's results can't be read", async () => {
    process.env.ZAP_API_URL = "http://localhost:8090";
    fetchMock.mockImplementation(async (url: string) => ({ ok: true, json: async () => (url.includes("/view/status/") ? { status: "stopped" } : { Result: "OK" }) }));
    expect((await runZapAjaxSpider("https://example.com")).status).toBe("error");
  });

  it("completes a scan and returns the site's own addresses, once each", async () => {
    process.env.ZAP_API_URL = "http://localhost:8090";
    process.env.ZAP_API_KEY = "testkey";

    fetchMock
      // scan action
      .mockResolvedValueOnce({
        ok: true,
        json: () => Promise.resolve({ scan: "1" }),
      })
      // status poll — stopped
      .mockResolvedValueOnce({
        ok: true,
        json: () => Promise.resolve({ status: "stopped" }),
      })
      // results
      .mockResolvedValueOnce({
        ok: true,
        json: () =>
          Promise.resolve({
            // As ZAP 2.17.1 sends it. Scripts from other hosts count as in scope there.
            fullResults: {
              inScope: [
                { statusReason: "OK", method: "GET", messageId: "1", url: "https://example.com/app", statusCode: "200" },
                { statusReason: "OK", method: "GET", messageId: "3", url: "https://cdn.example.net/lib.js", statusCode: "200" },
                { statusReason: "OK", method: "GET", messageId: "6", url: "https://example.com/api/data", statusCode: "200" },
                { statusReason: "OK", method: "GET", messageId: "9", url: "https://example.com/app", statusCode: "200" },
              ],
              outOfScope: [{ statusReason: "Forbidden", method: "GET", messageId: "4", url: "https://other.example.net/", statusCode: "403" }],
              errors: [],
            },
          }),
      });

    const result = await runZapAjaxSpider("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.urls).toEqual(["https://example.com/app", "https://example.com/api/data"]);
  });

  it("keeps at most 500 addresses", async () => {
    process.env.ZAP_API_URL = "http://localhost:8090";
    const inScope = Array.from({ length: 600 }, (_, i) => ({ url: `https://example.com/p/${i}` }));
    fetchMock.mockImplementation(async (url: string) => ({ ok: true, json: async () => (url.includes("/view/status/") ? { status: "stopped" } : { fullResults: { inScope } }) }));
    expect(await runZapAjaxSpider("https://example.com")).toMatchObject({ status: "completed", urls: { length: 500 } });
  });

  it("polls until status is stopped", async () => {
    vi.useFakeTimers();
    process.env.ZAP_API_URL = "http://localhost:8090";

    fetchMock
      .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ scan: "1" }) })
      .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ status: "running" }) })
      .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ status: "stopped" }) })
      .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ fullResults: { inScope: [], outOfScope: [], errors: [] } }) });

    const resultPromise = runZapAjaxSpider("https://example.com");

    // Advance past the poll interval
    await vi.advanceTimersByTimeAsync(10_000);
    await vi.advanceTimersByTimeAsync(10_000);

    const result = await resultPromise;
    expect(result.status).toBe("completed");
    expect(fetchMock).toHaveBeenCalledTimes(4);
    vi.useRealTimers();
  });

  it("returns error when ZAP API fails", async () => {
    process.env.ZAP_API_URL = "http://localhost:8090";

    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 500,
      json: () => Promise.resolve({}),
    });

    const result = await runZapAjaxSpider("https://example.com");
    expect(result.status).toBe("error");
    if (result.status !== "error") return;
    expect(result.note).toContain("ZAP AJAX Spider failed");
  });
});
