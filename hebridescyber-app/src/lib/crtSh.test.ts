// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { QUICK, readCertificates, SCAN, SWEEP } from "./crtSh";

const CERTS = [{ name_value: "api.example.com", not_before: "2026-12-01T00:00:00" }];
const good = () => new Response(JSON.stringify(CERTS), { status: 200 });
const FAST = { timeoutMs: 40, waitsMs: [1, 1, 1] };

/** Answers each call with the next step; a step that never answers is one that crt.sh leaves hanging. */
function answers(...steps: Array<() => Response | "hang">) {
  let i = 0;
  const mock = vi.fn((_url: string, init: { signal: AbortSignal }) => {
    const answer = steps[Math.min(i++, steps.length - 1)]();
    if (answer !== "hang") return Promise.resolve(answer);
    return new Promise<Response>((_, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason)));
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
const status = (code: number) => () => new Response("<html></html>", { status: code });

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("readCertificates", () => {
  it("asks for every hostname under the domain", async () => {
    const mock = answers(good);
    expect(await readCertificates("example.com", FAST)).toEqual({ ok: true, certificates: CERTS });
    expect(mock.mock.calls.map(([u]) => u)).toEqual(["https://crt.sh/?q=%25.example.com&output=json"]);
  });

  it.each([
    ["a server error", status(502)],
    ["a reply too slow to wait for", () => "hang" as const],
    ["a false not-found", status(404)],
    ["being told to slow down", status(429)],
    ["an error page sent as a 200", status(200)],
    ["a 200 that isn't a list", () => new Response("{}", { status: 200 })],
  ])("tries again after %s", async (_name, bad) => {
    const mock = answers(bad, good);
    expect(await readCertificates("example.com", FAST)).toEqual({ ok: true, certificates: CERTS });
    expect(mock).toHaveBeenCalledTimes(2);
  });

  it("gives up after its last try and says what went wrong each time", async () => {
    const mock = answers(status(502), () => "hang", status(404), status(200));
    expect(await readCertificates("example.com", FAST)).toEqual({ ok: false, reason: "HTTP 502, no answer in time, HTTP 404, not a certificate list" });
    expect(mock).toHaveBeenCalledTimes(4);
  });

  it("doesn't repeat a request crt.sh refuses", async () => {
    const mock = answers(status(400));
    expect(await readCertificates("example.com", FAST)).toEqual({ ok: false, reason: "HTTP 400" });
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it("never quotes the domain in the reason", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("fetch failed for example.com")));
    expect(await readCertificates("example.com", FAST)).toEqual({ ok: false, reason: Array(4).fill("connection failed").join(", ") });
  });

  it("keeps the longest wait in bounds", () => {
    const worst = (p: typeof QUICK) => p.timeoutMs * (p.waitsMs.length + 1) + p.waitsMs.reduce((a, b) => a + b, 0);
    expect(worst(QUICK)).toBeLessThan(30_000);
    expect(worst(SCAN)).toBeLessThan(90_000);
    expect(worst(SWEEP)).toBeLessThan(240_000);
  });
});
