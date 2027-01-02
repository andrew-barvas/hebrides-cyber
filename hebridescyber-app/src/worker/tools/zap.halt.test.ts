// @vitest-environment node
// ZAP scans from its own long-running service, so killing processes can't stop it.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { HaltController, runWithHalt } from "../../lib/toolHalt";
import { runZap } from "./zap";
import { runZapAjaxSpider } from "./zapAjaxSpider";

const TARGET = "https://shop.example.com";
let calls: string[] = [];
let progress: Record<string, string>;

beforeEach(() => {
  calls = [];
  progress = { spider: "100", ascan: "40", ajax: "running" };
  vi.stubEnv("ZAP_API_URL", "http://zap.test");
  vi.stubEnv("ZAP_API_KEY", "k");
  vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
    const path = new URL(url).pathname;
    calls.push(`${path}${init?.body ? ` ${new URLSearchParams(init.body).get("scanId") ?? ""}` : ""}`.trim());
    const kind = path.includes("/ajaxSpider/") ? "ajax" : path.includes("/ascan/") ? "ascan" : "spider";
    const body = path.includes("/view/status/") ? { status: progress[kind] } : path.includes("/action/scan/") ? { scan: kind === "ascan" ? "7" : "3" } : { Result: "OK", alerts: [], fullResults: { inScope: [], outOfScope: [], errors: [] } };
    return { ok: true, json: async () => body };
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const stops = () => calls.filter((c) => c.includes("/action/stop/"));

describe("stopping ZAP", () => {
  it("tells ZAP to stop the active scan the moment the run is stopped", async () => {
    vi.useFakeTimers();
    const controller = new HaltController();
    const run = runWithHalt(controller, () => runZap(TARGET));
    await vi.waitFor(() => expect(calls).toContain("/JSON/ascan/view/status/"));
    expect(stops()).toEqual([]);
    controller.halt("customer pressed stop");
    await controller.settled();
    expect(stops()).toEqual(["/JSON/ascan/action/stop/ 7"]);
    await vi.advanceTimersByTimeAsync(6_000);
    expect((await run).status).toBe("error");
  });

  it("never starts the active scan if the run is stopped during the spider", async () => {
    vi.useFakeTimers();
    progress.spider = "10";
    const controller = new HaltController();
    const run = runWithHalt(controller, () => runZap(TARGET));
    await vi.waitFor(() => expect(calls).toContain("/JSON/spider/view/status/"));
    controller.halt("window closed");
    progress.spider = "100";
    await vi.advanceTimersByTimeAsync(6_000);
    expect((await run).status).toBe("error");
    expect(stops()).toEqual(["/JSON/spider/action/stop/ 3"]);
    expect(calls).not.toContain("/JSON/ascan/action/scan/");
  });

  it("stops a scan that ran out of time, in an ordinary scan too", async () => {
    vi.useFakeTimers();
    const run = runZap(TARGET);
    await vi.advanceTimersByTimeAsync(310_000);
    expect(await run).toMatchObject({ status: "error", note: expect.stringContaining("timed out") });
    expect(stops()).toEqual(["/JSON/ascan/action/stop/ 7"]);
  });

  it("doesn't stop scans that finished", async () => {
    progress.ascan = "100";
    expect((await runZap(TARGET)).status).toBe("completed");
    expect(stops()).toEqual([]);
  });

  it("stops the browser-driven spider too, on a halt and on a timeout", async () => {
    vi.useFakeTimers();
    const controller = new HaltController();
    const run = runWithHalt(controller, () => runZapAjaxSpider(TARGET));
    await vi.waitFor(() => expect(calls).toContain("/JSON/ajaxSpider/view/status/"));
    controller.halt("stop");
    await controller.settled();
    expect(stops()).toEqual(["/JSON/ajaxSpider/action/stop/"]);
    await vi.advanceTimersByTimeAsync(11_000);
    expect((await run).status).toBe("error");

    calls = [];
    const slow = runZapAjaxSpider(TARGET);
    await vi.advanceTimersByTimeAsync(310_000);
    await slow;
    expect(stops()).toEqual(["/JSON/ajaxSpider/action/stop/"]);
  });
});
