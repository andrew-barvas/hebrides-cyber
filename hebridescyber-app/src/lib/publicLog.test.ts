import { afterEach, describe, expect, it, vi } from "vitest";
import { filterConsole, forPublicLog } from "./publicLog";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("forPublicLog", () => {
  it.each([
    ["fetch failed for https://www.shop.example/basket?id=1", "fetch failed for [url]"],
    ["wss://shop.example/live closed", "[url] closed"],
    ["owner@shop.example bounced", "[email] bounced"],
    ["getaddrinfo ENOTFOUND api.shop.co.uk", "getaddrinfo ENOTFOUND [host]"],
    ["load failed for shop.example:8443: timeout", "load failed for [host]:8443: timeout"],
    ["no answer from xn--caf-dma.example or caf\u00e9.example", "no answer from [host] or [host]"],
    ["connect ECONNREFUSED 203.0.113.7:443", "connect ECONNREFUSED [ip]:443"],
    ["connect ECONNREFUSED 2001:db8::7", "connect ECONNREFUSED [ip]"],
  ])("hides the address in %j", (raw, shown) => {
    expect(forPublicLog(raw)).toBe(shown);
  });

  it.each([
    "[scan 0b9f1c1e-5d0e-4a53-9a43-1f0d5a7e2b11] completed \u2014 score 87.5",
    "it will be tried again at 2026-12-23T03:00:00.000Z",
    "at runOne (src/scripts/run-queued-scan-jobs.ts:327:11)",
    "scheduled-scans.yml dispatch failed (502)",
    "tool nuclei 3.4.10 timed out",
    "crt.sh could not be read (HTTP 502)",
  ])("leaves %j readable", (raw) => {
    expect(forPublicLog(raw)).toBe(raw);
  });

  it("says so when there is no message", () => {
    expect(forPublicLog(undefined)).toBe("unknown error");
  });
});

describe("filterConsole", () => {
  it("filters every console method, and errors and objects as well as text", () => {
    const lines: string[] = [];
    const target = Object.fromEntries(["log", "info", "warn", "error", "debug"].map((m) => [m, (...a: unknown[]) => void lines.push(a.join(" "))])) as unknown as Console;
    filterConsole(target);

    target.log("claimed %s", "https://shop.example/");
    target.info("shop.example");
    target.warn("failed:", new Error("owner@shop.example refused"));
    target.error({ host: "shop.example" });
    target.debug(["203.0.113.7"]);

    expect(lines).toHaveLength(5);
    expect(lines[0]).toBe("claimed [url]");
    expect(lines.join("\n")).not.toMatch(/shop|203\.0/);
  });
});
