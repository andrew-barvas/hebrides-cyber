import { describe, expect, it } from "vitest";
import { ToolHaltedError } from "./toolHalt";
import { MAX_AUTO_RETRIES, RETRY_DELAYS_MS, classifyScanFailure, customerFailureText, decideRetry } from "./scanFailure";

describe("classifyScanFailure", () => {
  it.each([
    "fetch failed",
    "read ECONNRESET",
    "connect ETIMEDOUT 203.0.113.9:443",
    "getaddrinfo EAI_AGAIN db.example.test",
    "TypeError: terminated: other side closed",
    "socket hang up",
    "upstream connect error or disconnect/reset before headers",
    "canceling statement due to statement timeout",
    "Request failed with status code 503",
    "<html><head><title>502 Bad Gateway</title></head></html>",
    "Too many connections",
    "Could not save the versions read: timeout",
  ])("treats %j as temporary", (message) => {
    expect(classifyScanFailure(message)).toEqual({ temporary: true, code: "temporary" });
  });

  it("treats a hostname that did not resolve as temporary, with its own reason", () => {
    expect(classifyScanFailure("SSRF check failed: Could not resolve hostname: shop.test")).toEqual({ temporary: true, code: "unreachable" });
  });

  it.each([
    ["SSRF check failed: shop.test resolves to restricted IP address 10.0.0.1", "blocked_address"],
    ["Target IP 127.0.0.1 is in a restricted private range", "blocked_address"],
    ["Invalid URL format", "invalid_target"],
    ["Only http:// and https:// targets are permitted", "invalid_target"],
    ["Domain ownership verification is no longer on file for this target.", "ownership"],
    ["This plan does not include that scan", "not_allowed"],
    ["not authorised for this target", "not_allowed"],
    ["target is out of scope for the engagement", "not_allowed"],
    ["permission denied for table scans", "not_allowed"],
  ])("never treats the refusal %j as temporary", (message, code) => {
    expect(classifyScanFailure(message)).toEqual({ temporary: false, code });
  });

  it("a halted run is permanent even when the reason reads like a network fault", () => {
    expect(classifyScanFailure(new ToolHaltedError("connection timeout").message)).toEqual({ temporary: false, code: "stopped" });
  });

  it("a refusal that mentions a timeout is still a refusal", () => {
    expect(classifyScanFailure("not authorised: fetch failed").temporary).toBe(false);
  });

  it.each(["Cannot read properties of undefined (reading 'x')", "", "duplicate key value violates unique constraint", "line 1503: bad token"])("does not retry the unknown error %j", (message) => {
    expect(classifyScanFailure(message)).toEqual({ temporary: false, code: "internal" });
  });
});

describe("decideRetry", () => {
  it("retries a temporary failure twice, waiting longer the second time, then stops", () => {
    const first = decideRetry({ temporary: true, offensive: false, retryCount: 0 });
    const second = decideRetry({ temporary: true, offensive: false, retryCount: 1 });
    expect(first).toEqual({ retry: true, delayMs: RETRY_DELAYS_MS[0] });
    expect(second).toEqual({ retry: true, delayMs: RETRY_DELAYS_MS[1] });
    expect(RETRY_DELAYS_MS[1]).toBeGreaterThan(RETRY_DELAYS_MS[0]);
    expect(decideRetry({ temporary: true, offensive: false, retryCount: 2 })).toEqual({ retry: false });
    expect(MAX_AUTO_RETRIES).toBe(2);
  });

  it("never retries a permanent failure or an offensive run", () => {
    expect(decideRetry({ temporary: false, offensive: false, retryCount: 0 })).toEqual({ retry: false });
    expect(decideRetry({ temporary: true, offensive: true, retryCount: 0 })).toEqual({ retry: false });
  });
});

describe("customerFailureText", () => {
  it("has plain words for every reason, and a fallback for an unknown or missing one", () => {
    expect(customerFailureText("ownership")).toMatch(/verif/i);
    expect(customerFailureText("off_limits")).toMatch(/not yours to test/);
    expect(customerFailureText("stopped")).toMatch(/won't restart/i);
    expect(customerFailureText(null)).toBe(customerFailureText("something-new"));
    expect(customerFailureText("constructor")).toBe(customerFailureText(null));
  });
});
