import { describe, expect, it } from "vitest";
import { advisoryUrl, checksPhrase, epssWording, firstSentence } from "./advisoryText";

describe("firstSentence", () => {
  it("takes the first sentence", () => {
    expect(firstSentence("A. B.")).toBe("A.");
    expect(firstSentence("Patch IIS now. It is exploited.")).toBe("Patch IIS now.");
  });

  it("cuts a long summary with no full stop at a word boundary, within 200 characters", () => {
    const long = Array.from({ length: 60 }, (_, i) => `word${i}`).join(" ");
    const out = firstSentence(long);
    expect(out.length).toBeLessThanOrEqual(200);
    expect(out.endsWith("…")).toBe(true);
    expect(long.startsWith(out.slice(0, -1).trimEnd())).toBe(true);
    expect(out.slice(0, -1).endsWith(" ")).toBe(false);
  });

  it("collapses whitespace and newlines", () => {
    expect(firstSentence("  Remote\n code   execution in IIS.  More. ")).toBe("Remote code execution in IIS.");
  });
});

describe("epssWording", () => {
  it("bands the percentile and shows the top % for high and elevated", () => {
    expect(epssWording(0.9, 0.97)).toBe("Exploitation in the next 30 days: high (top 3% of CVEs)");
    expect(epssWording(0.2, 0.85)).toBe("Exploitation in the next 30 days: elevated (top 15% of CVEs)");
    expect(epssWording(0.01, 0.4)).toBe("Exploitation in the next 30 days: low");
    expect(epssWording(0.99, 0.99987)).toBe("Exploitation in the next 30 days: high (top 1% of CVEs)");
    expect(epssWording(null, null)).toBeNull();
    expect(epssWording(0.5, null)).toBeNull();
  });
});

describe("checksPhrase", () => {
  it("names the kinds of asset in plain words", () => {
    expect(checksPhrase(["web_host", "service"])).toBe("websites and internet-facing services");
    expect(checksPhrase(["device"])).toBe("devices");
    expect(checksPhrase(["web_host", "device"])).toBe("websites and devices");
    expect(checksPhrase(["kit_item"])).toBe("declared office kit");
    expect(checksPhrase(["web_host", "service", "device"])).toBe("websites and internet-facing services and devices");
    expect(checksPhrase(["web_host", "service", "device", "kit_item"])).toBe("websites and internet-facing services, devices and declared office kit");
    expect(checksPhrase([])).toBeNull();
  });
});

describe("advisoryUrl", () => {
  it("is an absolute www URL", () => {
    expect(advisoryUrl("nemesiis")).toBe("https://www.hebridescyber.co.uk/threats/nemesiis");
  });
});
