import { describe, expect, it } from "vitest";
import { zapFindings } from "./zapFindings";
import type { ZapAlert } from "./zap";

const alert = (over: Partial<ZapAlert> = {}): ZapAlert => ({ risk: "Informational", name: "User Agent Fuzzer", description: "Differs by user agent.", url: "https://x.test/", solution: "", reference: "", ...over });

describe("zapFindings", () => {
  it("makes one finding of a repeated alert, saying how often, where and with what", () => {
    const findings = zapFindings([alert({ attack: "Bot/1" }), alert({ attack: "Bot/2" }), alert({ url: "https://x.test/robots.txt", attack: "Bot/1" })]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ checkId: "zap.alert:User Agent Fuzzer", severity: "info", remediation: undefined });
    expect(findings[0].detail).toBe("Differs by user agent.\n\nReported 3 times, at: https://x.test/, https://x.test/robots.txt\n\nTest input: Bot/1, Bot/2");
  });

  it("keeps the worst severity, and that alert's text and parameter", () => {
    const [f] = zapFindings([alert({ risk: "Low", name: "N" }), alert({ risk: "High", name: "N", description: "Worse", url: "https://x.test/a", param: "id", solution: "Fix it" })]);
    expect(f).toMatchObject({ severity: "high", remediation: "Fix it", metadata: { url: "https://x.test/a", parameter: "id" } });
    expect(f.detail).toContain("Worse");
  });

  it("caps long lists and says how many it left out", () => {
    const [f] = zapFindings(Array.from({ length: 14 }, (_, i) => alert({ url: `https://x.test/${i}`, attack: `${i}`.repeat(200) })));
    expect(f.detail).toContain("Reported 14 times");
    expect(f.detail).toContain("(and 4 more)");
    expect(f.detail).toContain("(and 9 more)");
    expect(f.detail).toContain("…");
  });

  it("keeps different alerts, and reflected XSS at different places, apart", () => {
    const xss = (url: string, param?: string) => alert({ risk: "High", name: "Cross Site Scripting (Reflected)", url, param });
    expect(zapFindings([alert(), alert({ name: "Other", description: "", url: "" })]).map((f) => f.detail)).toEqual([expect.stringContaining("Seen at: https://x.test/"), "No additional detail."]);
    expect(zapFindings([xss("https://x.test/a", "q"), xss("https://x.test/b", "q"), xss("https://x.test/b", "q"), xss("https://x.test/b")])).toHaveLength(3);
  });
});
