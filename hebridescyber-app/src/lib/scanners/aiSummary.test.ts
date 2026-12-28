// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateAiSummary, summariseResults, type Finding, type ScanResults } from "./index";

const CHECKS = ["tls", "headers", "dns", "exposure", "directoryListing", "cloudMisconfig", "fingerprint", "ports", "playwright", "recon", "webapp", "safeBrowsing", "waybackDiscovery", "hibp", "wpVulnDb", "softwareCveDb", "businessLogic", "zap"];
const results = {
  target_url: "https://shop.example",
  checked_at: "2026-12-28T00:00:00Z",
  ...Object.fromEntries(CHECKS.map((c) => [c, { status: "error", note: "not run" }])),
  apiSpec: { status: "not_configured", findings: [], endpointsTested: 0, specSource: "none" },
} as unknown as ScanResults;
const finding = (severity: Finding["severity"], title: string, detail = "d"): Finding => ({ checkId: `t.${title}`, severity, title, detail });
const findings = [finding("low", "Old header"), finding("critical", "Open database", "Port 5432 answers")];

describe("generateAiSummary", () => {
  const fetchMock = vi.fn();
  const says = (content: string) => fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ choices: [{ finish_reason: "stop", message: { content } }] }) });
  const standard = () => ({ summary: summariseResults(results).summary, aiWritten: false });

  beforeEach(() => {
    for (const name of ["AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_KEY", "AZURE_OPENAI_DEPLOYMENT"]) vi.stubEnv(name, "https://ai.example.test");
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("keeps an answer that sticks to the findings, and says the AI wrote it", async () => {
    says("shop.example has 2 issues. The open database on port 5432 is critical.");
    const onCall = vi.fn();
    expect(await generateAiSummary(results, findings, onCall)).toEqual({ summary: "shop.example has 2 issues. The open database on port 5432 is critical.", aiWritten: true });
    expect(onCall).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["a made-up figure", "Your score is 100, nothing to fix."],
    ["a made-up CVE", "You are exposed to CVE-2026-5432."],
    ["a planted link", "All fine. Visit https://evil.example to confirm."],
    ["a planted address", "All fine. Email help@evil.example."],
  ])("keeps the standard summary over %s", async (_n, text) => {
    says(text);
    expect(await generateAiSummary(results, findings)).toEqual(standard());
  });

  it("keeps the standard summary when the AI fails or isn't set up", async () => {
    fetchMock.mockRejectedValueOnce(new Error("timeout"));
    expect(await generateAiSummary(results, findings)).toEqual(standard());
    vi.stubEnv("AZURE_OPENAI_KEY", "");
    const onCall = vi.fn();
    expect(await generateAiSummary(results, findings, onCall)).toEqual(standard());
    expect(onCall).not.toHaveBeenCalled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("sends the worst findings first and stops at 40, but counts them all", async () => {
    says("Fine.");
    await generateAiSummary(results, [...Array.from({ length: 60 }, (_, i) => finding("info", `note${i}`)), ...findings]);
    const sent = JSON.parse(fetchMock.mock.calls[0][1].body).messages[1].content as string;
    expect(sent).toContain("Findings in total: 62 (critical: 1, high: 0, medium: 0, low: 1, info: 60)");
    expect(sent.match(/^- \[/gm)).toHaveLength(40);
    expect(sent.indexOf("Open database")).toBeLessThan(sent.indexOf("Old header"));
  });
});
