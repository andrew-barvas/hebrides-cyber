import { describe, expect, it } from "vitest";
import { assessScanHost, type ScanThreatInput } from "./scanAssess";
import { IIS_PRESENCE_RULES } from "./starters";
import { threatDraftSchema } from "./catalogue";

const rules = threatDraftSchema.shape.rules.parse(IIS_PRESENCE_RULES);
const nemesiis: ScanThreatInput = { id: "t1", slug: "nemesiis", version: 2, snapshot: { version: 2, rules } };
const agentOnly: ScanThreatInput = {
  id: "t2",
  slug: "java4shell",
  version: 1,
  snapshot: { version: 1, rules: threatDraftSchema.shape.rules.parse([{ id: "jre", source: "agent_java_runtime", product: "Java", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "low" }]) },
};
const row = (results: Record<string, unknown>) => ({ host: "shop.example.test", scanId: "s1", scannedAt: "2026-12-14T10:00:00.000Z", results });
const iisSite = {
  fingerprint: { status: "checked", technologies: [{ name: "IIS", version: null, category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
  extended: { nmap: { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" }] } },
};

describe("assessScanHost", () => {
  it("assesses one scan's website and services against the threats it can see", () => {
    const view = assessScanHost(row(iisSite) as never, [nemesiis, agentOnly]);
    expect(view.serviceScanFailed).toBe(false);
    expect(view.threats.map((t) => t.slug)).toEqual(["nemesiis"]);
    const byKey = Object.fromEntries(view.threats[0].assessments.map((a) => [a.assetKey, a]));
    expect(byKey["shop.example.test"]).toMatchObject({ verdict: "possibly_exposed", confidence: "low", reason: "version_unknown" });
    expect(byKey["shop.example.test:443/tcp"]).toMatchObject({ verdict: "possibly_exposed", confidence: "medium" });
  });

  it("flags a failed service scan, and a failed fingerprint is Couldn't check, never clean", () => {
    const view = assessScanHost(row({ fingerprint: { status: "error" }, extended: { nmap: { status: "error" } } }) as never, [nemesiis]);
    expect(view.serviceScanFailed).toBe(true);
    expect(view.threats[0].assessments).toEqual([expect.objectContaining({ assetKey: "shop.example.test", verdict: "error" })]);
  });

  it("an error page is Couldn't check when it shows nothing, and still counts when it shows the product", () => {
    const page = (technologies: unknown[]) => row({ fingerprint: { status: "checked", httpStatus: 503, technologies, riskySoftware: [] } }) as never;
    expect(assessScanHost(page([]), [nemesiis]).threats[0].assessments).toEqual([
      expect.objectContaining({ verdict: "error", reason: "source_failed", evidence: expect.objectContaining({ observed: { note: expect.stringContaining("error page (503)") } }) }),
    ]);
    expect(assessScanHost(page(iisSite.fingerprint.technologies), [nemesiis]).threats[0].assessments[0].verdict).toBe("possibly_exposed");
  });
});
