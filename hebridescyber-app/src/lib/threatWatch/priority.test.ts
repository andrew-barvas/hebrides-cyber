// The promise in docs/THREAT-WATCH.md §3.8: a Threat Watch exposure and a scan
// finding with the same inputs get the same score and the same words.
import { describe, expect, it } from "vitest";
import { scoreFinding, explainFactors, type TargetContext } from "../estatePriority";
import type { FindingRow } from "../findingsView";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { LOW_CONFIDENCE_MULTIPLIER, MITIGATED_MULTIPLIER, POSSIBLY_MULTIPLIER, threatPriority, type PriorityInput } from "./priority";

const input = (over: Partial<PriorityInput> = {}): PriorityInput => ({
  severity: "high", knownExploited: false, ransomware: false, epss: null, assetKind: "web_host", assetKey: "shop.example", internetFacing: false,
  context: { criticality: "normal", environment: null }, verdict: "exposed", confidence: "medium", status: "open", checkFailed: false, mitigated: false, ...over,
});
const finding = (i: PriorityInput, checkId: string, checkBase: string) =>
  ({ severity: i.severity, cvssScore: null, knownExploited: i.knownExploited, ransomware: i.ransomware, epss: i.epss, checkId, checkBase, category: "nuclei", triage: null }) as unknown as FindingRow;

const flaws = (["critical", "high", "medium"] as const).flatMap((severity) =>
  [
    { knownExploited: false, ransomware: false, epss: null },
    { knownExploited: false, ransomware: false, epss: 0.42 },
    { knownExploited: true, ransomware: false, epss: 0.9 },
    { knownExploited: true, ransomware: true, epss: null },
  ].map((f) => ({ severity, ...f }))
);

describe("threatPriority matches estatePriority for the same inputs", () => {
  it("on every severity, exploitation, criticality and environment, for a live site", () => {
    let compared = 0;
    for (const flaw of flaws) {
      for (const criticality of CRITICALITIES) {
        for (const environment of [...ENVIRONMENTS, null]) {
          const i = input({ ...flaw, context: { criticality, environment } });
          const theirs = scoreFinding(finding(i, "nuclei.cve-1", "nuclei.cve-1"), { criticality, environment } as TargetContext, { live: true, waf: null });
          const ours = threatPriority(i);
          expect([ours.score, ours.reason]).toEqual([Math.min(100, Math.round(theirs.score)), explainFactors(theirs.factors)]);
          compared++;
        }
      }
    }
    expect(compared).toBe(12 * 3 * 5);
  });

  it("on a service reachable from the internet, with its port", () => {
    const i = input({ severity: "critical", knownExploited: true, assetKind: "service", assetKey: "shop.example:3389/tcp", context: { criticality: "high", environment: "production" } });
    const theirs = scoreFinding(finding(i, "nmap.dangerous-port:3389", "nmap.dangerous-port"), i.context as TargetContext, undefined);
    const ours = threatPriority(i);
    expect(ours.reason).toBe(explainFactors(theirs.factors));
    expect(ours.score).toBe(Math.min(100, Math.round(theirs.score)));
    expect(ours.reason).toContain("on an internet-facing service (port 3389)");
  });
});

describe("what only an exposure has", () => {
  const base = threatPriority(input({ severity: "critical", knownExploited: true }));

  it("only ever lowers the score, and says why", () => {
    const at = (over: Partial<PriorityInput>) => threatPriority(input({ severity: "critical", knownExploited: true, ...over }));
    for (const [over, words, by] of [
      [{ verdict: "possibly_exposed" }, "only possibly exposed", POSSIBLY_MULTIPLIER],
      [{ confidence: "low" }, "low confidence", LOW_CONFIDENCE_MULTIPLIER],
      [{ mitigated: true }, "a mitigation is in place", MITIGATED_MULTIPLIER],
    ] as const) {
      const p = at(over);
      expect(p.reason).toContain(words);
      expect(Math.abs(p.score - base.score * by)).toBeLessThan(1.1);
    }
    expect(at({ confidence: "high" })).toMatchObject({ score: base.score, reason: expect.stringMatching(/high confidence$/) });
    expect(at({ checkFailed: true }).reason).not.toContain("host is live");
  });

  it("names the thing it's on, and uses the register's internet-facing answer", () => {
    const p = threatPriority(input({ assetKind: "kit_item", assetKey: "kit:1", internetFacing: true, context: { criticality: "high", environment: "test" } }));
    expect(p.reason).toContain("on an internet-facing kit item, on a high-criticality kit item, on a test kit item");
    expect(threatPriority(input({ assetKind: "device", assetKey: "device:1", context: { criticality: "low", environment: null } })).reason).toContain("on a low-criticality device");
  });

  it("is always a whole number from 1 to 100 while there's something to rank", () => {
    const top = threatPriority(input({ severity: "critical", knownExploited: true, ransomware: true, internetFacing: true, context: { criticality: "high", environment: "production" } }));
    expect(top.score).toBeLessThanOrEqual(100);
    const low = threatPriority(input({ severity: "medium", verdict: "possibly_exposed", confidence: "low", mitigated: true, context: { criticality: "low", environment: "test" } }));
    expect(low.score).toBeGreaterThanOrEqual(1);
    expect(Number.isInteger(low.score)).toBe(true);
  });

  it("is 0 when there's nothing to rank, and an accepted risk says so", () => {
    for (const over of [{ status: null }, { status: "verified_fixed" }, { status: "no_longer_seen" }, { verdict: "not_seen" }, { verdict: "error" }] as const) {
      expect(threatPriority(input(over))).toMatchObject({ score: 0, reason: "" });
    }
    expect(threatPriority(input({ status: "risk_accepted" }))).toMatchObject({ score: 0, reason: expect.stringContaining("Risk accepted for now") });
    expect(threatPriority(input({ status: "risk_requested" })).score).toBeGreaterThan(0);
    expect(threatPriority(input({ status: "not_affected" }))).toMatchObject({ score: 0, reason: expect.stringContaining("not affected") });
  });
});
