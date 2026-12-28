// Threat Watch's priority score, 0 to 100, with its reasons in words
// (docs/THREAT-WATCH.md §3.8). Pure.
//
// The weights are estatePriority.ts's, through the same factor builders, so
// an exposure and a scan finding with the same inputs get the same score and
// the same words, and can share one "fix this first" list:
//
//   score = findingPenalty(severity, KEV, ransomware, EPSS)
//         × internet-facing   ×1.3   a service port we reached, or the asset
//                                    register's "yes" (unknown never moves it)
//         × criticality       high ×1.5, low ×0.6
//         × environment       staging, development or test ×0.8
//         × host is live      ×1.1   a website the last check could read
//
// and three that only an exposure has, each of which only lowers it:
//
//         × possibly exposed  ×0.6
//         × low confidence    ×0.85
//         × mitigation        ×0.7   a control is in place; still not a fix
//
// 0 means there is nothing to rank: not (possibly) exposed, closed, or a risk
// someone has accepted for now. It never means clean.
import { contextFactors, explainFactors, flawFactors, INTERNET_FACING_MULTIPLIER, internetFacingServiceFactor, liveHostFactor, weighted, type PriorityFactor, type TargetContext } from "../estatePriority";
import { findingPenalty } from "../scanners/riskScore";
import type { AssetKind, Confidence, Verdict } from "./reasons";
import { CLOSED_STATUSES, type ExposureStatus } from "./transitions";

export const POSSIBLY_MULTIPLIER = 0.6;
export const LOW_CONFIDENCE_MULTIPLIER = 0.85;
export const MITIGATED_MULTIPLIER = 0.7;

/** What estatePriority.ts calls a "site", for each kind of asset. A service is on one. */
const NOUN: Record<AssetKind, string> = { web_host: "site", service: "site", device: "device", kit_item: "kit item" };

export type PriorityInput = {
  severity: "critical" | "high" | "medium";
  knownExploited: boolean;
  ransomware: boolean;
  epss: number | null;
  assetKind: AssetKind;
  /** threat_assets.asset_key: a service's holds its port. */
  assetKey: string;
  /** The register says "yes" (effectiveInternetFacing). */
  internetFacing: boolean;
  context: Pick<TargetContext, "criticality" | "environment">;
  verdict: Verdict;
  confidence: Confidence;
  status: ExposureStatus | null;
  /** The last check failed, so the verdict is the last good one. */
  checkFailed: boolean;
  mitigated: boolean;
};

export type ThreatPriority = { score: number; reason: string; factors: PriorityFactor[] };

const unranked = (reason: string): ThreatPriority => ({ score: 0, reason, factors: [] });

export function threatPriority(i: PriorityInput): ThreatPriority {
  if (i.status === null || CLOSED_STATUSES.has(i.status)) return unranked("");
  if (i.status === "not_affected") return unranked("Marked not affected, so it isn't ranked");
  if (i.status === "risk_accepted") return unranked("Risk accepted for now, so it isn't ranked until that ends");
  if (i.verdict !== "exposed" && i.verdict !== "possibly_exposed") return unranked("");

  const factors = flawFactors({ severity: i.severity, cvssScore: null, knownExploited: i.knownExploited, ransomware: i.ransomware, epss: i.epss });
  if (i.assetKind === "service") factors.push(internetFacingServiceFactor(/:(\d+)\/[a-z]+$/.exec(i.assetKey)?.[1] ?? null));
  else if (i.internetFacing) factors.push({ key: "internet_facing", label: `on an internet-facing ${NOUN[i.assetKind]}`, multiplier: INTERNET_FACING_MULTIPLIER });
  factors.push(...contextFactors(i.context, NOUN[i.assetKind]));
  if (i.assetKind === "web_host" && !i.checkFailed) factors.push(liveHostFactor());

  if (i.verdict === "possibly_exposed") factors.push({ key: "verdict", label: "only possibly exposed", multiplier: POSSIBLY_MULTIPLIER });
  if (i.confidence === "low") factors.push({ key: "confidence", label: "low confidence", multiplier: LOW_CONFIDENCE_MULTIPLIER });
  else if (i.confidence === "high") factors.push({ key: "confidence", label: "high confidence", multiplier: 1 });
  if (i.mitigated) factors.push({ key: "mitigation", label: "a mitigation is in place", multiplier: MITIGATED_MULTIPLIER });

  const base = findingPenalty({ severity: i.severity, threatIntel: { knownExploited: i.knownExploited, ransomware: i.ransomware, epss: i.epss ?? undefined } });
  return { score: Math.max(1, Math.min(100, Math.round(weighted(base, factors)))), reason: explainFactors(factors), factors };
}
