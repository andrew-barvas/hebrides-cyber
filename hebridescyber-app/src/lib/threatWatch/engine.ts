// The Threat Watch exposure engine (docs/THREAT-WATCH.md §5.2, §5.3). Pure:
// evaluateThreat(snapshot, assets) → one Assessment per asset the threat's
// rules can speak about. No I/O, no clock: the same inputs always give the
// same assessments and the same evidence hashes, so a re-run is a no-op.
//
// Per asset, each rule whose source reads that kind of asset is evaluated,
// and the strongest outcome wins:
//   Exposed > Possibly exposed > Couldn't check > Not seen (fix evidence
//   first), then higher confidence.
// A source that failed or is stale gives Couldn't check for the asset, never
// Not seen (rule 7). Within one rule, positive fix evidence (fixed_if) beats
// vulnerable_if, because it reads the same machine.
//
// Rule semantics, where §5.2 leaves room:
//   - vulnerable_if's conditions all have to hold (AND). version_in and
//     release_in are ranges on the product's version (release_in is
//     shorthand for gte/lt). kb_missing_any holds when any listed KB is
//     missing; list the same KBs in fixed_if.kb_present_any so a device with
//     the one that applies to it reads as fixed. product_present is presence
//     only: the source can never show the patch level, so it gives Possibly
//     exposed at most.
//   - Product matching: web_tech is the technology name as fingerprint.ts
//     writes it ("IIS", "ASP.NET"); service is a phrase in nmap's product or
//     service name; kit_item is the Kit Watch catalogue id or product name;
//     agent_software is a phrase in an installed program's name. Matching is
//     case-insensitive and on whole words.
//   - applies_if (os_family, iis_installed) is read from the device. On a
//     website, service or kit item it is unknown, so a match there is at
//     most Possibly exposed (condition_unknown).
//   - Confidence is the rule's, capped by the evidence: an agent fact is
//     High, a version from a banner or the customer is Medium, the product
//     name alone is Low.
import { versionInRange, type VersionRange } from "../emergingThreats";
import { sha256, stableJson, type DeviceFacts, type ObservedAsset } from "./assets";
import type { MatchRule, ThreatSnapshot } from "./catalogue";
import { REASONS, SOURCE_ASSET_KIND, type AssetKind, type Confidence, type Reason, type Verdict } from "./reasons";

export { SOURCE_ASSET_KIND };

export type Observed = Record<string, string | number | boolean | null | string[]>;

export type Evidence = {
  /** Where it came from: "web_scan", "service_scan", "kit_watch", "device_agent". */
  source: string;
  /** What we saw (only what matters for the verdict). */
  observed: Observed;
  /** The rule that decided it; null for a source failure. */
  ruleId: string | null;
  catalogueVersion: number;
  /** When the evidence was collected. */
  observedAt: string | null;
};

export type Assessment = {
  assetKind: AssetKind;
  assetKey: string;
  verdict: Verdict;
  confidence: Confidence;
  reason: Reason;
  /** Positive evidence of a fixed version or build (§4.3: what verified_fixed needs). */
  fixEvidence: boolean;
  evidence: Evidence;
  /** Why a Not seen here can't show that something is gone (see ObservedAsset). */
  inconclusive?: string;
  /** Hash of the verdict-bearing evidence, without times: equal inputs, equal hash. */
  /** With fixEvidence: rules that gave none. An exposure one of these raised isn't proved fixed by another. */
  unfixedRuleIds?: string[];
  evidenceHash: string;
};

/** An inconclusive Not seen, read as the failed check it is. Anything else is returned as it was. */
export function asFailedCheck(a: Assessment): Assessment {
  if (!a.inconclusive) return a;
  return { ...a, verdict: "error", reason: "source_failed", evidence: { ...a.evidence, observed: { note: a.inconclusive } } };
}

type Outcome = { verdict: Verdict; reason: Reason; confidence: Confidence; observed: Observed; fixEvidence: boolean; ruleId: string | null };

const SOURCE_NAME: Record<AssetKind, string> = { web_host: "web_scan", service: "service_scan", kit_item: "kit_watch", device: "device_agent" };
const CONF_RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };
const minConfidence = (a: Confidence, b: Confidence): Confidence => (CONF_RANK[a] <= CONF_RANK[b] ? a : b);

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9.+#]+/g, " ").trim();
/** Whole-word, case-insensitive: "java" matches "Java 17 Update" but not "javascript". */
export function phraseMatch(haystack: string | null | undefined, needle: string): boolean {
  if (!haystack) return false;
  const h = ` ${norm(haystack)} `;
  const n = norm(needle);
  return n.length > 0 && h.includes(` ${n} `);
}

// ---- Versions -------------------------------------------------------------------------

type VersionVerdict =
  | { kind: "vulnerable" }
  | { kind: "possibly"; reason: "version_unknown" | "partial_version" | "distro_packaged" | "patch_level_unknown" | "conditional_range" }
  /** `sure` is false when a range couldn't be compared: outside the rest isn't proof of a fix. */
  | { kind: "outside"; sure: boolean }
  | { kind: "no_condition" };

/** The ranges vulnerable_if puts on the product's version, or null when it puts none. */
function versionRanges(rule: MatchRule): VersionRange[] | null {
  const vi = rule.vulnerable_if;
  const out: VersionRange[] = [];
  for (const r of vi.version_in ?? []) out.push({ source: "nvd", ...r });
  for (const r of vi.release_in ?? []) out.push({ source: "nvd", ...(r.gte ? { startIncluding: r.gte } : {}), ...(r.lt ? { endExcluding: r.lt } : {}) });
  return out.length > 0 ? out : null;
}

/** Where one observed version sits against the rule's ranges (assessObservation's tiers, emergingThreats.ts). */
function placeVersion(rule: MatchRule, version: string | null, packagedBy: string | null): VersionVerdict {
  if (rule.vulnerable_if.product_present) return { kind: "possibly", reason: version ? "patch_level_unknown" : "version_unknown" };
  const ranges = versionRanges(rule);
  if (!ranges) return { kind: "no_condition" };
  if (!version) return { kind: "possibly", reason: "version_unknown" };
  let definite = false;
  let conditional = false;
  let straddles = false;
  let placed = 0;
  for (const range of ranges) {
    const v = versionInRange(version, range);
    if (v === null) continue;
    placed++;
    if (v === "in" && !range.conditional) definite = true;
    else if (v === "in" || (v === "unknown" && range.conditional)) conditional = true;
    else if (v === "unknown") straddles = true;
  }
  if (!placed) return { kind: "possibly", reason: "version_unknown" };
  if (!definite && !conditional && !straddles) return { kind: "outside", sure: placed === ranges.length };
  if (packagedBy) return { kind: "possibly", reason: "distro_packaged" };
  if (definite) return { kind: "vulnerable" };
  return { kind: "possibly", reason: conditional ? "conditional_range" : "partial_version" };
}

// ---- Conditions ------------------------------------------------------------------------

type Condition = { state: "met" } | { state: "unknown" | "not_met"; feature: string | null };

/** applies_if and requires, read from the device; unknown anywhere else. */
function conditions(rule: MatchRule, device: DeviceFacts | undefined): Condition | { state: "not_applicable" } {
  const a = rule.applies_if;
  let unknownFeature: string | null | undefined;
  let notMet: string | null | undefined;
  if (a?.os_family) {
    if (!device) unknownFeature = unknownFeature ?? null;
    else if (device.osFamily !== a.os_family) return { state: "not_applicable" };
  }
  if (a?.iis_installed !== undefined) {
    if (!device?.iis?.checked) unknownFeature = unknownFeature ?? "IIS installed";
    else if (device.iis.installed !== a.iis_installed) return { state: "not_applicable" };
  }
  for (const req of rule.requires ?? []) {
    if (!device?.cpu?.checked) {
      if (req.unknown_means === "possibly") unknownFeature = unknownFeature ?? req.cpu_feature;
    } else if (!device.cpu.features.includes(req.cpu_feature)) {
      notMet = notMet ?? req.cpu_feature;
    }
  }
  if (unknownFeature !== undefined) return { state: "unknown", feature: unknownFeature };
  if (notMet !== undefined) return { state: "not_met", feature: notMet };
  return { state: "met" };
}

// ---- Rules ---------------------------------------------------------------------------------

type Candidate = { product: string; version: string | null; packagedBy: string | null; observed: Observed };

/** One rule against one candidate the source saw (a technology, a program, a runtime...). */
function judgeCandidate(rule: MatchRule, c: Candidate, cap: { withVersion: Confidence; without: Confidence }, device: DeviceFacts | undefined): Outcome {
  const evidenceCap = c.version ? cap.withVersion : cap.without;
  const confidence = minConfidence(rule.confidence, evidenceCap);
  const base = { ruleId: rule.id, observed: c.observed };
  const installed = new Set([...(device?.hotfixes ?? []), ...(device?.dotnet?.updates ?? [])]);

  // Positive fix evidence on the machine beats vulnerable_if (same machine).
  const fixedKb = rule.fixed_if?.kb_present_any?.find((kb) => installed.has(kb));
  if (fixedKb) return { ...base, verdict: "not_seen", reason: "fixed_evidence", confidence, fixEvidence: true, observed: { ...c.observed, kb: fixedKb } };

  // A CPU feature rule is about the feature being there: presence is the fact.
  const placed: VersionVerdict = rule.source === "agent_cpu_feature" ? { kind: "no_condition" } : placeVersion(rule, c.version, c.packagedBy);
  if (placed.kind === "outside") return { ...base, verdict: "not_seen", reason: "version_outside_range", confidence, fixEvidence: placed.sure };

  let kbMissing: string | null = null;
  const kbs = rule.vulnerable_if.kb_missing_any;
  if (kbs) {
    // A KB condition needs a device's update list. Off a device, the product is
    // all we saw; on one that sent no update list, we can't tell.
    if (!device) return { ...base, verdict: "possibly_exposed", reason: "patch_level_unknown", confidence, fixEvidence: false };
    if (device.hotfixes.length === 0 && !device.dotnet?.checked) {
      return { ...base, verdict: "error", reason: "inventory_incomplete", confidence: "low", fixEvidence: false, observed: { ...c.observed, note: "the agent didn't report the installed updates" } };
    }
    kbMissing = kbs.find((kb) => !installed.has(kb)) ?? null;
    if (!kbMissing) return { ...base, verdict: "not_seen", reason: "fixed_evidence", confidence, fixEvidence: true, observed: { ...c.observed, kb: kbs[0] } };
  }

  if (placed.kind === "possibly") return { ...base, verdict: "possibly_exposed", reason: placed.reason, confidence, fixEvidence: false };

  // Vulnerable on the evidence: now the conditions.
  const cond = conditions(rule, device);
  if (cond.state === "not_applicable") return { ...base, verdict: "not_seen", reason: "not_applicable", confidence, fixEvidence: false };
  const observed = kbMissing ? { ...c.observed, kb: kbMissing } : c.observed;
  if (cond.state === "unknown") return { ...base, observed: { ...observed, condition: cond.feature }, verdict: "possibly_exposed", reason: "condition_unknown", confidence, fixEvidence: false };
  if (cond.state === "not_met") return { ...base, observed: { ...observed, condition: cond.feature }, verdict: "possibly_exposed", reason: "condition_not_met_now", confidence, fixEvidence: false };
  const exposedReason: Reason = kbMissing ? "kb_missing" : rule.source === "agent_cpu_feature" ? "feature_present" : "version_in_range";
  if (rule.verdict_when_vulnerable === "possibly") return { ...base, observed, verdict: "possibly_exposed", reason: "in_range_unconfirmed", confidence, fixEvidence: false };
  return { ...base, observed, verdict: "exposed", reason: exposedReason, confidence, fixEvidence: false };
}

const notSeen = (rule: MatchRule, confidence: Confidence, observed: Observed = {}): Outcome => ({
  verdict: "not_seen",
  reason: "not_seen",
  confidence: minConfidence(rule.confidence, confidence),
  observed: { product: rule.product, ...observed },
  fixEvidence: false,
  ruleId: rule.id,
});

const incomplete = (rule: MatchRule, note: string): Outcome => ({
  verdict: "error",
  reason: "inventory_incomplete",
  confidence: "low",
  observed: { note },
  fixEvidence: false,
  ruleId: rule.id,
});

const AGENT_CAP = { withVersion: "high", without: "high" } as const;
const BANNER_CAP = { withVersion: "medium", without: "low" } as const;

/** One rule against one healthy asset. */
export function evaluateRule(rule: MatchRule, asset: ObservedAsset): Outcome {
  const f = asset.facts;
  const best = (outcomes: Outcome[], fallback: Outcome): Outcome => outcomes.reduce((a, b) => (stronger(b, a) ? b : a), outcomes[0] ?? fallback);

  switch (rule.source) {
    case "web_tech": {
      const seen = (f.web ?? []).filter((w) => w.tech.toLowerCase() === rule.product.toLowerCase());
      const outcomes = seen.map((w) =>
        judgeCandidate(rule, { product: w.tech, version: w.version, packagedBy: w.packagedBy, observed: { product: w.tech, version: w.version, packagedBy: w.packagedBy } }, BANNER_CAP, undefined)
      );
      return best(outcomes, notSeen(rule, "low"));
    }
    case "service": {
      const s = f.service;
      if (!s || !(phraseMatch(s.product, rule.product) || phraseMatch(s.service, rule.product))) return notSeen(rule, "low", s ? { port: s.port } : {});
      return judgeCandidate(rule, { product: s.product ?? s.service, version: s.version, packagedBy: null, observed: { product: s.product ?? s.service, version: s.version, port: s.port, protocol: s.protocol } }, BANNER_CAP, undefined);
    }
    case "kit_item": {
      const k = f.kit;
      const matches = k && (k.catalogueId?.toLowerCase() === rule.product.toLowerCase() || phraseMatch(k.product, rule.product));
      if (!k || !matches) return notSeen(rule, "medium");
      return judgeCandidate(rule, { product: k.product || rule.product, version: k.version, packagedBy: null, observed: { product: k.product || rule.product, version: k.version } }, { withVersion: "medium", without: "low" }, undefined);
    }
    case "agent_software": {
      const d = f.device;
      if (!d) return incomplete(rule, "the agent hasn't sent an inventory");
      if (!d.softwareChecked) return incomplete(rule, "the agent couldn't read the installed software list");
      const outcomes = d.software
        .filter((s) => phraseMatch(s.name, rule.product))
        .map((s) => judgeCandidate(rule, { product: s.name, version: s.version || null, packagedBy: null, observed: { product: s.name, version: s.version || null } }, AGENT_CAP, d));
      return best(outcomes, notSeen(rule, "high"));
    }
    case "agent_dotnet_update": {
      const d = f.device;
      if (d && conditions(rule, d).state === "not_applicable") return { ...notSeen(rule, "high"), reason: "not_applicable" };
      if (!d?.dotnet?.checked) return incomplete(rule, "the agent on this machine doesn't report .NET updates yet");
      if (d.dotnet.releases.length === 0) return notSeen(rule, "high");
      const outcomes = d.dotnet.releases.map((r) => judgeCandidate(rule, { product: `.NET Framework ${r}`, version: r, packagedBy: null, observed: { product: ".NET Framework", version: r } }, AGENT_CAP, d));
      return best(outcomes, notSeen(rule, "high"));
    }
    case "agent_java_runtime": {
      const d = f.device;
      if (!d?.java?.checked) return incomplete(rule, "the agent on this machine doesn't report Java runtimes yet");
      if (d.java.runtimes.length === 0) return notSeen(rule, "high");
      const outcomes = d.java.runtimes.map((r) =>
        judgeCandidate(rule, { product: r.vendor ? `Java (${r.vendor})` : "Java", version: r.version, packagedBy: null, observed: { product: "Java", vendor: r.vendor || null, version: r.version } }, AGENT_CAP, d)
      );
      return best(outcomes, notSeen(rule, "high"));
    }
    case "agent_http_sys": {
      const d = f.device;
      if (d && conditions(rule, d).state === "not_applicable") return { ...notSeen(rule, "high"), reason: "not_applicable" };
      if (!d?.httpSys?.checked) return incomplete(rule, "the agent on this machine doesn't report the HTTP.sys version yet");
      if (!d.httpSys.version) return notSeen(rule, "high");
      return judgeCandidate(rule, { product: "HTTP.sys", version: d.httpSys.version, packagedBy: null, observed: { product: "HTTP.sys", version: d.httpSys.version } }, AGENT_CAP, d);
    }
    case "agent_cpu_feature": {
      const d = f.device;
      if (!d?.cpu?.checked) return incomplete(rule, "the agent on this machine doesn't report CPU features yet");
      const feature = rule.product.toLowerCase();
      if (!d.cpu.features.includes(feature)) return { ...notSeen(rule, "high", { feature }), observed: { feature } };
      return judgeCandidate(rule, { product: feature, version: null, packagedBy: null, observed: { feature } }, AGENT_CAP, d);
    }
  }
}

// ---- Choosing and assembling ------------------------------------------------------------------

const VERDICT_RANK: Record<Verdict, number> = { exposed: 3, possibly_exposed: 2, error: 1, not_seen: 0 };

/** Is a a stronger answer than b? */
export function stronger(a: Outcome, b: Outcome): boolean {
  if (VERDICT_RANK[a.verdict] !== VERDICT_RANK[b.verdict]) return VERDICT_RANK[a.verdict] > VERDICT_RANK[b.verdict];
  if (a.verdict === "not_seen" && a.fixEvidence !== b.fixEvidence) return a.fixEvidence;
  return CONF_RANK[a.confidence] > CONF_RANK[b.confidence];
}

function assemble(asset: ObservedAsset, outcome: Outcome, catalogueVersion: number, inconclusive = asset.inconclusive): Assessment {
  const evidence: Evidence = { source: SOURCE_NAME[asset.kind], observed: outcome.observed, ruleId: outcome.ruleId, catalogueVersion, observedAt: asset.observedAt };
  // The hash leaves out times and the catalogue version: a rescan that saw the
  // same thing, or a republish with the same rules, is not a change.
  const evidenceHash = sha256(stableJson({ v: outcome.verdict, r: outcome.reason, c: outcome.confidence, f: outcome.fixEvidence, rule: outcome.ruleId, o: outcome.observed })).slice(0, 32);
  return { assetKind: asset.kind, assetKey: asset.key, verdict: outcome.verdict, confidence: outcome.confidence, reason: outcome.reason, fixEvidence: outcome.fixEvidence, evidence, evidenceHash, ...(inconclusive && outcome.verdict === "not_seen" && !outcome.fixEvidence ? { inconclusive } : {}) };
}

/**
 * One threat's published snapshot against an account's assets (§5.3). Only
 * assets of a kind some rule reads get an assessment: a threat with only
 * website rules says nothing about a laptop.
 */
export function evaluateThreat(snapshot: Pick<ThreatSnapshot, "version" | "rules">, assets: ObservedAsset[]): Assessment[] {
  const out: Assessment[] = [];
  for (const asset of assets) {
    const rules = snapshot.rules.filter((r) => SOURCE_ASSET_KIND[r.source] === asset.kind);
    if (rules.length === 0) continue;
    if (asset.health.state !== "ok") {
      const reason: Reason = asset.health.state === "stale" ? "source_stale" : "source_failed";
      out.push(assemble(asset, { verdict: "error", reason, confidence: "low", observed: { note: asset.health.note }, fixEvidence: false, ruleId: null }, snapshot.version));
      continue;
    }
    let winner: Outcome | null = null;
    const unfixed: string[] = [];
    for (const rule of rules) {
      const o = evaluateRule(rule, asset);
      if (!o.fixEvidence) unfixed.push(rule.id);
      if (!winner || stronger(o, winner)) winner = o;
    }
    if (REASONS[winner!.reason] !== winner!.verdict) throw new Error(`engine: reason ${winner!.reason} doesn't belong to verdict ${winner!.verdict}`);
    const unread = rules.some((r) => r.source === "web_tech" && asset.unreadTech?.some((t) => t.toLowerCase() === r.product.toLowerCase()));
    const inconclusive = asset.inconclusive ?? (unread ? `the last scan of ${asset.label} couldn't read all of the site's scripts` : undefined);
    out.push({ ...assemble(asset, winner!, snapshot.version, inconclusive), ...(winner!.fixEvidence && unfixed.length > 0 ? { unfixedRuleIds: unfixed } : {}) });
  }
  return out;
}
