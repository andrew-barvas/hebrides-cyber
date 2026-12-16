// E-79 matching — the pure half. What a stored scan says a host runs (website
// technology from fingerprint/webapp, and each network service's banner
// version and CPE from the network-exposure tool), matched against a newly
// KEV-listed CVE, and the verdict a recheck scan gives on one stored match.
//
// Service versions: networkExposure.ts runs nmap -sV, and serviceCve.ts keeps
// each identified service's application CPE (cpe:/a:openbsd:openssh:8.9p1) and
// version under results.extended.networkExposure.serviceCves.services. Each
// becomes one observation whose technology is the CPE's "part:vendor:product"
// (prefixed "svc:"), so NVD's criteria for that product reach it through
// buildCveTechRanges' extra CPEs, exactly as Kit Watch's declared kit does.
// Keyed by product rather than port, so a recheck still finds the service if
// it moved port. CPE_ALIASES adds NVD's name where nmap's differs (nginx is
// f5:nginx in NVD).
//
// Verdicts never treat "didn't look" as "fixed" (CLAUDE.md rule 7): a recheck
// whose port check or fingerprint didn't complete is "unverified", and the
// customer is alerted on the earlier evidence.
import { CPE_ALIASES, compareVersions, isOrderableVersion, parseCpe } from "../cveIndex";
import {
  assessObservation,
  buildCveTechRanges,
  productLabel,
  type EvidenceTier,
  type TechAssessment,
  type MatchReason,
  type NvdCveRecord,
  type OsvVulnRecord,
  type ThreatMatch,
  type VersionRange,
} from "../emergingThreats";
import type { FingerprintResult } from "../scanners/fingerprint";
import { collectTechInventory, type TechObservation } from "../scanners/techInventory";
import type { WebAppResult } from "../scanners/webapp";

export const SERVICE_TECH_PREFIX = "svc:";

/** The parts of a stored scan_results.results object this module reads. */
export type StoredResults = {
  fingerprint?: FingerprintResult | null;
  webapp?: WebAppResult | null;
  extended?: { networkExposure?: unknown } | null;
} | null;

export type ServiceObservation = {
  observation: TechObservation;
  /** "part:vendor:product" keys NVD criteria may name this service by. */
  cpeKeys: string[];
  /** "OpenSSH (port 22)": what an alert and the ledger call it. */
  label: string;
};

type StoredService = { port?: unknown; protocol?: unknown; product?: unknown; version?: unknown; cpe?: unknown; packagedBy?: unknown };

const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);

function networkExposure(results: StoredResults): { status: string | null; services: StoredService[] } {
  const ne = results?.extended?.networkExposure as { status?: unknown; serviceCves?: { services?: unknown } } | null | undefined;
  const services = ne?.serviceCves?.services;
  return {
    status: typeof ne?.status === "string" ? ne.status : null,
    services: Array.isArray(services) ? (services.filter((s) => s && typeof s === "object") as StoredService[]) : [],
  };
}

/** Each stored service with an application CPE, as one version observation. */
export function serviceObservations(results: StoredResults): ServiceObservation[] {
  const out: ServiceObservation[] = [];
  for (const s of networkExposure(results).services) {
    const cpe = str(s.cpe);
    const port = typeof s.port === "number" && Number.isInteger(s.port) ? s.port : null;
    if (!cpe || port === null) continue;
    const parsed = parseCpe(cpe);
    if (!parsed || parsed.part !== "a") continue;
    const key = `${parsed.vendor}:${parsed.product}`;
    const cpeKeys = [`a:${key}`, ...(CPE_ALIASES[key] ?? []).map((alias) => `a:${alias}`)];
    const product = str(s.product) ?? parsed.product;
    out.push({
      observation: {
        tech: `${SERVICE_TECH_PREFIX}a:${key}`,
        version: str(s.version),
        packagedBy: str(s.packagedBy),
        source: "fingerprint",
        reportedVulnerable: false,
      },
      cpeKeys,
      label: `${product} (port ${port})`,
    });
  }
  return out;
}

type Bound = "exact" | "startIncluding" | "startExcluding" | "endIncluding" | "endExcluding";
const BOUNDS: Bound[] = ["exact", "startIncluding", "startExcluding", "endIncluding", "endExcluding"];

function serviceRangeVerdict(version: string, range: VersionRange): "in" | "out" | "unknown" {
  let verdict: "in" | "out" | "unknown" = "in";
  for (const kind of BOUNDS) {
    const raw = range[kind];
    if (raw === undefined) continue;
    const c = compareVersions(version, raw);
    if (c === "unknown") {
      verdict = "unknown";
      continue;
    }
    const ok =
      kind === "exact" ? c === "eq" :
      kind === "startIncluding" ? c !== "lt" :
      kind === "startExcluding" ? c === "gt" :
      kind === "endIncluding" ? c !== "gt" :
      c === "lt";
    if (!ok) return "out";
  }
  return verdict;
}

/**
 * assessObservation for a network service. Banner versions carry OpenSSH-style
 * portable suffixes ("8.9p1") that the website version parser can't order, so
 * bounds are compared with cveIndex.ts's compareVersions, the comparator the
 * service-CVE check itself uses. Tiers follow assessObservation exactly.
 */
export function assessServiceObservation(obs: Pick<TechObservation, "version" | "packagedBy">, ranges: VersionRange[]): TechAssessment | null {
  if (ranges.length === 0) return null;
  if (!obs.version || !isOrderableVersion(obs.version)) return { tier: "possibly_affected", reason: "version_unknown" };
  let definite = false;
  let conditional = false;
  let straddles = false;
  for (const range of ranges) {
    const verdict = serviceRangeVerdict(obs.version, range);
    if (verdict === "in" && !range.conditional) definite = true;
    else if (verdict === "in" || (verdict === "unknown" && range.conditional)) conditional = true;
    else if (verdict === "unknown") straddles = true;
  }
  if (!definite && !conditional && !straddles) return null;
  if (obs.packagedBy) return { tier: "possibly_affected", reason: "distro_packaged" };
  if (definite) return { tier: "affected", reason: "version_in_range" };
  return { tier: "possibly_affected", reason: conditional ? "platform_specific" : "partial_version" };
}

const assess = (obs: TechObservation, ranges: VersionRange[]): TechAssessment | null =>
  obs.tech.startsWith(SERVICE_TECH_PREFIX) ? assessServiceObservation(obs, ranges) : assessObservation(obs, ranges);

export type HostInventory = { web: TechObservation[]; services: ServiceObservation[] };

/** Everything a stored scan says the host runs. */
export function hostInventory(results: StoredResults): HostInventory {
  return { web: collectTechInventory(results?.fingerprint, results?.webapp), services: serviceObservations(results) };
}

/** "part:vendor:product" → service techs, for buildCveTechRanges' extra CPEs. */
export function serviceCpeTechs(services: ServiceObservation[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const s of services) {
    for (const key of s.cpeKeys) {
      const list = out.get(key) ?? [];
      if (!list.includes(s.observation.tech)) list.push(s.observation.tech);
      out.set(key, list);
    }
  }
  return out;
}

export type CveRecords = { cveId: string; nvd: NvdCveRecord | null; osv: OsvVulnRecord[] };

/** One match, with the technology and ranges a recheck re-evaluates. */
export type StoredMatch = { match: ThreatMatch; tech: string; ranges: VersionRange[] };

/**
 * The CVEs that cover what this host runs: one match per CVE, the strongest
 * evidence among its web technologies and services (as matchHost does).
 */
export function matchStoredHost(inv: HostInventory, cves: CveRecords[]): StoredMatch[] {
  const extra = serviceCpeTechs(inv.services);
  // Labels go with each observation, not its technology: one product can be
  // seen on two ports, and the alert must name the port that matched.
  const observations: Array<{ obs: TechObservation; label: string | null }> = [
    ...inv.web.map((obs) => ({ obs, label: null })),
    ...inv.services.map((s) => ({ obs: s.observation, label: s.label })),
  ];
  const out: StoredMatch[] = [];
  for (const cve of cves) {
    const ranges = buildCveTechRanges(cve.cveId, cve.nvd, cve.osv, extra);
    let best: StoredMatch | null = null;
    for (const { obs, label } of observations) {
      const r = ranges.byTech.get(obs.tech);
      if (!r) continue;
      const a = assess(obs, r);
      if (!a) continue;
      if (best && !(best.match.tier === "possibly_affected" && a.tier === "affected")) continue;
      best = {
        tech: obs.tech,
        ranges: r,
        match: {
          cveId: cve.cveId,
          tech: obs.tech,
          product: label ?? productLabel(obs.tech),
          detectedVersion: obs.version,
          packagedBy: obs.packagedBy,
          tier: a.tier,
          reason: a.reason,
        },
      };
    }
    if (best) out.push(best);
  }
  return out;
}

export type RecheckVerdict =
  | { status: "confirmed"; tier: EvidenceTier; reason: MatchReason; product: string; detectedVersion: string | null }
  | { status: "cleared" }
  | { status: "unverified"; note: string };

/**
 * A recheck scan's verdict on one stored match. Confirmed when the fresh scan
 * still shows the technology inside the stored ranges; cleared only when the
 * check that would have seen it ran to completion and didn't.
 */
export function recheckVerdict(results: StoredResults, tech: string, ranges: VersionRange[] | null | undefined): RecheckVerdict {
  if (!Array.isArray(ranges) || ranges.length === 0) return { status: "unverified", note: "no stored version ranges to compare" };
  let candidates: Array<{ obs: TechObservation; product: string }>;
  if (tech.startsWith(SERVICE_TECH_PREFIX)) {
    const ne = networkExposure(results);
    if (ne.status !== "completed") return { status: "unverified", note: `the port and service check did not complete (${ne.status ?? "not run"})` };
    candidates = serviceObservations(results)
      .filter((s) => s.observation.tech === tech)
      .map((s) => ({ obs: s.observation, product: s.label }));
  } else {
    if (results?.fingerprint?.status !== "checked") return { status: "unverified", note: "the website fingerprint did not complete" };
    candidates = collectTechInventory(results.fingerprint, results.webapp)
      .filter((o) => o.tech === tech)
      .map((o) => ({ obs: o, product: productLabel(o.tech) }));
  }
  let best: RecheckVerdict | null = null;
  for (const c of candidates) {
    const a = assess(c.obs, ranges);
    if (!a) continue;
    if (best?.status === "confirmed" && !(best.tier === "possibly_affected" && a.tier === "affected")) continue;
    best = { status: "confirmed", tier: a.tier, reason: a.reason, product: c.product, detectedVersion: c.obs.version };
  }
  return best ?? { status: "cleared" };
}
