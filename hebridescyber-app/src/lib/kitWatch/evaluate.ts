// Kit Watch: checks one declared item against CISA's Known Exploited
// Vulnerabilities (KEV) list and endoflife.date.
//
// KEV matching reuses the CPE → CVE index the device agent uses (cveIndex.ts):
// the index answers which CVEs an item's version is inside the range of, and
// only those on the KEV list count. That covers every KEV entry, however old.
// The 6-hourly emerging-threat job additionally matches brand-new KEV
// additions straight from NVD (emergingThreatAlerts.ts → kitObservations()),
// so a fresh one doesn't wait for the nightly index sync.
//
// EVIDENCE RULES (CLAUDE.md rule 7). A check that couldn't run is "error",
// never "checked": "no known actively exploited issues" is only ever said
// after the index compared the version. Without a version, or with a model
// NVD has never heard of, the item says what is missing instead.
import type { CveIndex, CveIndexStore, CpePart } from "@/lib/cveIndex";
import { evaluateVersion, verdictFor, type EolEntry, type EolVerdict } from "@/lib/scanners/endOfLife";
import type { KevIndex } from "@/lib/scanners/threatIntel";
import type { EvidenceTier, MatchReason } from "@/lib/emergingThreats";
import type { TechObservation } from "@/lib/scanners/techInventory";
import { catalogueEntry, cleanVersion, cpesFor, normaliseVersion, type KitCatalogueEntry, type KitCpe } from "./catalogue";

export type KitCheckStatus = "pending" | "checked" | "version_needed" | "model_unknown" | "not_checked" | "error";

export type KitItem = {
  id: string;
  owner: string;
  catalogue_id: string | null;
  other_name: string | null;
  label: string | null;
  model: string | null;
  version: string | null;
};

export type KitEolState = {
  product: string;
  cycle: string;
  state: EolVerdict["state"];
  eolDate: string | null;
};

export type KitKevMatch = {
  cveId: string;
  tier: EvidenceTier;
  reason: MatchReason;
  vulnerabilityName: string | null;
  dateAdded: string | null;
  ransomware: boolean;
};

export type KitEvaluation = {
  status: Exclude<KitCheckStatus, "pending">;
  note: string | null;
  matches: KitKevMatch[];
  /** null: no end-of-life data applies; undefined: the lookup failed, keep the last verdict. */
  eol: KitEolState | null | undefined;
};

export type EvaluateDeps = {
  cveIndex: CveIndex | null;
  /** How many criteria the index holds for a product, to tell "unknown model" from "no flaws". */
  criteriaCount: ((vendor: string, product: string) => Promise<number>) | null;
  kev: KevIndex;
  fetchEolProduct: (product: string) => Promise<EolEntry[] | null>;
  now: Date;
};

/** The name we show for an item: the customer's label, else the catalogue name, else their free text. */
export function kitItemName(item: Pick<KitItem, "label" | "catalogue_id" | "other_name">): string {
  if (item.label) return item.label;
  return catalogueEntry(item.catalogue_id)?.name ?? item.other_name ?? "Unnamed item";
}

/** "Office firewall (Fortinet FortiGate firewall (FortiOS))" is noise: the product as alerts name it. */
export function kitProductName(item: Pick<KitItem, "catalogue_id" | "other_name" | "model">): string {
  const entry = catalogueEntry(item.catalogue_id);
  const base = entry?.name ?? item.other_name ?? "Unnamed item";
  return item.model && entry?.model ? `${base}, model ${item.model}` : base;
}

// ---- End of life -----------------------------------------------------------------------

export function eolVerdictFor(entry: KitCatalogueEntry, version: string | null, entries: EolEntry[], now: Date): EolVerdict | null {
  if (!entry.eol) return null;
  if (entry.eol.cycle === "fixed") {
    const fixed = entry.eol.value;
    const hit = entries.find((e) => String(e.cycle).toLowerCase() === fixed);
    return hit ? verdictFor(hit, now) : null;
  }
  if (!version) return null;
  return evaluateVersion(entries, cleanVersion(version), now);
}

function toEolState(product: string, v: EolVerdict): KitEolState {
  return { product, cycle: v.cycle, state: v.state, eolDate: v.state === "supported" ? null : v.eolDate };
}

// ---- KEV --------------------------------------------------------------------------------

type KevOutcome =
  | { kind: "checked"; matches: KitKevMatch[] }
  | { kind: "version_needed" | "model_unknown" | "not_checked" | "error"; note: string };

function kevMatch(kev: KevIndex, cveId: string, tier: EvidenceTier, reason: MatchReason): KitKevMatch | null {
  const entry = kev.get(cveId);
  if (!entry) return null;
  return { cveId, tier, reason, vulnerabilityName: entry.vulnerabilityName ?? null, dateAdded: entry.dateAdded ?? null, ransomware: entry.ransomware };
}

async function checkKev(entry: KitCatalogueEntry, item: KitItem, deps: EvaluateDeps): Promise<KevOutcome> {
  if (entry.cpes.length === 0 && !entry.model) {
    return { kind: "not_checked", note: entry.notChecked ?? "We can't check this item against the known-exploited list automatically." };
  }
  if (entry.model && !item.model?.trim()) {
    return { kind: "version_needed", note: `Add the ${entry.model.label.toLowerCase()}: this maker publishes flaws per model, so we can't check it without one.` };
  }
  const cpes = cpesFor(entry, item.model);
  if (!cpes || cpes.length === 0) {
    return { kind: "model_unknown", note: `"${item.model}" doesn't look like a ${entry.vendor} model name. Enter it as printed on the device's label, for example ${entry.model?.placeholder}.` };
  }
  const version = normaliseVersion(entry, item.version);
  if (!version) {
    return { kind: "version_needed", note: `Add the ${entry.version.label.toLowerCase()} so we can check it against the flaws attackers are actively exploiting.` };
  }
  if (!deps.cveIndex) return { kind: "error", note: "Our vulnerability index couldn't be opened, so this wasn't checked. We'll try again within six hours." };

  if (entry.model && deps.criteriaCount) {
    const modelCpes = cpes.filter((c) => !entry.cpes.includes(c));
    let known = 0;
    try {
      for (const c of modelCpes) known += await deps.criteriaCount(c.vendor, unescape(c.product));
    } catch {
      return { kind: "error", note: "Our vulnerability index couldn't be read, so this wasn't checked. We'll try again within six hours." };
    }
    if (known === 0) {
      return {
        kind: "model_unknown",
        note: `We couldn't find the ${entry.vendor} ${item.model} in NVD's vulnerability data. Check the model as printed on the device's label; if it's right, NVD has no version-specific flaws on file for it.`,
      };
    }
  }

  const byCve = new Map<string, KitKevMatch>();
  const keep = (m: KitKevMatch | null) => {
    if (!m) return;
    const seen = byCve.get(m.cveId);
    if (!seen || (seen.tier === "possibly_affected" && m.tier === "affected")) byCve.set(m.cveId, m);
  };
  for (const cpe of cpes) {
    const result = await deps.cveIndex.lookup({ vendor: cpe.vendor, product: unescape(cpe.product), part: cpe.part as CpePart, version });
    if (result.status === "error") return { kind: "error", note: "Our vulnerability index couldn't be read, so this wasn't checked. We'll try again within six hours." };
    if (result.status === "unordered_version") {
      return { kind: "version_needed", note: `We can't compare "${item.version}" with the vulnerable versions. Enter it as numbers, for example ${entry.version.placeholder}.` };
    }
    if (result.status !== "checked") continue;
    for (const m of result.matches) keep(kevMatch(deps.kev, m.cveId, m.conditional ? "possibly_affected" : "affected", m.conditional ? "platform_specific" : "version_in_range"));
    for (const id of result.undetermined) keep(kevMatch(deps.kev, id, "possibly_affected", "partial_version"));
  }
  const matches = [...byCve.values()].sort((a, b) => (b.dateAdded ?? "").localeCompare(a.dateAdded ?? "") || a.cveId.localeCompare(b.cveId));
  return { kind: "checked", matches };
}

/** CPE escapes ("\\&", "\\/") are how NVD writes a product; the index stores it without them. */
function unescape(product: string): string {
  return product.replace(/\\(.)/g, "$1");
}

// ---- The evaluation ---------------------------------------------------------------------

export async function evaluateKitItem(item: KitItem, deps: EvaluateDeps): Promise<KitEvaluation> {
  const entry = catalogueEntry(item.catalogue_id);
  if (!entry) {
    return {
      status: "not_checked",
      note: "Not in our catalogue yet, so we can't check it automatically. We review free-text items and map them by hand; you can also edit it to pick a catalogue entry.",
      matches: [],
      eol: null,
    };
  }

  const kev = await checkKev(entry, item, deps);

  let eol: KitEvaluation["eol"] = null;
  let eolNote: string | null = null;
  if (entry.eol) {
    const entries = await deps.fetchEolProduct(entry.eol.product);
    if (!entries) {
      eol = undefined;
      eolNote = "We couldn't reach endoflife.date to check the support dates; we'll try again within six hours.";
    } else {
      const verdict = eolVerdictFor(entry, item.version, entries, deps.now);
      eol = verdict ? toEolState(entry.eol.product, verdict) : null;
      if (!verdict && entry.eol.cycle === "version" && item.version) {
        eolNote = `We couldn't place version "${item.version}" in the vendor's support calendar.`;
      }
    }
  }

  const note = (main: string | null) => [main, eolNote].filter(Boolean).join(" ") || null;
  if (kev.kind === "checked") return { status: "checked", note: note(null), matches: kev.matches, eol };
  // An item we can only check for end of life is "checked" once that check ran.
  if (kev.kind === "not_checked" && entry.eol && eol !== undefined && (entry.eol.cycle === "fixed" || item.version)) {
    return { status: "checked", note: note(kev.note), matches: [], eol };
  }
  if (kev.kind === "not_checked" && entry.eol && !item.version && entry.eol.cycle === "version") {
    return { status: "version_needed", note: note(`Add the ${entry.version.label.toLowerCase()} so we can check its support dates.`), matches: [], eol };
  }
  return { status: kev.kind, note: note(kev.note), matches: [], eol };
}

// ---- Fresh KEV additions (the 6-hourly NVD path) -----------------------------------------

export const KIT_TECH_PREFIX = "kit:";

/** The emerging-threat matcher's view of an item: one observation, keyed by item id. */
export function kitObservation(item: KitItem): { observation: TechObservation; cpes: KitCpe[] } | null {
  const entry = catalogueEntry(item.catalogue_id);
  if (!entry) return null;
  const cpes = cpesFor(entry, item.model);
  if (!cpes || cpes.length === 0) return null;
  return {
    observation: {
      tech: `${KIT_TECH_PREFIX}${item.id}`,
      version: normaliseVersion(entry, item.version),
      packagedBy: null,
      source: "fingerprint",
      reportedVulnerable: false,
    },
    cpes,
  };
}

/** "part:vendor:product" → item techs, for buildCveTechRanges' extra CPEs. */
export function kitCpeTechs(items: KitItem[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const item of items) {
    const obs = kitObservation(item);
    if (!obs) continue;
    for (const c of obs.cpes) {
      const key = `${c.part}:${c.vendor}:${c.product}`;
      out.set(key, [...(out.get(key) ?? []), obs.observation.tech]);
    }
  }
  return out;
}

/** A store wrapper that counts criteria per product, sharing the index's reads. */
export function countingStore(store: CveIndexStore): { store: CveIndexStore; criteriaCount: (vendor: string, product: string) => Promise<number> } {
  const cache = new Map<string, ReturnType<CveIndexStore["readMatches"]>>();
  const read = (vendor: string, product: string) => {
    const key = `${vendor}:${product}`;
    let p = cache.get(key);
    if (!p) {
      p = store.readMatches(vendor, product);
      p.catch(() => cache.delete(key));
      cache.set(key, p);
    }
    return p;
  };
  return {
    store: { readState: () => store.readState(), readMatches: read, readRecords: (ids) => store.readRecords(ids) },
    criteriaCount: async (vendor, product) => (await read(vendor.toLowerCase(), product.toLowerCase())).length,
  };
}
