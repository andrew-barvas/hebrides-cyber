// What a vendor advisory says about a CVE, for the curator and the automatic
// public list (docs/THREAT-WATCH.md §20.10, §3.9). Pure, and safe to import in the browser: the
// admin Threats tab uses the labels, notes and filters below.
//
// The facts live in threat_advisory_facts (migration 102), which only the
// service role can read. They are never part of a published snapshot. The
// public pages show a chosen few of them through publicVulns.ts.

import { draftDue } from "./draftDue";
export const ADVISORY_FEEDS = ["msrc", "oracle", "nvd", "ncsc"] as const;
export type AdvisoryFeed = (typeof ADVISORY_FEEDS)[number];
export const FEED_LABELS: Record<AdvisoryFeed, string> = { msrc: "Microsoft", oracle: "Oracle", nvd: "NVD", ncsc: "NCSC" };

/** Why a candidate qualified for a draft (§20.3). */
export type AdvisorySignal = "exploited" | "critical" | "likely" | "vendor_alert" | "ncsc_alert";
export const SIGNAL_LABELS: Record<AdvisorySignal, string> = {
  exploited: "Reported as being exploited",
  critical: "Critical score, reachable over the network with no sign-in or user action",
  likely: "High score, and the vendor says exploitation is more likely",
  vendor_alert: "The vendor issued an out-of-band security alert",
  ncsc_alert: "The NCSC issued an alert",
};

export const EXPLOITABILITY = ["detected", "more_likely", "less_likely", "unlikely"] as const;
export type Exploitability = (typeof EXPLOITABILITY)[number];
export const EXPLOITABILITY_LABELS: Record<Exploitability, string> = {
  detected: "Exploitation detected",
  more_likely: "Exploitation more likely",
  less_likely: "Exploitation less likely",
  unlikely: "Exploitation unlikely",
};

/** One update that fixes the CVE, for the products it applies to. */
export type AdvisoryFix = {
  /** Digits only, without the "KB". */
  kb: string | null;
  build: string | null;
  restart: "yes" | "no" | "maybe" | null;
  products: string[];
};

/** The checked details of one advisory, beyond what the draft itself holds. */
export type AdvisoryFacts = {
  vector: string | null;
  publiclyDisclosed: boolean | null;
  exploitability: Exploitability | null;
  cwes: string[];
  /** Affected product names, capped; affectedTotal is how many the advisory lists. */
  affected: string[];
  affectedTotal: number;
  fixes: AdvisoryFix[];
  /** ISO time of the vendor's latest revision. */
  revisedAt: string | null;
};

export const NO_FACTS: AdvisoryFacts = {
  vector: null,
  publiclyDisclosed: null,
  exploitability: null,
  cwes: [],
  affected: [],
  affectedTotal: 0,
  fixes: [],
  revisedAt: null,
};

/** A stored row of threat_advisory_facts. */
export type AdvisoryFactRow = {
  cve_id: string;
  feed: AdvisoryFeed;
  /** The maker, on rows from NVD, which covers many. */
  vendor: string | null;
  /** The vulnerability's own title. Null on rows from before migration 110. */
  title: string | null;
  advisory_url: string;
  advisory_title: string;
  product: string | null;
  signal: AdvisorySignal;
  score: number | null;
  vector: string | null;
  exploited: boolean;
  publicly_disclosed: boolean | null;
  exploitability: Exploitability | null;
  cwes: string[];
  affected: string[];
  affected_total: number;
  fixes: AdvisoryFix[];
  disclosed_at: string | null;
  revised_at: string | null;
  retrieved_at: string;
};

// ---- CVSS vectors -------------------------------------------------------------------

/** The value of one CVSS vector metric (`AV`, `PR`, `UI`...), or null. */
export function vectorMetric(vector: string | null, metric: string): string | null {
  if (!vector) return null;
  for (const part of vector.split("/")) {
    const [k, v] = part.split(":");
    if (k === metric) return v ?? null;
  }
  return null;
}
export const isNetwork = (vector: string | null) => vectorMetric(vector, "AV") === "N";
/** Over the network, with no privileges and no user interaction: what gets mass-exploited. */
export const isRemoteUnauthenticated = (vector: string | null) => isNetwork(vector) && vectorMetric(vector, "PR") === "N" && vectorMetric(vector, "UI") === "N";

const REACH: Record<string, string> = { N: "over the network", A: "from the same network", L: "needs local access", P: "needs physical access" };
const SIGN_IN: Record<string, string> = { N: "no sign-in needed", L: "needs an ordinary account", H: "needs an administrator account" };

/** The vector in words: "over the network · no sign-in needed · no user action needed". Null when it says none of these. */
export function vectorInWords(vector: string | null): string | null {
  const ui = vectorMetric(vector, "UI");
  const parts = [
    REACH[vectorMetric(vector, "AV") ?? ""],
    SIGN_IN[vectorMetric(vector, "PR") ?? ""],
    ui === null ? undefined : ui === "N" ? "no user action needed" : "needs a user to do something",
  ].filter((p): p is string => Boolean(p));
  return parts.length > 0 ? parts.join(" · ") : null;
}

// ---- Sources ------------------------------------------------------------------------

const VENDOR_HOSTS: Array<[string, string]> = [
  ["microsoft.com", "Microsoft"],
  ["oracle.com", "Oracle"],
];
const KIND_NAMES: Record<string, string> = { cisa: "CISA", ncsc: "NCSC", nvd: "NVD", blog: "Briefing", vendor: "Vendor" };

/** The short name of a stored source: the vendor by its host, the others by kind. */
export function sourceName(s: { kind: string; url: string }): string {
  if (s.kind === "vendor") {
    let host = "";
    try {
      host = new URL(s.url).hostname;
    } catch {
      return KIND_NAMES.vendor;
    }
    const known = VENDOR_HOSTS.find(([h]) => host === h || host.endsWith(`.${h}`));
    if (known) return known[1];
  }
  return KIND_NAMES[s.kind] ?? s.kind;
}

// ---- What the curator should notice --------------------------------------------------

/** Plain notes on one CVE's facts: where the sources disagree, and where the feed lists no fix. */
export function factNotes(rows: AdvisoryFactRow[], kevDateAdded: string | null): string[] {
  const out: string[] = [];
  const label = (r: AdvisoryFactRow) => FEED_LABELS[r.feed];
  const scored = rows.filter((r) => r.score !== null);
  if (new Set(scored.map((r) => r.score)).size > 1) out.push(`Scores differ: ${scored.map((r) => `${label(r)} ${r.score!.toFixed(1)}`).join(", ")}.`);

  const saysYes = [...(kevDateAdded ? ["CISA"] : []), ...rows.filter((r) => r.exploited).map(label)];
  // Only Microsoft answers yes or no. Oracle's file has no such field, and an NCSC alert that doesn't mention it isn't a "no".
  if (saysYes.length > 0 && rows.some((r) => r.feed === "msrc" && !r.exploited)) out.push(`Reported as exploited by ${saysYes.join(" and ")}, but not by Microsoft.`);

  for (const r of rows) {
    if (r.feed === "msrc" && r.fixes.length === 0) out.push("Microsoft's feed lists no update for this. Read the advisory for what to do.");
  }
  return out;
}

// ---- The admin list --------------------------------------------------------------------

/** What the list shows for a threat, from its CVEs' facts. */
export type FactSummary = { score: number | null; exploited: boolean };

/** Highest score, and exploited when CISA or any feed says so. */
export function summariseFacts(rows: Array<Pick<AdvisoryFactRow, "score" | "exploited">>, kevDateAdded: string | null): FactSummary {
  const scores = rows.map((r) => r.score).filter((s): s is number => s !== null);
  return { score: scores.length > 0 ? Math.max(...scores) : null, exploited: kevDateAdded !== null || rows.some((r) => r.exploited) };
}

export type ListFilter = { text: string; source: string; exploitedOnly: boolean; sort: "newest" | "score" | "due" };
export const NO_FILTER: ListFilter = { text: "", source: "", exploitedOnly: false, sort: "newest" };

type Filterable = { name: string; slug: string; cves: string[]; sources: string[]; score: number | null; exploited: boolean; created_at?: string };

/** The list as filtered. "newest" keeps the server's order; "score" puts unscored threats last; "due" puts the drafts to review first at the top. */
export function filterThreats<T extends Filterable>(items: T[], f: ListFilter, now: Date = new Date()): T[] {
  const text = f.text.trim().toLowerCase();
  const kept = items.filter(
    (t) =>
      (!f.source || t.sources.includes(f.source)) &&
      (!f.exploitedOnly || t.exploited) &&
      (!text || [t.name, t.slug, ...t.cves].some((v) => v.toLowerCase().includes(text)))
  );
  if (f.sort === "due") {
    const left = (t: T) => (t.created_at ? draftDue({ ...t, created_at: t.created_at }, now).daysLeft : Infinity);
    return [...kept].sort((a, b) => left(a) - left(b));
  }
  return f.sort === "score" ? [...kept].sort((a, b) => (b.score ?? -1) - (a.score ?? -1)) : kept;
}
