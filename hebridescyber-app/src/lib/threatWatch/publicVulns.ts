// The server-side reader for the automatic vulnerability list on /threats
// (docs/superpowers/specs/2026-12-23-exploited-now-design.md): the list, the
// /threats/cve-... pages, the RSS feed and the sitemap. It joins CISA's list
// (exploited_vulnerabilities) with what Microsoft, Oracle, NVD and the NCSC say
// (threat_advisory_facts). Service role, because neither table has an RLS
// policy, so only the fields named below leave the server. Pages never call a
// feed: they read what the six-hourly job stored.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { readAllRows } from "../pagedRead";
import { CRITICAL_SCORE } from "./advisoryFeeds";
import { FEED_LABELS, isRemoteUnauthenticated, type AdvisoryFactRow, type AdvisoryFeed, type AdvisoryFix, type Exploitability } from "./advisoryFacts";
import { readThreatSwitches, threatWatchEnabled } from "./config";
import { cached, PUBLIC_PAGES_SWITCH, type AdvisoriesResult, type PublicAdvisory } from "./publicAdvisories";
import { readMovements } from "./likelihood";
import type { Movement } from "./likelihoodText";
import type { ListItem } from "./vulnFilter";
import { kindOf } from "./vulnKinds";
import { hoursSince, readRun, RUN_JOBS, STALE_AFTER_HOURS } from "./watermark";

/** How long an entry stays on the list. Its own page stays up. */
export const LIST_DAYS = 60;
/** Stands in for the product when no source names one. */
export const UNNAMED_PRODUCT = "the software it names";
const DAY_MS = 24 * 60 * 60 * 1000;
const KEV_COLUMNS = "cve_id, vendor, product, name, description, date_added, ransomware, vendor_links, cwes, epss";
const FACT_COLUMNS = "cve_id, feed, vendor, title, advisory_url, product, score, vector, exploited, exploitability, affected, affected_total, fixes, disclosed_at, created_at, cwes, epss";
const CVE_SLUG = /^cve-\d{4}-\d{4,}$/;

export type VendorFacts = {
  feed: AdvisoryFeed;
  /** The maker, for NVD's records of many. */
  vendor: string | null;
  url: string;
  exploited: boolean;
  exploitability: Exploitability | null;
  /** Over the network, with no sign-in and no user action. */
  remote: boolean;
  affected: string[];
  affectedTotal: number;
  fixes: AdvisoryFix[];
};
export type PublicVuln = {
  cveId: string;
  vendor: string | null;
  product: string;
  name: string;
  kind: string;
  /** YYYY-MM-DD: the day CISA added it, or else the day the vendor published it. */
  date: string;
  exploited: boolean;
  ransomware: boolean;
  score: number | null;
  sources: Array<"cisa" | AdvisoryFeed>;
  /** CISA's own words, quoted on the page. */
  description: string | null;
  /** Weakness types as the sources state them. Empty when none does. */
  cwes: string[];
  /** FIRST's EPSS score, 0 to 1. Null when we have none. */
  epss: number | null;
  /** How it has moved lately, on the flaw's own page. */
  epssMoved?: Movement;
  vendorLinks: string[];
  vendorFacts: VendorFacts[];
};
export type VulnList = { vulns: PublicVuln[]; lastCheckedAt: string | null; lastCheckFailed: boolean };

type KevRow = { cve_id: string; vendor: string | null; product: string; name: string | null; description: string | null; date_added: string; ransomware: boolean; vendor_links: string[] | null; cwes?: string[] | null; epss?: number | string | null };
type FactRow = Pick<AdvisoryFactRow, "cve_id" | "feed" | "vendor" | "title" | "advisory_url" | "product" | "score" | "vector" | "exploited" | "exploitability" | "affected" | "affected_total" | "fixes" | "disclosed_at"> & { created_at: string; cwes?: string[] | null; epss?: number | string | null };

const factDate = (f: Pick<FactRow, "disclosed_at" | "created_at">) => f.disclosed_at ?? f.created_at.slice(0, 10);

/** Pure: one entry per CVE. CISA's date and words win; the vendor adds the score, versions and updates. */
export function mergeVulns(kev: KevRow[], facts: FactRow[]): PublicVuln[] {
  const factsByCve = new Map<string, FactRow[]>();
  for (const f of facts) factsByCve.set(f.cve_id, [...(factsByCve.get(f.cve_id) ?? []), f]);
  const kevByCve = new Map(kev.map((k) => [k.cve_id, k]));
  return [...new Set([...kevByCve.keys(), ...factsByCve.keys()])].map((cveId) => {
    const k = kevByCve.get(cveId);
    // A vendor's own advisory, then what NVD holds, then an NCSC alert about it.
    const last = (x: FactRow) => (x.feed === "ncsc" ? 2 : x.feed === "nvd" ? 1 : 0);
    const fs = (factsByCve.get(cveId) ?? []).sort((a, b) => last(a) - last(b));
    const f = fs[0];
    const product = k?.product ?? fs.find((x) => x.product)?.product ?? UNNAMED_PRODUCT;
    const scores = fs.map((x) => (x.score === null ? null : Number(x.score))).filter((s): s is number => s !== null);
    // Oracle's titles are only "CVE-... in <product>", which says nothing more.
    const title = k?.name ?? fs.map((x) => x.title).find((t) => t && !/^CVE-/i.test(t)) ?? null;
    return {
      cveId,
      vendor: k?.vendor ?? (f && f.feed !== "ncsc" ? (f.vendor ?? FEED_LABELS[f.feed]) : null),
      product,
      name: title ?? `${product} vulnerability`,
      kind: kindOf(title).id,
      date: k?.date_added ?? factDate(f),
      exploited: Boolean(k) || fs.some((x) => x.exploited),
      ransomware: k?.ransomware ?? false,
      score: scores.length > 0 ? Math.max(...scores) : null,
      sources: [...(k ? (["cisa"] as const) : []), ...fs.map((x) => x.feed)],
      description: k?.description ?? null,
      cwes: [...new Set([...(k?.cwes ?? []), ...fs.flatMap((x) => x.cwes ?? [])])].sort((a, b) => Number(a.slice(4)) - Number(b.slice(4))),
      epss: [k?.epss, ...fs.map((x) => x.epss)].filter((e) => e !== null && e !== undefined).map(Number)[0] ?? null,
      vendorLinks: (k?.vendor_links ?? []).filter((url) => !fs.some((x) => x.advisory_url === url)),
      vendorFacts: fs.map((x) => ({
        feed: x.feed,
        vendor: x.vendor ?? null,
        url: x.advisory_url,
        exploited: x.exploited,
        exploitability: x.exploitability,
        remote: isRemoteUnauthenticated(x.vector),
        affected: x.affected ?? [],
        affectedTotal: x.affected_total,
        fixes: x.fixes ?? [],
      })),
    };
  });
}

export const vulnSlug = (cveId: string) => cveId.toLowerCase();
export const isCveSlug = (slug: string) => CVE_SLUG.test(slug);

/** True only when the public pages are on and this list's own switch is readable and on. */
export async function autoListEnabled(supabase: SupabaseClient, env: Record<string, string | undefined> = process.env): Promise<boolean> {
  return (await publicSwitches(supabase, env))?.list ?? false;
}

/** Whether the pages and this list are on; null when the switches can't be read. */
export async function publicSwitches(supabase: SupabaseClient, env: Record<string, string | undefined> = process.env): Promise<{ pages: boolean; list: boolean } | null> {
  if (!threatWatchEnabled(env)) return { pages: false, list: false };
  const off = await readThreatSwitches(supabase);
  if (!off) return null;
  const pages = !off.has(PUBLIC_PAGES_SWITCH);
  return { pages, list: pages && !off.has("threat_watch.auto_list") };
}

type Read = { data: unknown; error: { message: string; code?: string } | null };
/** The rows, or none when the table or column isn't there yet (migrations 102 and 110). Any other failure throws. */
function rowsOf<T>(r: Read): T[] {
  if (r.error) {
    if (isMissingSchemaError(r.error)) return [];
    throw new Error(r.error.message);
  }
  return (r.data ?? []) as T[];
}
async function attempt<T>(read: () => Promise<T>): Promise<AdvisoriesResult<T>> {
  try {
    return { ok: true, value: await read() };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

/** The last LIST_DAYS days, newest first, with when CISA's list was last checked. */
export function listVulns(supabase: SupabaseClient): Promise<AdvisoriesResult<VulnList>> {
  return cached("vulns", () =>
    attempt(async () => {
      const cutoff = new Date(Date.now() - LIST_DAYS * DAY_MS).toISOString().slice(0, 10);
      const [kev, facts, cisaRun, vendorRun] = await Promise.all([
        supabase.from("exploited_vulnerabilities").select(KEV_COLUMNS).gte("date_added", cutoff).order("date_added", { ascending: false }).limit(1000),
        supabase.from("threat_advisory_facts").select(FACT_COLUMNS).order("retrieved_at", { ascending: false }).limit(1000),
        readRun(supabase, RUN_JOBS.exploitedList),
        readRun(supabase, RUN_JOBS.vendorAdvisories),
      ]);
      const vulns = mergeVulns(rowsOf<KevRow>(kev), rowsOf<FactRow>(facts))
        .filter((v) => v.date >= cutoff)
        .sort((a, b) => b.date.localeCompare(a.date) || b.cveId.localeCompare(a.cveId));
      return { vulns, lastCheckedAt: cisaRun.row?.last_success_at ?? null, lastCheckFailed: Boolean(cisaRun.row?.last_error || vendorRun.row?.last_error) };
    })
  );
}

/** One entry by its page address: null for anything but a CVE we hold. */
export async function loadVuln(supabase: SupabaseClient, slug: string): Promise<AdvisoriesResult<PublicVuln | null>> {
  if (!isCveSlug(slug)) return { ok: true, value: null };
  const cveId = slug.toUpperCase();
  return cached(`vuln:${slug}`, () =>
    attempt(async () => {
      const [kev, facts] = await Promise.all([
        supabase.from("exploited_vulnerabilities").select(KEV_COLUMNS).eq("cve_id", cveId).limit(1),
        supabase.from("threat_advisory_facts").select(FACT_COLUMNS).eq("cve_id", cveId).limit(10),
      ]);
      const vuln = mergeVulns(rowsOf<KevRow>(kev), rowsOf<FactRow>(facts))[0] ?? null;
      if (!vuln) return null;
      const moved = (await readMovements(supabase, new Map([[cveId, vuln.epss]]))).get(cveId);
      return moved ? { ...vuln, epssMoved: moved } : vuln;
    })
  );
}

/** Every entry's CVE and date, for the sitemap: older pages stay up after they leave the list. */
export function allVulnLinks(supabase: SupabaseClient): Promise<AdvisoriesResult<Array<{ cveId: string; date: string }>>> {
  return cached("vuln-links", () =>
    attempt(async () => {
      const [kev, facts] = await Promise.all([
        readAllRows<{ id: string; cve_id: string; date_added: string }>(() => supabase.from("exploited_vulnerabilities").select("id, cve_id, date_added")),
        readAllRows<{ id: string; cve_id: string; disclosed_at: string | null; created_at: string }>(() => supabase.from("threat_advisory_facts").select("id, cve_id, disclosed_at, created_at")),
      ]);
      const dates = new Map<string, string>();
      for (const f of facts.ok ? facts.rows : rowsOf<never>({ data: null, error: facts.error })) dates.set(f.cve_id, factDate(f));
      for (const k of kev.ok ? kev.rows : rowsOf<never>({ data: null, error: kev.error })) dates.set(k.cve_id, k.date_added);
      return [...dates].map(([cveId, date]) => ({ cveId, date }));
    })
  );
}

/** CVE → the slug of our own published advisory for it, which is fuller than an automatic entry. */
export function reviewedByCve(advisories: PublicAdvisory[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const a of advisories) if (a.status === "published") for (const c of a.cves) if (!out.has(c.cveId)) out.set(c.cveId, a.slug);
  return out;
}

/** The products NVD lists, without their versions. A name past the second isn't in the entry's own. */
const alsoAffects = (v: PublicVuln): string => [...new Set(v.vendorFacts.filter((f) => f.feed === "nvd").flatMap((f) => f.affected.map((a) => a.replace(/ (?:before |up to )?v?\d.*$/, ""))))].join(" ").slice(0, 300);

/** What the browser needs to list and filter an entry. */
export function vulnItem(v: PublicVuln, reviewed: Map<string, string> = new Map()): ListItem {
  const also = alsoAffects(v);
  return {
    ...(also && { also }),
    key: v.cveId,
    href: `/threats/${reviewed.get(v.cveId) ?? vulnSlug(v.cveId)}`,
    cves: [v.cveId],
    product: v.product,
    vendor: v.vendor,
    name: v.name,
    kind: v.kind,
    date: v.date,
    exploited: v.exploited,
    ransomware: v.ransomware,
    critical: v.score !== null && v.score >= CRITICAL_SCORE,
    score: v.score,
    cwes: v.cwes,
    epss: v.epss,
    sources: v.sources,
  };
}

/** Should the page warn that the list may be out of date? */
export function listIsLate(list: Pick<VulnList, "lastCheckedAt" | "lastCheckFailed">, now: Date): boolean {
  const h = hoursSince(list.lastCheckedAt, now);
  return list.lastCheckFailed || h === null || h >= STALE_AFTER_HOURS;
}
