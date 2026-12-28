// Threat Watch catalogue job (docs/THREAT-WATCH.md §4.1, §10). Runs inside
// the 6-hourly emerging-threat run (src/scripts/check-emerging-threats.ts),
// right after E-68's KEV check, when THREAT_WATCH_ENABLED is on.
//
// 1. Adds the starter threats (starters.ts) that are missing, by slug, and
//    brings a stored starter's rules up to date while no curator has
//    changed them (upgradeStarterRules).
// 2. Drafts a threat (origin kev_auto) for each KEV addition in the run's
//    window whose CVE isn't in the catalogue yet, with rules from the same
//    NVD/OSV ranges E-68 used. A draft whose CVE NVD hadn't analysed yet gains
//    its rules on a later run. Drafts never reach the board; a curator
//    publishes the few that matter. E-68 alerts carry on for every entry.
//    A CVE first drafted from a vendor advisory (advisoryJob.ts, §20) isn't
//    drafted again: that draft gains the CISA source and its NVD rules.
// 3. Refreshes KEV, EPSS and the public-exploit-code signal on the CVEs of
//    every draft and published threat. A source that can't be read leaves the
//    stored values alone: unknown is never "no".
//
// Idempotent: the slug is unique and existing CVEs are skipped, so a re-run
// (or two overlapping runs) adds nothing twice.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { readAllRows } from "../pagedRead";
import type { CveTechRanges, KevAddition } from "../emergingThreats";
import { recordLikelihood, scoresOf } from "./likelihood";
import type { EpssIndex, ExploitDbIndex, KevIndex, PocIndex } from "../scanners/threatIntel";
import { z } from "zod";
import { stableJson } from "./assets";
import { kevDraft, matchRuleSchema, rulesFromRanges, threatDraftSchema, type MatchRule } from "./catalogue";
import { readThreatSwitches } from "./config";
import { STARTER_NOTE, STARTER_THREATS } from "./starters";
import { createDraft, loadThreatForAdmin, publishThreat, saveDraft } from "./store";

const SOURCE = "check-emerging-threats";

export type KevCandidate = { kev: KevAddition; ranges: CveTechRanges | null };

export type IntelSources = {
  kev: KevIndex | null;
  loadEpss: (cveIds: string[]) => Promise<EpssIndex | null>;
  loadExploitDb: () => Promise<ExploitDbIndex | null>;
  loadPocIndex: () => Promise<PocIndex | null>;
};

export type CatalogueSummary = {
  startersAdded: string[];
  /** Starters whose rules were brought up to date (republished when published). */
  startersUpdated: string[];
  /** Starters with newer rules that were left alone, and why. */
  startersHeld: string[];
  drafted: string[];
  rulesAdded: string[];
  /** Vendor-advisory drafts that KEV has now listed: given the CISA source (§20.5). */
  kevEnriched: string[];
  intelRefreshed: number;
  /** A source that couldn't be read this run: its fields were left as they were. */
  intelWarnings: string[];
  skipped: string | null;
  migrationPending: boolean;
  errors: string[];
};

const emptySummary = (): CatalogueSummary => ({
  startersAdded: [],
  startersUpdated: [],
  startersHeld: [],
  drafted: [],
  rulesAdded: [],
  kevEnriched: [],
  intelRefreshed: 0,
  intelWarnings: [],
  skipped: null,
  migrationPending: false,
  errors: [],
});

export async function ensureStarterThreats(supabase: SupabaseClient, now: Date, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  const slugs = STARTER_THREATS.map((s) => s.draft.slug);
  const { data, error } = await supabase.from("threats").select("slug").in("slug", slugs);
  if (error) {
    if (isMissingSchemaError(error)) summary.migrationPending = true;
    else summary.errors.push(`starter threats: ${error.message}`);
    return;
  }
  const have = new Set(((data ?? []) as Array<{ slug: string }>).map((r) => r.slug));
  for (const starter of STARTER_THREATS) {
    if (have.has(starter.draft.slug)) continue;
    if (dryRun) {
      summary.startersAdded.push(starter.draft.slug);
      continue;
    }
    const draft = threatDraftSchema.parse(starter.draft);
    const created = await createDraft(supabase, draft, null, { source: "starter" });
    if (!created.ok) {
      summary.errors.push(`starter ${draft.slug}: ${created.error}`);
      continue;
    }
    if (starter.publish) {
      const published = await publishThreat(supabase, created.id, null, STARTER_NOTE, { now, source: "starter" });
      if (!published.ok) summary.errors.push(`starter ${draft.slug}: drafted but not published: ${published.error}`);
    }
    summary.startersAdded.push(draft.slug);
  }
}

export const STARTER_RULES_NOTE = "Starter rules updated: the device agent now reports the facts these rules read (.NET updates, Java runtimes, CPU features, HTTP.sys).";

const rulesKey = (rules: unknown): string => stableJson(z.array(matchRuleSchema).parse(rules) as MatchRule[]);

/**
 * A starter stored by an earlier release keeps the rules it was seeded with:
 * ensureStarterThreats only adds missing ones. This brings its rules up to
 * the current starters.ts set, but only when they are still exactly a set an
 * earlier release shipped (StarterThreat.previousRules), so a curator's rule
 * edits are never overwritten. A published starter is republished as a new
 * version, which re-evaluates every account; a draft is saved and stays a
 * draft; a retired one, or a published one with unpublished edits, is left
 * alone. Idempotent: afterwards its rules match the current set.
 */
export async function upgradeStarterRules(supabase: SupabaseClient, now: Date, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  const slugs = STARTER_THREATS.map((s) => s.draft.slug);
  const { data, error } = await supabase.from("threats").select("id, slug, status").in("slug", slugs);
  if (error) {
    if (isMissingSchemaError(error)) summary.migrationPending = true;
    else summary.errors.push(`starter rules: ${error.message}`);
    return;
  }
  const rows = Array.isArray(data) ? (data as Array<{ id?: string; slug: string; status?: string }>) : [];
  for (const starter of STARTER_THREATS) {
    const row = rows.find((r) => r.slug === starter.draft.slug);
    if (!row?.id || !starter.previousRules || row.status === "retired") continue;
    const slug = starter.draft.slug;
    const target = threatDraftSchema.parse(starter.draft).rules;
    const loaded = await loadThreatForAdmin(supabase, row.id);
    if (!loaded.ok) {
      summary.errors.push(`starter ${slug}: couldn't load it to update its rules: ${loaded.error}`);
      continue;
    }
    const stored = rulesKey(loaded.draft.rules);
    if (stored === rulesKey(target)) continue;
    if (!starter.previousRules.some((prev) => rulesKey(prev) === stored)) continue; // a curator's rules
    const published = loaded.row.status === "published";
    const lastPublished = loaded.versions[0]?.published_at;
    if (published && lastPublished && Date.parse(loaded.row.updated_at) - Date.parse(lastPublished) > 5_000) {
      summary.startersHeld.push(`${slug}: it has unpublished edits; publish or discard them and the next run updates its rules`);
      continue;
    }
    if (dryRun) {
      summary.startersUpdated.push(slug);
      continue;
    }
    const saved = await saveDraft(supabase, row.id, { ...loaded.draft, rules: target });
    if (!saved.ok) {
      summary.errors.push(`starter ${slug}: couldn't save its new rules: ${saved.error}`);
      continue;
    }
    if (published) {
      const out = await publishThreat(supabase, row.id, null, STARTER_RULES_NOTE, { now, source: "starter" });
      if (!out.ok) {
        summary.errors.push(`starter ${slug}: new rules saved but not published: ${out.error}`);
        continue;
      }
    }
    summary.startersUpdated.push(slug);
  }
}

export async function seedKevDrafts(supabase: SupabaseClient, candidates: KevCandidate[], now: Date, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  if (candidates.length === 0) return;
  const ids = candidates.map((c) => c.kev.cveId);
  const { data, error } = await supabase.from("threat_cves").select("threat_id, cve_id, threats(origin, status)").in("cve_id", ids);
  if (error) {
    if (isMissingSchemaError(error)) summary.migrationPending = true;
    else summary.errors.push(`KEV drafts: ${error.message}`);
    return;
  }
  type Existing = { threat_id: string; cve_id: string; threats: { origin: string; status: string } | null };
  const existing = new Map(((data ?? []) as unknown as Existing[]).map((r) => [r.cve_id, r]));
  const today = now.toISOString().slice(0, 10);

  for (const c of candidates) {
    const found = existing.get(c.kev.cveId);
    if (found) {
      const draft = found.threats?.status === "draft" ? found.threats.origin : null;
      // A KEV draft created before NVD analysed the CVE, or a vendor-advisory
      // draft (§20.5, which never has NVD rules): add the rules now, once.
      if ((draft === "kev_auto" || draft === "advisory_auto") && c.ranges) {
        await addMissingRules(supabase, found.threat_id, c, summary, dryRun);
      }
      // KEV has now listed a CVE first drafted from a vendor advisory: the same
      // draft gains the CISA source, rather than a second draft being made.
      if (draft === "advisory_auto") await addKevSource(supabase, found.threat_id, c, today, summary, dryRun);
      continue;
    }
    const d = kevDraft(c.kev, c.ranges, today);
    if (dryRun) {
      summary.drafted.push(c.kev.cveId);
      continue;
    }
    // ignoreDuplicates on the unique slug: an overlapping run's insert wins and this one adds nothing.
    const { data: inserted, error: insertError } = await supabase
      .from("threats")
      .upsert(d.threat, { onConflict: "slug", ignoreDuplicates: true })
      .select("id");
    if (insertError) {
      summary.errors.push(`${c.kev.cveId}: could not draft: ${insertError.message}`);
      continue;
    }
    const id = ((inserted ?? []) as Array<{ id: string }>)[0]?.id;
    if (!id) continue;
    const writes = await Promise.all([
      supabase.from("threat_cves").insert({ threat_id: id, ...d.cve }),
      supabase.from("threat_sources").insert({ threat_id: id, ...d.source }),
      d.rules.length > 0 ? supabase.from("threat_match_rules").insert(d.rules.map((rule, position) => ({ threat_id: id, rule, position }))) : Promise.resolve({ error: null }),
    ]);
    const failed = writes.find((w) => w.error)?.error;
    if (failed) {
      summary.errors.push(`${c.kev.cveId}: drafted but not complete: ${failed.message}`);
      continue;
    }
    summary.drafted.push(c.kev.cveId);
    await logAuditEvent(supabase, {
      actorId: null,
      ownerId: null,
      action: "threat.drafted",
      resourceType: "threat",
      resourceId: id,
      metadata: { source: SOURCE, slug: d.threat.slug, cves: [c.kev.cveId], kev_date_added: c.kev.dateAdded, rules: d.rules.length },
    });
  }
}

async function addKevSource(supabase: SupabaseClient, threatId: string, c: KevCandidate, today: string, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  const { data, error } = await supabase.from("threat_sources").select("id").eq("threat_id", threatId).eq("kind", "cisa").limit(1);
  if (error) {
    summary.errors.push(`${c.kev.cveId}: could not read its sources: ${error.message}`);
    return;
  }
  if (((data ?? []) as unknown[]).length > 0) return;
  if (!dryRun) {
    const { error: insertError } = await supabase.from("threat_sources").insert({ threat_id: threatId, ...kevDraft(c.kev, c.ranges, today).source });
    if (insertError) {
      summary.errors.push(`${c.kev.cveId}: could not add the CISA source: ${insertError.message}`);
      return;
    }
    await logAuditEvent(supabase, {
      actorId: null,
      ownerId: null,
      action: "threat.updated",
      resourceType: "threat",
      resourceId: threatId,
      metadata: { source: SOURCE, enriched: "kev", cves: [c.kev.cveId], kev_date_added: c.kev.dateAdded },
    });
  }
  summary.kevEnriched.push(c.kev.cveId);
}

async function addMissingRules(supabase: SupabaseClient, threatId: string, c: KevCandidate, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  const rules = rulesFromRanges(c.ranges);
  if (rules.length === 0) return;
  const { count, error } = await supabase.from("threat_match_rules").select("id", { count: "exact", head: true }).eq("threat_id", threatId);
  if (error) {
    summary.errors.push(`${c.kev.cveId}: could not read rules: ${error.message}`);
    return;
  }
  if ((count ?? 0) > 0) return;
  if (!dryRun) {
    const { error: insertError } = await supabase.from("threat_match_rules").insert(rules.map((rule, position) => ({ threat_id: threatId, rule, position })));
    if (insertError) {
      summary.errors.push(`${c.kev.cveId}: could not add rules: ${insertError.message}`);
      return;
    }
  }
  summary.rulesAdded.push(c.kev.cveId);
}

type CveIntelRow = {
  id: string;
  cve_id: string;
  public_exploit_seen_at: string | null;
  threat_id?: string;
  epss_alert_base?: number | string | null;
  kev_date_added?: string | null;
  kev_ransomware?: boolean | null;
  /** Null until the first look, when nothing we learn is a change. */
  intel_refreshed_at?: string | null;
  threats?: { status: string } | null;
};

/** A rise worth an alert: this much, or across the halfway mark. */
export const EPSS_JUMP = 0.2;
export const EPSS_HIGH = 0.5;

/** Pure: has the score risen enough since the last alert? Falls never lower the bar, so a score that wobbles alerts once. */
export function epssJumped(base: number, score: number): boolean {
  // Rounded: 0.3 - 0.1 is a hair under 0.2 in floating point.
  return Math.round((score - base) * 1e5) / 1e5 >= EPSS_JUMP || (base < EPSS_HIGH && score >= EPSS_HIGH);
}

/** Pure: the new intel for one CVE row. A null source changes none of its fields. */
export function intelUpdate(
  row: CveIntelRow,
  sources: { kev: KevIndex | null; epss: EpssIndex | null; exploitDb: ExploitDbIndex | null; poc: PocIndex | null },
  now: Date
): Record<string, unknown> {
  const update: Record<string, unknown> = {};
  if (sources.kev) {
    const k = sources.kev.get(row.cve_id);
    // Absent from a feed we did read: not (or no longer) on KEV.
    update.kev_date_added = k?.dateAdded ?? null;
    update.kev_ransomware = k ? k.ransomware : null;
  }
  const e = sources.epss?.get(row.cve_id);
  if (e) {
    update.epss = e.epss;
    update.epss_percentile = e.percentile;
  }
  const listed = Boolean(sources.exploitDb?.has(row.cve_id) || sources.poc?.has(row.cve_id));
  if (listed && !row.public_exploit_seen_at) update.public_exploit_seen_at = now.toISOString();
  // The first look isn't done until everything was read: what a source we missed
  // says later would otherwise look new.
  if (Object.keys(update).length > 0 && (row.intel_refreshed_at || (sources.kev && sources.exploitDb && sources.poc))) update.intel_refreshed_at = now.toISOString();
  return update;
}

type StageChange = { kind: "exploit_public" | "exploited" | "ransomware"; change_key: string };

/**
 * Pure: the stages a flaw has newly reached, given the update about to be
 * written: exploit code went public, CISA listed it as exploited, or CISA says
 * ransomware groups use it. Only what we'd looked for lately and not found:
 * nothing on the first look, or after a gap (a threat that was retired and is
 * back), and never an old CISA listing we happened to read late.
 */
const STAGE_GAP_MS = 14 * 24 * 60 * 60 * 1000;
export function stageChanges(row: CveIntelRow, update: Record<string, unknown>): StageChange[] {
  const last = Date.parse(row.intel_refreshed_at ?? "");
  if (!(Date.parse(String(update.intel_refreshed_at)) - last <= STAGE_GAP_MS)) return [];
  const out: StageChange[] = [];
  if (update.public_exploit_seen_at) out.push({ kind: "exploit_public", change_key: "public" });
  const listed = update.kev_date_added && !row.kev_date_added && Date.parse(String(update.kev_date_added)) >= last - STAGE_GAP_MS;
  if (listed) out.push({ kind: "exploited", change_key: String(update.kev_date_added) });
  if (update.kev_ransomware === true && (listed || row.kev_ransomware === false)) out.push({ kind: "ransomware", change_key: "known" });
  return out;
}

export async function refreshIntel(supabase: SupabaseClient, sources: IntelSources, now: Date, summary: CatalogueSummary, dryRun: boolean): Promise<void> {
  const read = await readAllRows<CveIntelRow>(() =>
    supabase.from("threat_cves").select("id, threat_id, cve_id, public_exploit_seen_at, epss_alert_base, kev_date_added, kev_ransomware, intel_refreshed_at, threats!inner(status)").in("threats.status", ["draft", "published"])
  );
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) summary.migrationPending = true;
    else summary.errors.push(`intel refresh: ${read.error.message}`);
    return;
  }
  const rows = read.rows;
  if (rows.length === 0) return;
  const cveIds = [...new Set(rows.map((r) => r.cve_id))];
  const [epss, exploitDb, poc] = await Promise.all([sources.loadEpss(cveIds), sources.loadExploitDb(), sources.loadPocIndex()]);
  if (!sources.kev) summary.intelWarnings.push("CISA KEV feed unreadable: KEV fields kept as they were");
  if (!epss) summary.intelWarnings.push("EPSS unreadable: scores kept as they were");
  if (!exploitDb && !poc) summary.intelWarnings.push("Exploit-DB and PoC-in-GitHub indices unreadable: exploit-code signal kept as it was");

  for (const row of rows) {
    const update = intelUpdate(row, { kev: sources.kev, epss, exploitDb, poc }, now);
    if (Object.keys(update).length === 0) continue;
    const score = epss?.get(row.cve_id)?.epss;
    // Nobody is alerted about a draft.
    const published = row.threats?.status === "published";
    const changes: Array<{ kind: string; change_key: string; from_score?: number; to_score?: number }> = published ? stageChanges(row, update) : [];
    if (score !== undefined) {
      const base = row.epss_alert_base === null || row.epss_alert_base === undefined ? null : Number(row.epss_alert_base);
      // A draft's starting point just follows the score.
      if (base === null || !published) update.epss_alert_base = score;
      else if (epssJumped(base, score)) {
        changes.push({ kind: "likelihood", from_score: base, to_score: score, change_key: String(score) });
        update.epss_alert_base = score;
      }
    }
    if (!dryRun) {
      if (changes.length > 0) {
        // Recorded first: if this fails the row stays as it was and the next run tries again.
        const record = (list: typeof changes) =>
          supabase.from("threat_changes").upsert(
            list.map((c) => ({ threat_id: row.threat_id, cve_id: row.cve_id, from_score: null, to_score: null, ...c, created_at: now.toISOString() })),
            { onConflict: "threat_id,cve_id,kind,change_key", ignoreDuplicates: true }
          );
        let { error: changeError } = await record(changes);
        if (changeError?.code === "23514") {
          // Before migration 167 the table can't hold a stage. CISA's date sets the
          // 14-day deadline, so it's saved now rather than held back for the alert.
          summary.intelWarnings.push(`${row.cve_id}: a new stage wasn't recorded, because migration 167 isn't applied`);
          const likelihood = changes.filter((c) => c.kind === "likelihood");
          changeError = likelihood.length > 0 ? (await record(likelihood)).error : null;
        }
        if (changeError) {
          summary.errors.push(`changes to ${row.cve_id}: ${changeError.message}`);
          continue;
        }
      }
      const { error: upError } = await supabase.from("threat_cves").update(update).eq("id", row.id);
      if (upError) {
        summary.errors.push(`intel ${row.cve_id}: ${upError.message}`);
        continue;
      }
    }
    summary.intelRefreshed++;
  }
  if (epss && !dryRun) {
    const historyError = await recordLikelihood(supabase, scoresOf(cveIds, epss), now);
    if (historyError) summary.intelWarnings.push(historyError);
  }
}

export async function runThreatCatalogue(
  supabase: SupabaseClient,
  input: { candidates: KevCandidate[]; intel: IntelSources; now?: Date },
  opts: { dryRun?: boolean; log?: (line: string) => void } = {}
): Promise<CatalogueSummary> {
  const now = input.now ?? new Date();
  const dryRun = Boolean(opts.dryRun);
  const log = opts.log ?? (() => {});
  const summary = emptySummary();

  const off = await readThreatSwitches(supabase);
  if (off === null) {
    summary.errors.push("could not read the Threat Watch kill switches: nothing done");
    return summary;
  }
  if (off.has("threat_watch.kev_seed")) {
    summary.skipped = "the KEV auto-draft switch is off in the admin Threats tab";
    log(`Threat Watch catalogue: skipped (${summary.skipped}).`);
    return summary;
  }

  await ensureStarterThreats(supabase, now, summary, dryRun);
  if (summary.migrationPending) return summary;
  await upgradeStarterRules(supabase, now, summary, dryRun);
  if (summary.migrationPending) return summary;
  await seedKevDrafts(supabase, input.candidates, now, summary, dryRun);
  if (summary.migrationPending) return summary;
  await refreshIntel(supabase, input.intel, now, summary, dryRun);
  return summary;
}
