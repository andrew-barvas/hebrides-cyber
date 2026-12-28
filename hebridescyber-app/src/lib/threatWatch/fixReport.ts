// Threat Watch for documents sent outside the dashboard (docs/THREAT-WATCH.md
// §3.6, §8.2, §8.4):
//   loadFixReport()   the fix record for the evidence pack, the Lookout report
//                     and the Cyber Essentials page
//   loadThreatNudge() what the weekly fix email says first
// Both are gated here, on the flag and the account's plan, so no caller can
// forget to. A read that failed says so; it never reads as "nothing found".
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml } from "../email";
import { readAllRows } from "../pagedRead";
import { planGate } from "../planAccess";
import { readSnapshot } from "./catalogue";
import { THREAT_BOARD_TIER, THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./config";
import { FIX_COLUMNS, FIX_FOOTNOTE, FIX_INTRO, FIX_SECTION_TITLE, FIX_UNREADABLE, fixBlocks, moreText, type FixReport } from "./fixEvidence";
import { loadThreatReport } from "./tracker";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";

const HOUR_MS = 60 * 60 * 1000;
const YEAR_MS = 365 * 24 * HOUR_MS;
/** A check that has failed for this long goes in the weekly email (§8.2). */
export const COULDNT_CHECK_HOURS = 48;

/** Threats open at some point in `period` (the last year by default), for an account on Pro and up. */
export async function loadFixReport(supabase: SupabaseClient, ownerId: string, opts: { now?: Date; period?: { start: string; end: string } } = {}): Promise<FixReport> {
  if (!threatWatchEnabled()) return null;
  const now = opts.now ?? new Date();
  try {
    const gate = await planGate(supabase, ownerId, THREAT_EXPOSURES_TIER);
    if (gate === "denied") return null;
    if (gate === "error") return { ok: false };
    const period = opts.period ?? { start: new Date(now.getTime() - YEAR_MS).toISOString().slice(0, 10), end: now.toISOString().slice(0, 10) };
    const report = await loadThreatReport(supabase, ownerId, { now, period });
    if (report.ok) return { ok: true, threats: report.threats };
    console.error(`[threatWatch] fix report for ${ownerId}: ${report.error}`);
  } catch (err) {
    console.error(`[threatWatch] fix report for ${ownerId}: ${(err as Error).message}`);
  }
  return { ok: false };
}

/** The section as HTML, in the tags and classes htmlPdf.ts can draw. */
export function threatFixSectionHtml(report: FixReport): string {
  const e = escapeHtml;
  if (!report) return "";
  if (!report.ok) return `<h2>${e(FIX_SECTION_TITLE)}</h2><p class="muted">${e(FIX_UNREADABLE)}</p>`;
  if (report.threats.length === 0) return "";
  const blocks = fixBlocks(report.threats)
    .map(
      (b) => `<h3>${e(b.heading)}</h3><p class="muted">${e(b.facts)}</p>
      <table><thead><tr>${FIX_COLUMNS.map((c) => `<th>${e(c)}</th>`).join("")}</tr></thead><tbody>${b.rows.map((r) => `<tr>${r.map((c) => `<td>${e(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>
      ${b.more > 0 ? `<p class="muted">${e(moreText(b.more))}</p>` : ""}`
    )
    .join("");
  return `<h2>${e(FIX_SECTION_TITLE)}</h2><p class="muted">${e(FIX_INTRO)}</p>${blocks}<p class="muted">${e(FIX_FOOTNOTE)}</p>`;
}

export type NudgeItem = { name: string; slug: string; assets: number; since: string };
export type ThreatNudge = {
  /** Exposed, nobody has started, and the second escalation has gone out. */
  stillOpen: NudgeItem[];
  /** Checks failing for 48 hours or more. Never urgent. */
  uncheckable: NudgeItem[];
};

const EXPOSURE_COLUMNS = "id, threat_id, status, last_changed_at, check_error";
type Row = { id: string; threat_id: string; status: ExposureStatus | null; last_changed_at: string; check_error: { at?: string } | null };

/** Counts per threat, never host names: the board and its counts are on every paid plan. */
export async function loadThreatNudge(supabase: SupabaseClient, ownerId: string, now: Date): Promise<{ ok: true; nudge: ThreatNudge } | { ok: false; error: string }> {
  const none = { ok: true as const, nudge: { stillOpen: [], uncheckable: [] } };
  if (!threatWatchEnabled()) return none;
  const gate = await planGate(supabase, ownerId, THREAT_BOARD_TIER);
  if (gate === "denied") return none;
  if (gate === "error") return { ok: false, error: "could not check the plan" };

  const [alerts, open, errored, failing] = await Promise.all([
    supabase.from("threat_alerts").select("exposure_id, notified_at, escalated_second_at").eq("owner", ownerId).not("escalated_second_at", "is", null).limit(1000),
    readAllRows<Row>(() => supabase.from("threat_exposures").select(EXPOSURE_COLUMNS).eq("owner", ownerId).eq("status", "open")),
    readAllRows<Row>(() => supabase.from("threat_exposures").select(EXPOSURE_COLUMNS).eq("owner", ownerId).eq("verdict", "error")),
    readAllRows<Row>(() => supabase.from("threat_exposures").select(EXPOSURE_COLUMNS).eq("owner", ownerId).not("check_error", "is", null)),
  ]);
  const unread = (error: { message: string; code?: string }) => (isMissingSchemaError(error) ? none : { ok: false as const, error: error.message });
  if (alerts.error) return unread(alerts.error);
  if (!open.ok) return unread(open.error);
  if (!errored.ok) return unread(errored.error);
  if (!failing.ok) return unread(failing.error);

  const alertedAt = new Map(((alerts.data ?? []) as Array<{ exposure_id: string; notified_at: string | null; escalated_second_at: string }>).map((a) => [a.exposure_id, a.notified_at ?? a.escalated_second_at]));
  const openHits = open.rows.filter((r) => alertedAt.has(r.id)).map((r) => ({ threatId: r.threat_id, since: alertedAt.get(r.id)! }));
  const cutoff = now.getTime() - COULDNT_CHECK_HOURS * HOUR_MS;
  const failed = new Map([...errored.rows, ...failing.rows].map((r) => [r.id, r]));
  const failedHits = [...failed.values()]
    .filter((r) => r.status === null || !SETTLED_STATUSES.has(r.status))
    .map((r) => ({ threatId: r.threat_id, since: r.check_error?.at ?? r.last_changed_at }))
    .filter((h) => Date.parse(h.since) <= cutoff);
  if (openHits.length + failedHits.length === 0) return none;

  const ids = [...new Set([...openHits, ...failedHits].map((h) => h.threatId))];
  const [threats, versions] = await Promise.all([
    supabase.from("threats").select("id, slug, current_version").in("id", ids).eq("status", "published"),
    supabase.from("threat_versions").select("threat_id, version, snapshot").in("threat_id", ids),
  ]);
  if (threats.error ?? versions.error) return { ok: false, error: (threats.error ?? versions.error)!.message };
  const snapshots = new Map(((versions.data ?? []) as Array<{ threat_id: string; version: number; snapshot: unknown }>).map((v) => [`${v.threat_id}:${v.version}`, v.snapshot]));
  const meta = new Map<string, { slug: string; name: string }>();
  for (const t of (threats.data ?? []) as Array<{ id: string; slug: string; current_version: number }>) {
    const snapshot = readSnapshot(snapshots.get(`${t.id}:${t.current_version}`));
    if (snapshot) meta.set(t.id, { slug: t.slug, name: snapshot.name });
  }

  const byThreat = (hits: Array<{ threatId: string; since: string }>): NudgeItem[] => {
    const out = new Map<string, NudgeItem>();
    for (const h of hits) {
      const t = meta.get(h.threatId);
      if (!t) continue; // taken off the board
      const item = out.get(h.threatId) ?? { ...t, assets: 0, since: h.since };
      item.assets++;
      if (Date.parse(h.since) < Date.parse(item.since)) item.since = h.since;
      out.set(h.threatId, item);
    }
    return [...out.values()].sort((a, b) => Date.parse(a.since) - Date.parse(b.since));
  };
  return { ok: true, nudge: { stillOpen: byThreat(openHits), uncheckable: byThreat(failedHits) } };
}
