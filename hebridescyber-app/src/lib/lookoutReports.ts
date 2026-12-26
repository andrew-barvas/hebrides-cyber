// Lookout analyst reports (migration 075, NEXT-BUILDS-DESIGN-2026-11.md task
// 5). An admin creates a draft for a customer and period; it is pre-filled
// from the customer's "fix this first" ranking (estatePriority.ts), what
// changed in the period (estateDrift.ts) and the major threats still open
// (lookoutThreatItems.ts), which start left out. The admin edits it, publishes it,
// and the customer confirms they've read it.
//
// ⚑ Owner decisions recorded as defaults here: admins write reports
// (users.is_admin), "acknowledge" means "I've read this report" and nothing
// more (wording to be checked under OT-35), and cadence (OT-42) is left to
// the analyst for now.
import { loadReportLookalikes, lookalikeSummarySentence } from "./lookoutLookalikes";
import { breachSummarySentence, loadReportBreaches } from "./lookoutBreaches";
import { threatCounts, threatDraftItems, threatSummarySentence } from "./lookoutThreatItems";
import { loadFixReport } from "./threatWatch/fixReport";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { PrioritisedFinding } from "./estatePriority";
import { buildHostSignals, loadTargetContexts, rankFindings } from "./estatePriority";
import { loadFindingsView } from "./findingsView";
import { loadEstateDrift, type EstateDrift } from "./estateDrift";

export const DRAFT_ITEMS = 10;
export const REPORT_STATUSES = ["draft", "published", "acknowledged"] as const;
export type ReportStatus = (typeof REPORT_STATUSES)[number];
export const FIX_OWNERS = ["customer", "it_supplier", "hosting_provider", "unknown"] as const;

export type DraftItem = { host: string; check_id: string; severity: string; title: string; priority: number; analyst_note: string; business_impact: string; included: boolean };

/** Pure: the draft's items from the ranked findings, top DRAFT_ITEMS included, each with the ranking's reason as a starting note. */
export function draftItemsFromRanking(ranked: PrioritisedFinding[], limit = DRAFT_ITEMS): DraftItem[] {
  return ranked.slice(0, limit).map((f, i) => ({
    host: f.host,
    check_id: f.checkId,
    severity: f.severity,
    title: f.title,
    priority: i + 1,
    analyst_note: "",
    business_impact: "",
    included: true,
  }));
}

/** Pure: a starting summary from the period's drift, for the analyst to rewrite. */
export function draftSummary(drift: EstateDrift | null): string {
  if (!drift) return "";
  const parts = [
    `In this period ${drift.opened.total} new issue${drift.opened.total === 1 ? "" : "s"} appeared and ${drift.fixed.total} ${drift.fixed.total === 1 ? "was" : "were"} fixed; ${drift.openNow.total} remain open.`,
  ];
  if (drift.newHosts.length > 0) parts.push(`We found ${drift.newHosts.length} new hostname${drift.newHosts.length === 1 ? "" : "s"}: ${drift.newHosts.slice(0, 5).join(", ")}${drift.newHosts.length > 5 ? " and others" : ""}.`);
  return parts.join(" ");
}

/** Pure: which status changes are allowed, and by whom. */
export function canTransition(from: ReportStatus, to: ReportStatus, actor: "admin" | "customer"): boolean {
  if (actor === "admin") return (from === "draft" && to === "published") || (from === "published" && to === "draft");
  return from === "published" && to === "acknowledged";
}

/** Major threats still open and how many the draft offers. Null: the account has no Threat Watch. */
export type DraftThreats = { ok: true; open: number; offered: number } | { ok: false } | null;

/** Loads what a new draft needs for this customer: the ranking, the period's drift and its major threats. */
export async function loadDraftInputs(supabaseAdmin: SupabaseClient, customer: string, periodDays: 7 | 30 | 90): Promise<{ items: DraftItem[]; summary: string; threats: DraftThreats }> {
  const end = new Date();
  const start = new Date(end.getTime() - periodDays * 24 * 60 * 60 * 1000);
  const period = { start: start.toISOString().slice(0, 10), end: end.toISOString().slice(0, 10) };
  const [view, targets, drift, lookalikes, breaches, fixes] = await Promise.all([
    loadFindingsView(supabaseAdmin, customer),
    loadTargetContexts(supabaseAdmin, customer),
    loadEstateDrift(supabaseAdmin, customer, periodDays),
    loadReportLookalikes(supabaseAdmin, customer, period.start, period.end),
    loadReportBreaches(supabaseAdmin, customer, period.end),
    loadFixReport(supabaseAdmin, customer, { now: end, period }),
  ]);
  // A draft with nothing in it reads as "nothing needs fixing", so there is no draft.
  if (!view.ok) throw new Error(`could not read the customer's findings: ${view.error}`);
  const ranked = rankFindings(view.data.rows, targets.contexts, buildHostSignals(view.data.detailByHost));
  const summary = [draftSummary(drift.ok && drift.available ? drift.drift : null), lookalikeSummarySentence(lookalikes), breachSummarySentence(breaches), threatSummarySentence(fixes, period)].filter(Boolean).join(" ");
  const findings = draftItemsFromRanking(ranked);
  const offered = threatDraftItems(fixes, findings.length + 1);
  const threats: DraftThreats = fixes?.ok ? { ok: true, open: threatCounts(fixes, period).stillOpen, offered: offered.length } : fixes;
  return { items: [...findings, ...offered], summary, threats };
}
