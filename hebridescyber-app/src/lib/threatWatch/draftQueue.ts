// How long Threat Watch drafts have waited for someone to review them, and when
// each should be done: an exploited flaw within a day, a very high vendor score
// within three, anything else within two weeks. These are our own targets, shown
// in the admin Threats tab and emailed to us daily (threat-drafts-due.yml).
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "../email";
import { readAllRows } from "../pagedRead";
import { summariseFacts } from "./advisoryFacts";
import { loadListFacts } from "./advisoryFactsStore";
import { draftDue, dueText } from "./draftDue";

export { draftDue };

export type QueuedDraft = { slug: string; name: string; exploited: boolean; score: number | null; waitingDays: number; daysLeft: number };

/** Every draft, the most overdue first. Throws if a read fails: that isn't "nothing waiting". */
export async function loadDraftQueue(supabase: SupabaseClient, now: Date = new Date()): Promise<QueuedDraft[]> {
  type Row = { id: string; slug: string; name: string; created_at: string; threat_cves: Array<{ cve_id: string; kev_date_added: string | null }> | null };
  const drafts = await readAllRows<Row>(() => supabase.from("threats").select("id, slug, name, created_at, threat_cves(cve_id, kev_date_added)").eq("status", "draft"));
  if (!drafts.ok) throw new Error(`Could not read the drafts: ${drafts.error.message}`);
  const facts = await loadListFacts(supabase, drafts.rows.flatMap((d) => (d.threat_cves ?? []).map((c) => c.cve_id)));
  if (facts.note) throw new Error(facts.note);
  return drafts.rows
    .map(({ slug, name, created_at, threat_cves }) => {
      const cves = threat_cves ?? [];
      const listed = cves.map((c) => c.kev_date_added).find(Boolean) ?? null;
      const summary = summariseFacts(facts.rows.filter((f) => cves.some((c) => c.cve_id === f.cve_id)), listed);
      return { slug, name, ...summary, ...draftDue({ ...summary, created_at }, now) };
    })
    .sort((a, b) => a.daysLeft - b.daysLeft || a.slug.localeCompare(b.slug));
}

/** Pure: the daily email, or null when nothing is due, late or being exploited. */
export function draftQueueEmail(queue: QueuedDraft[], adminUrl: string): { subject: string; html: string } | null {
  const due = queue.filter((d) => d.daysLeft <= 0 || d.exploited);
  if (due.length === 0) return null;
  const late = due.filter((d) => d.daysLeft < 0).length;
  const drafts = `${due.length} Threat Watch draft${due.length === 1 ? "" : "s"} to review`;
  return {
    subject: late ? `${drafts}, ${late} late` : drafts,
    html: [
      "<ul>",
      ...due.map((d) => `<li>${escapeHtml(d.name)}: ${dueText(d.daysLeft)}${d.exploited ? ", being exploited" : ""}${d.score === null ? "" : `, CVSS ${d.score.toFixed(1)}`}.</li>`),
      "</ul>",
      `<p>${queue.length} draft${queue.length === 1 ? "" : "s"} waiting in all. <a href="${escapeHtml(adminUrl)}">Open the admin panel</a>, then Threats.</p>`,
    ].join(""),
  };
}
