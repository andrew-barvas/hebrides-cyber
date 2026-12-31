// The software parts lists section of a Threat Watch report (docs/THREAT-WATCH.md
// §21), with the lists its maker can see: a read-only role never gets one kept
// for an agency's client. "Set aside" is what the account said; it is never
// printed as fixed, and a list whose check failed never reads as clean.
import type { SupabaseClient } from "@supabase/supabase-js";
import { rightsFor } from "../accountRights";
import { loadFlawStatements } from "../softwareFlawStatementStore";
import { PART_JUSTIFICATION_LABELS, placeFlaws } from "../softwareFlawStatements";
import { loadSoftwareLists } from "../softwareLists";

export type SoftwareFlawLine = { id: string; cve: string | null; severity: string | null; /** null: CISA's list couldn't be read. */ exploited: boolean | null };
export type SoftwareListReport = {
  name: string;
  checkedAt: string | null;
  /** The latest check failed, so what follows is older, or missing. */
  checkFailed: boolean;
  parts: { total: number; checked: number; notChecked: number };
  /** null: never checked. */
  open: Array<{ part: string; fixed: string | null; flaws: SoftwareFlawLine[] }> | null;
  setAside: Array<{ part: string; flaw: string; why: string; reviewOn: string }>;
};
export type SoftwareSection = { lists: SoftwareListReport[]; /** Lists kept for one client were left out, if there are any. */ withoutClients: boolean };

/** null: couldn't be read. */
export async function gatherSoftwareSection(supabase: SupabaseClient, ownerId: string, role: string, now: Date): Promise<SoftwareSection | null> {
  const withoutClients = !rightsFor(role).clients;
  const [{ lists, error }, said] = await Promise.all([loadSoftwareLists(supabase, ownerId), loadFlawStatements(supabase, ownerId)]);
  if (error || !said.ok) return null;
  return {
    withoutClients,
    lists: lists.filter((l) => !withoutClients || !l.client_id).map((l) => {
      const r = l.result;
      const report: SoftwareListReport = { name: l.name, checkedAt: l.checked_at, checkFailed: l.check_failed_at !== null, parts: { total: l.total_parts, checked: r?.checked ?? 0, notChecked: Math.max(0, l.total_parts - (r?.checked ?? 0)) }, open: null, setAside: [] };
      if (!r) return report;
      const { place } = placeFlaws(l.id, r, said.rows, now);
      report.open = [];
      for (const p of r.affected) {
        const part = `${p.n} ${p.v} (${p.e})`;
        const open: SoftwareFlawLine[] = [];
        for (const id of p.flaws) {
          const { state, statement } = place(p, id);
          const flaw = r.flaws[id];
          if (state === "set_aside" && statement) report.setAside.push({ part, flaw: flaw.cves[0] ?? id, why: `${PART_JUSTIFICATION_LABELS[statement.justification]}: ${statement.detail}`, reviewOn: statement.review_on });
          else open.push({ id, cve: flaw.cves[0] ?? null, severity: flaw.severity, exploited: r.exploitedKnown ? flaw.exploited : null });
        }
        if (open.length > 0) report.open.push({ part, fixed: p.fixed, flaws: open });
      }
      return report;
    }),
  };
}

type Html = { e: (s: string) => string; table: (headers: string[], rows: string[][]) => string; day: (iso: string | null) => string; couldntCheck: string; max: number };

export function softwareSectionHtml(section: SoftwareSection | null | undefined, { e, table, day, couldntCheck, max }: Html): string[] {
  if (!section) return [`<p class="note">${e(couldntCheck)}</p>`];
  const note = section.withoutClients ? [`<p class="muted">A list kept for one of the account's clients isn't shown here.</p>`] : [];
  if (section.lists.length === 0) return [`<p class="muted">No parts lists to show.</p>`, ...note];
  const more = (n: number) => (n > max ? [`<p class="muted">And ${n - max} more, on the parts lists page.</p>`] : []);
  const words = (f: SoftwareFlawLine) => `${f.cve ?? f.id} (${f.severity ?? "severity not known"}${f.exploited ? ", being exploited" : ""})`;
  const out = [`<p class="muted">For the whole account, not only this view. A listed flaw is in the part's version; it may not be reachable in how the software uses it.</p>`, ...note];
  for (const l of section.lists) {
    out.push(`<h3>${e(l.name)}</h3>`);
    if (l.open === null) {
      out.push(`<p class="note">Not checked yet: the check couldn't be completed. That doesn't mean the parts are safe.</p>`);
      continue;
    }
    if (l.checkFailed) out.push(`<p class="note">The latest check couldn't be completed. This is the result from ${e(day(l.checkedAt))}.</p>`);
    out.push(`<p>${l.parts.checked} of ${l.parts.total} parts checked on ${e(day(l.checkedAt))}${l.parts.notChecked > 0 ? `; ${l.parts.notChecked} couldn't be` : ""}. ${l.open.length === 0 ? (l.setAside.length === 0 ? "No known flaws in those checked." : "Every known flaw is set aside below.") : `${l.open.length} with known flaws.`}</p>`);
    if (l.open.some((p) => p.flaws.some((f) => f.exploited === null))) {
      out.push(`<p class="muted">The list of exploited flaws couldn't be read, so none are marked as exploited.</p>`);
    }
    if (l.open.length > 0) out.push(table(["Part", "Known flaws", "Fixed in"], l.open.slice(0, max).map((p) => [p.part, p.flaws.map(words).join(", "), p.fixed ?? "No single version known"])), ...more(l.open.length));
    if (l.setAside.length > 0) out.push(`<p class="muted">Set aside by the account as not affecting it. Not fixed, and counted again after the review date.</p>`, table(["Part", "Flaw", "Why", "Review by"], l.setAside.slice(0, max).map((s) => [s.part, s.flaw, s.why, s.reviewOn])), ...more(l.setAside.length));
  }
  return out;
}
