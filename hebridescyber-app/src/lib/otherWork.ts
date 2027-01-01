// Two more kinds of work for the work list (docs/WORK-LIST.md): software parts
// with known flaws (migration 179) and lookalike domains (053, 180). Each stays
// where it is; other_work (migration 208) adds only who, when and which ticket.
//
// "Fixed" on a part is a person's word. It leaves the list when a newer parts
// list no longer has it. A lookalike's standing is changed on its own page.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { FixState, TestWorkStatus } from "./fixState";
import { lookalikeTechniqueLabel } from "./lookalikeResponse";
import { readAllRows } from "./pagedRead";
import { planGate } from "./planAccess";
import { findingPenalty } from "./scanners/riskScore";
import { loadFlawStatements } from "./softwareFlawStatementStore";
import { placeFlaws } from "./softwareFlawStatements";
import { loadSoftwareLists, type SoftwareFlaw } from "./softwareLists";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";

export const OTHER_WORK_KINDS = ["software", "lookalike"] as const;
export type OtherWorkKind = (typeof OTHER_WORK_KINDS)[number];
export const MAX_SUBJECT = 1000;

export type OtherWorkRow = { kind: OtherWorkKind; subject: string; assignee: string | null; due_on: string | null; status: TestWorkStatus; status_at: string; issue_key: string | null; issue_url: string | null };
export type OtherWork = {
  kind: OtherWorkKind;
  /** Which one it is, for other_work and the routes. */
  subject: string;
  severity: "critical" | "high" | "medium" | "low";
  knownExploited: boolean;
  title: string;
  host: string;
  /** What to do about it, in a sentence. */
  advice: string;
  /** Something to know about its place in the list. */
  note: string | null;
  href: string;
  state: FixState;
  fixFailed: boolean;
  /** It was dealt with, and came back. */
  returned: boolean;
  work: OtherWorkRow | null;
};

const fail = (error: { message: string }): never => {
  throw new Error(error.message);
};

/** What is recorded for one kind, by subject. */
async function loadRows(sb: SupabaseClient, owner: string, kind: OtherWorkKind): Promise<Map<string, OtherWorkRow>> {
  const read = await readAllRows<OtherWorkRow & { id: string }>(() => sb.from("other_work").select("id, kind, subject, assignee, due_on, status, status_at, issue_key, issue_url").eq("owner", owner).eq("kind", kind));
  if (!read.ok) return isMissingSchemaError(read.error) ? new Map() : fail(read.error);
  return new Map(read.rows.map((r) => [r.subject, r]));
}

/** An unpublished severity is ranked as medium, and the item says so. */
const severityOf = (f: SoftwareFlaw) => f.severity ?? "medium";
const urgency = (f: SoftwareFlaw) => findingPenalty({ severity: severityOf(f), threatIntel: { knownExploited: f.exploited } });

/** Each part with a flaw nobody has set aside. Throws when anything couldn't be read. */
export async function loadSoftwareWork(sb: SupabaseClient, owner: string, now: Date = new Date()): Promise<OtherWork[]> {
  if (!threatWatchEnabled()) return [];
  const gate = await planGate(sb, owner, THREAT_EXPOSURES_TIER);
  if (gate === "error") return fail({ message: "plan lookup failed" });
  if (gate === "denied") return [];
  const [{ lists, error }, said, rows] = await Promise.all([loadSoftwareLists(sb, owner), loadFlawStatements(sb, owner), loadRows(sb, owner, "software")]);
  if (error) return fail(error);
  if (!said.ok) return fail(said.error);

  const work: OtherWork[] = [];
  for (const list of lists) {
    if (!list.result) continue;
    const { place } = placeFlaws(list.id, list.result, said.rows, now);
    for (const part of list.result.affected) {
      const open = part.flaws.filter((id) => place(part, id).state !== "set_aside").map((id) => list.result!.flaws[id]);
      if (open.length === 0) continue;
      const worst = open.reduce((a, b) => (urgency(b) > urgency(a) ? b : a));
      const subject = JSON.stringify([list.id, part.e, part.n, part.v]);
      const row = rows.get(subject) ?? null;
      // A list uploaded since still has the part, so the claim didn't hold.
      const fixFailed = row?.status === "fixed" && Date.parse(list.updated_at) > Date.parse(row.status_at);
      work.push({
        kind: "software",
        subject,
        severity: severityOf(worst),
        knownExploited: worst.exploited,
        title: `${part.n} ${part.v} has ${open.length === 1 ? "a known flaw" : `${open.length} known flaws`}`,
        host: list.name,
        advice: `${part.fixed ? `Update to ${part.fixed} or later` : "Look for a version without the flaw"}, then upload a new parts list.`,
        note: worst.severity ? null : "No severity was published, so it is ranked as medium.",
        href: "/dashboard/threats/software",
        state: fixFailed || row?.status === "in_progress" ? "in_progress" : row?.status === "fixed" ? "fixed_unchecked" : row?.assignee ? "assigned" : "open",
        fixFailed,
        returned: false,
        work: row,
      });
    }
  }
  return work;
}

type LookalikeRow = { candidate_domain: string; target_domain: string; technique: string; case_status: string; reopened_at: string | null };

/** Each lookalike domain still to deal with. Throws when it couldn't be read. */
export async function loadLookalikeWork(sb: SupabaseClient, owner: string): Promise<OtherWork[]> {
  const [read, rows] = await Promise.all([
    // A sweep tries at most 60 names a domain and keeps only registered ones.
    sb.from("lookalike_domains").select("candidate_domain, target_domain, technique, case_status, reopened_at").eq("owner", owner).in("case_status", ["new", "reported"]).order("candidate_domain", { ascending: true }),
    loadRows(sb, owner, "lookalike"),
  ]);
  if (read.error) return isMissingSchemaError(read.error) ? [] : fail(read.error);
  return ((read.data ?? []) as LookalikeRow[]).map((d) => {
    const row = rows.get(d.candidate_domain) ?? null;
    return {
      kind: "lookalike",
      subject: d.candidate_domain,
      severity: "medium",
      knownExploited: false,
      title: `${d.candidate_domain} looks like your domain`,
      host: d.target_domain,
      advice: "Find out who runs it. If it isn't yours, report it to its registrar and to the NCSC.",
      note: `Someone has registered it: ${lookalikeTechniqueLabel(d.technique)}.`,
      href: "/dashboard/assets#lookalikes",
      state: d.case_status === "reported" ? "in_progress" : row?.assignee ? "assigned" : "open",
      fixFailed: false,
      returned: d.reopened_at !== null,
      work: row,
    };
  });
}

/** One of the account's own, or null when it isn't on its list. */
export async function findOtherWork(sb: SupabaseClient, owner: string, kind: OtherWorkKind, subject: string): Promise<OtherWork | null> {
  const all = kind === "software" ? await loadSoftwareWork(sb, owner) : await loadLookalikeWork(sb, owner);
  return all.find((w) => w.subject === subject) ?? null;
}

export type OtherWorkChange = Partial<Pick<OtherWorkRow, "assignee" | "due_on" | "status" | "issue_key" | "issue_url">>;

/** Records who, when, how far or which ticket. Only the fields given change. */
export async function saveOtherWork(
  sb: SupabaseClient,
  w: { owner: string; kind: OtherWorkKind; subject: string; by: string; change: OtherWorkChange; now?: Date },
): Promise<{ ok: true } | { ok: false; error: { message: string; code?: string } }> {
  const now = (w.now ?? new Date()).toISOString();
  const key = { owner: w.owner, kind: w.kind, subject: w.subject };
  // Make sure there is a row, then change it, so two people editing different fields both keep their edit.
  const made = await sb.from("other_work").upsert({ ...key, status: "open", status_at: now }, { onConflict: "owner,kind,subject", ignoreDuplicates: true });
  if (made.error) return { ok: false, error: made.error };
  const { error } = await sb
    .from("other_work")
    .update({ ...w.change, ...(w.change.status ? { status_at: now } : {}), updated_by: w.by, updated_at: now })
    .eq("owner", w.owner)
    .eq("kind", w.kind)
    .eq("subject", w.subject);
  return error ? { ok: false, error } : { ok: true };
}
