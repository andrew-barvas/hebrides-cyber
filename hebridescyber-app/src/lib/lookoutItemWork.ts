// Where each item of a sent Lookout report stands now, so the customer can act
// on it from the report: who has it, its deadline, its ticket (docs/WORK-LIST.md).
//
// The report itself is the copy kept when it was sent and never changes. This is
// read beside it, from the same records the Findings and Threat Watch pages use.
// Nothing is stored here, and each change goes to the route of the product the
// item came from. "Confirmed fixed" means a scan that could have seen it didn't.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { loadAssignees, type Assignee } from "./findingAssignments";
import type { FindingStatus } from "./findingStatus";
import { triageKey } from "./findingTriage";
import { loadFindingsView } from "./findingsView";
import { exposureFixState, scanFixState, type FixState } from "./fixState";
import { stillReportedAs } from "./lookoutLastReport";
import { exposureIdOf, isThreatItem } from "./lookoutThreatItems";
import { readAllRows } from "./pagedRead";
import { planGate } from "./planAccess";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";
import type { ExposureStatus } from "./threatWatch/transitions";

/**
 * finding, threat: open, or decided about, and can be acted on.
 * closed: a scan no longer finds it.
 * renamed: the newest scan reports it under another check's name.
 * unknown: we hold no record that can be followed.
 */
export type ItemWorkKind = "finding" | "threat" | "closed" | "renamed" | "unknown";

export type ItemWork = {
  itemId: string;
  kind: ItemWorkKind;
  /** Null when we can't say. */
  state: FixState | null;
  host: string;
  checkId: string;
  status: FindingStatus | null;
  /** When that status was set, or when it was confirmed fixed. */
  since: string | null;
  /** Marked as fixed, and a later scan still found it. */
  stillDetected: boolean;
  exposure: { id: string; status: ExposureStatus; href: string } | null;
  assignee: { id: string; email: string | null } | null;
  dueAt: string | null;
  overdue: boolean;
  ticket: { key: string; url: string } | null;
  /** The scan that last saw it. A later one may not have looked. */
  ticketScanId: string | null;
};

export type ItemWorkList = { items: ItemWork[]; people: Assignee[]; couldNotCheck: Array<"people" | "tickets"> };

type ReportItem = { id: string; host: string; check_id: string };
type LifecycleRow = { id: string; target_host: string; check_id: string; severity: string; title: string; first_seen_at: string; last_seen_at: string; resolved_at: string | null };
type ExposureRow = { id: string; status: ExposureStatus | null; assignee: string | null; threats: { slug: string } | null };
type TicketRow = { id: string; target_host: string; check_id: string; exposure_id: string | null; issue_key: string; issue_url: string };

async function loadExposures(sb: SupabaseClient, ownerId: string, ids: string[]): Promise<Map<string, ExposureRow>> {
  if (ids.length === 0 || !threatWatchEnabled()) return new Map();
  const gate = await planGate(sb, ownerId, THREAT_EXPOSURES_TIER);
  if (gate === "error") throw new Error("could not read the plan");
  if (gate === "denied") return new Map();
  const read = await readAllRows<ExposureRow>(() => sb.from("threat_exposures").select("id, status, assignee, threats(slug)").eq("owner", ownerId).in("id", ids));
  if (!read.ok) throw new Error(read.error.message);
  return new Map(read.rows.map((r) => [r.id, r]));
}

/** What we know of items that aren't among the open findings. */
async function loadPast(sb: SupabaseClient, ownerId: string, items: ReportItem[]): Promise<{ rows: Map<string, LifecycleRow>; renamed: Set<string> }> {
  if (items.length === 0) return { rows: new Map(), renamed: new Set() };
  const wanted = new Set(items.map((i) => triageKey(i.host, i.check_id)));
  const read = await readAllRows<LifecycleRow>(() =>
    sb
      .from("finding_lifecycle")
      .select("id, target_host, check_id, severity, title, first_seen_at, last_seen_at, resolved_at")
      .eq("owner", ownerId)
      .in("target_host", [...new Set(items.map((i) => i.host.toLowerCase()))])
      .in("check_id", [...new Set(items.map((i) => i.check_id))])
  );
  if (!read.ok) throw new Error(read.error.message);
  const rows = read.rows.filter((r) => wanted.has(triageKey(r.target_host, r.check_id)));
  const renamed = await stillReportedAs(sb, ownerId, rows.filter((r) => r.resolved_at !== null));
  // Without this answer, one the newest scan still reports would read as fixed.
  if (!renamed) throw new Error("could not compare with the newest scan");
  return { rows: new Map(rows.map((r) => [triageKey(r.target_host, r.check_id), r])), renamed };
}

/** Throws when a finding or threat couldn't be read: an item must never look fixed, or untracked, because of that. */
export async function loadItemWork(sb: SupabaseClient, ownerId: string, items: ReportItem[], now: Date = new Date()): Promise<ItemWorkList> {
  const [view, team, tickets, exposures] = await Promise.all([
    loadFindingsView(sb, ownerId, now),
    loadAssignees(sb, ownerId),
    readAllRows<TicketRow>(() => sb.from("ticket_links").select("id, target_host, check_id, exposure_id, issue_key, issue_url").eq("owner", ownerId).is("closed_at", null)),
    loadExposures(sb, ownerId, items.filter((i) => isThreatItem(i.check_id)).map((i) => exposureIdOf(i.check_id))),
  ]);
  if (!view.ok) throw new Error(view.error);
  const open = new Map(view.data.rows.map((r) => [triageKey(r.host, r.checkId), r]));
  const past = await loadPast(sb, ownerId, items.filter((i) => !isThreatItem(i.check_id) && !open.has(triageKey(i.host, i.check_id))));

  const people = team.ok ? team.assignees : [];
  const ticketOf = new Map((tickets.ok ? tickets.rows : []).map((t) => [t.exposure_id ?? triageKey(t.target_host, t.check_id), { key: t.issue_key, url: t.issue_url }]));

  const placed = items.map((i): ItemWork => {
    const key = triageKey(i.host, i.check_id);
    const none: ItemWork = { itemId: i.id, kind: "unknown", state: null, host: i.host, checkId: i.check_id, status: null, since: null, stillDetected: false, exposure: null, assignee: null, dueAt: null, overdue: false, ticket: null, ticketScanId: null };
    if (isThreatItem(i.check_id)) {
      const e = exposures.get(exposureIdOf(i.check_id));
      if (!e?.status || !e.threats) return none;
      const who = people.find((p) => p.id === e.assignee);
      return {
        ...none,
        kind: "threat",
        state: exposureFixState(e.status, e.assignee !== null),
        exposure: { id: e.id, status: e.status, href: `/dashboard/threats/${e.threats.slug}` },
        assignee: who ? { id: who.id, email: who.email } : null,
        ticket: ticketOf.get(e.id) ?? null,
      };
    }
    const f = open.get(key);
    if (f) {
      const status = f.status ?? "open";
      const assignee = f.assignee ?? null;
      return {
        ...none,
        kind: "finding",
        state: scanFixState({ status, assigned: assignee !== null, stillDetected: f.stillDetected }),
        host: f.host,
        status,
        since: f.statusSince ?? null,
        stillDetected: f.stillDetected === true,
        assignee,
        dueAt: f.slaDueAt,
        overdue: f.slaState === "breached",
        ticket: ticketOf.get(key) ?? null,
        ticketScanId: f.seenScanId ?? f.scanId,
      };
    }
    const was = past.rows.get(key);
    if (!was?.resolved_at) return none;
    return past.renamed.has(key) ? { ...none, kind: "renamed" } : { ...none, kind: "closed", state: "confirmed_fixed", since: was.resolved_at };
  });

  return { items: placed, people, couldNotCheck: [...(team.ok ? [] : (["people"] as const)), ...(tickets.ok || isMissingSchemaError(tickets.error) ? [] : (["tickets"] as const))] };
}
