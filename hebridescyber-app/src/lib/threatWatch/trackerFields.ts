// The fix tracker's columns the engine keeps (docs/THREAT-WATCH.md §4.2): the
// deadline, the patched date when the device agent can prove it, and the
// clean slate when an exposure comes back. Pure: runner.ts adds the result to
// what reconcile.ts planned.
import type { Evidence } from "./engine";
import type { DeviceFacts } from "./assets";
import type { ExposurePatch, ExposureRow, EventDraft } from "./reconcile";
import { DAY_MS, dueAt, GONE_WINDOW_DAYS, tightenedDueAt, type DeadlinePolicy } from "./timeline";
import { CLOSED_STATUSES, SETTLED_STATUSES, type ExposureStatus } from "./transitions";

export type TrackerThreat = { severity: "critical" | "high" | "medium"; kevDateAdded: string | null };

const isActive = (s: ExposureStatus | null | undefined): s is ExposureStatus => Boolean(s) && !SETTLED_STATUSES.has(s as ExposureStatus);

/** The day the update the engine accepted as proof was installed, if the agent said. */
export function agentPatchedDate(evidence: Evidence | Record<string, unknown> | undefined, device: DeviceFacts | undefined, now: string): string | null {
  const kb = (evidence as Evidence | undefined)?.observed?.kb;
  const day = typeof kb === "string" ? device?.hotfixDates?.[kb] : undefined;
  if (!day) return null;
  const at = Date.parse(`${day}T00:00:00Z`);
  return Number.isNaN(at) || at > Date.parse(now) ? null : new Date(at).toISOString();
}

/**
 * Does this exposure's deadline depend on when it opened: it has none yet
 * (from before phase 5), or a KEV listing might bring it forward? A cheap
 * first look, so the event log is read only for the few rows where it matters.
 */
export const needsOpenedAt = (row: ExposureRow, threat: TrackerThreat): boolean =>
  isActive(row.status) && (!row.due_at || tightenedDueAt(threat.kevDateAdded, row.due_at, row.first_seen_at) !== null);

/** What a new row starts with. */
export const trackerInsert = (status: ExposureStatus | null, threat: TrackerThreat, now: string, policy: DeadlinePolicy) => ({
  due_at: isActive(status) ? dueAt(threat, now, policy) : null,
});

/** What the tracker adds to an existing row, given what reconcile.ts planned for it. Empty when nothing moves. */
export function trackerPatch(
  prior: ExposureRow,
  planned: ExposurePatch,
  ctx: { threat: TrackerThreat; policy: DeadlinePolicy; now: string; device?: DeviceFacts; /** When it last opened; null when that isn't known. */ openedAt?: string | null }
): { patch: ExposurePatch; events: EventDraft[] } {
  const next = planned.status;
  if (next === "open") {
    // A "not affected" statement that new evidence disproved: a new episode, and the statement goes.
    if (prior.status === "not_affected") {
      return { patch: { due_at: dueAt(ctx.threat, ctx.now, ctx.policy), sla_breached_at: null, verified_at: null, patched_at: null, accepted_until: null, vex_justification: null, vex_detail: null }, events: [] };
    }
    // Out of sight for a while, never confirmed fixed: the same problem, so
    // the deadline it had stands. Being back proves any patch date wrong.
    const sameProblem = prior.status === "no_longer_seen" && Date.parse(ctx.now) - Date.parse(prior.last_changed_at) <= GONE_WINDOW_DAYS * DAY_MS;
    if (sameProblem && prior.due_at) return { patch: { verified_at: null, patched_at: null, accepted_until: null }, events: [] };
    // Opened for the first time, or back after a fix: a new episode, a new deadline.
    return { patch: { due_at: dueAt(ctx.threat, ctx.now, ctx.policy), sla_breached_at: null, verified_at: null, patched_at: null, accepted_until: null }, events: [] };
  }
  if (next && CLOSED_STATUSES.has(next)) {
    const patch: ExposurePatch = {};
    if (prior.accepted_until) patch.accepted_until = null;
    const installed = next === "verified_fixed" && !prior.patched_at ? agentPatchedDate(planned.evidence, ctx.device, ctx.now) : null;
    if (!installed) return { patch, events: [] };
    return { patch: { ...patch, patched_at: installed }, events: [{ kind: "patched_recorded", from_value: null, to_value: null, detail: { patched_at: installed, source: "device_agent" } }] };
  }
  if (!isActive(prior.status)) return { patch: {}, events: [] };
  // Rows from before phase 5 have no deadline yet. Not first_seen_at if we
  // can help it: that can be an old Not seen.
  if (!prior.due_at) return { patch: { due_at: dueAt(ctx.threat, ctx.openedAt ?? prior.first_seen_at, ctx.policy) }, events: [] };
  const tightened = ctx.openedAt ? tightenedDueAt(ctx.threat.kevDateAdded, prior.due_at, ctx.openedAt) : null;
  return { patch: tightened ? { due_at: tightened } : {}, events: [] };
}
