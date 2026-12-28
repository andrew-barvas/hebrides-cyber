// Pulse, day by day (migration 143, docs/PULSE.md): one row an account a day,
// so "is it getting better?" has an answer. History can't be made up later.
// Counts only: no hostname, finding or address is kept.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { readAllRows } from "./pagedRead";
import { loadPulse, type Pulse } from "./pulse";

const DAY_MS = 86_400_000;
export const TREND_DAYS = 30;
/** Less than this says more about the week than the direction. */
const TREND_MIN_DAYS = 7;
const AT_ONCE = 4;
const dayOf = (at: Date) => at.toISOString().slice(0, 10);

/** The columns we have an answer for. One we don't is left out, so it stays null, or keeps what an earlier run that day read. */
export function pulseDay(p: Pulse): Record<string, number | boolean | null> {
  return {
    ...(p.sites && { sites_monitored: p.sites.monitored, sites_checked: p.sites.checkedRecently }),
    // A count known to be short would replace a whole one from earlier that day.
    ...(p.findings?.complete && {
      findings_open: p.findings.open,
      findings_critical: p.findings.critical,
      findings_high: p.findings.high,
      findings_known_exploited: p.findings.knownExploited,
      findings_overdue: p.findings.overdue,
      findings_complete: p.findings.complete,
    }),
    ...(p.certificates && { certs_expired: p.certificates.expired, certs_expiring: p.certificates.expiringSoon }),
    ...(p.threats && { threats_exposed: p.threats.exposed }),
  };
}

export type PulseDaysResult = { accounts: number; recorded: number; partial: number; errors: string[] };

/** Today's row for every account that monitors a site. */
export async function recordPulseDays(sb: SupabaseClient, deps: { now?: Date; load?: typeof loadPulse } = {}): Promise<PulseDaysResult> {
  const { now = new Date(), load = loadPulse } = deps;
  const targets = await readAllRows<{ id: string; owner: string }>(() => sb.from("monitored_targets").select("id, owner"));
  if (!targets.ok) throw new Error(`Could not read the monitored sites: ${targets.error.message}`);
  const owners = [...new Set(targets.rows.map((t) => t.owner))];
  const out: PulseDaysResult = { accounts: owners.length, recorded: 0, partial: 0, errors: [] };
  for (let i = 0; i < owners.length; i += AT_ONCE) {
    await Promise.all(
      owners.slice(i, i + AT_ONCE).map(async (owner) => {
        try {
          const pulse = await load(sb, owner, now);
          const { error } = await sb.from("pulse_days").upsert({ owner, day: dayOf(now), updated_at: now.toISOString(), ...pulseDay(pulse) }, { onConflict: "owner,day" });
          if (error) throw new Error(error.message);
          out.recorded++;
          if (pulse.couldNotCheck.length > 0) out.partial++;
        } catch (err) {
          out.errors.push((err as Error).message);
        }
      }),
    );
  }
  return out;
}

export type PulseTrend = { since: string; open: number; critical: number };

/** The oldest whole count from the last 30 days to compare today with, or null when there isn't a week of them yet. */
export async function loadPulseTrend(sb: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<PulseTrend | null> {
  const { data, error } = await sb
    .from("pulse_days")
    .select("day, findings_open, findings_critical")
    .eq("owner", ownerId)
    .eq("findings_complete", true)
    .gte("day", dayOf(new Date(now.getTime() - TREND_DAYS * DAY_MS)))
    .lte("day", dayOf(new Date(now.getTime() - TREND_MIN_DAYS * DAY_MS)))
    .order("day", { ascending: true })
    .limit(TREND_DAYS);
  if (isMissingSchemaError(error)) return null;
  if (error) throw new Error(error.message);
  const first = ((data ?? []) as Array<{ day: string; findings_open: number | null; findings_critical: number | null }>).find((r) => r.findings_open !== null);
  return first ? { since: first.day, open: first.findings_open!, critical: first.findings_critical ?? 0 } : null;
}
