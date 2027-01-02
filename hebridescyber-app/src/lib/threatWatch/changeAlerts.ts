// Tells an account when something changes about a threat it is already exposed
// to (migrations 123, 167): a flaw became much more likely to be used in attacks,
// exploit code for it went public, CISA listed it as exploited or tied it to
// ransomware, or a source changed its fix advice. The catalogue jobs record them
// (job.ts, advisoryFactsStore.ts); this runs after the exposure alerts.
//
//   - Only accounts with an open Exposed or Possibly exposed asset, first seen
//     before the change: a new exposure's own alert already says how things are.
//   - Each account hears about each change once. threat_change_alerts records
//     what each channel delivered, so a failed one is retried and the others
//     aren't repeated.
//   - The score is FIRST's EPSS: how likely the flaw is to be used in attacks
//     anywhere. It says nothing about this account's own chances, and the
//     message says so.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { loadEligibleOwners } from "../emergingThreatAlerts";
import { escapeHtml } from "../email";
import { FEED_LABELS, type AdvisoryFeed } from "./advisoryFacts";
import { peopleChannels } from "./alertRouting";
import { accessFor, loadOwnerSettings, loadThreatMeta, MAX_SEND_ATTEMPTS, realDeps, retryDue, emailsOf, recipientIds, releaseLease, settingsFor, takeLease, threatLink, threatPath, UNSENT_MAX_DAYS, type AlertDeps, type ThreatMeta } from "./alerts";
import { readThreatSwitches, threatWatchEnabled } from "./config";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";
import { recordNotice } from "../notices";
import { chunk, PAGE_ROWS } from "../pagedRead";

export type ChangeKind = "ransomware" | "exploited" | "exploit_public" | "likelihood" | "fix_advice";
export type ThreatChange = { id: string; threat_id: string; cve_id: string; kind: ChangeKind; from_score: number | string | null; to_score: number | string | null; source: string | null; created_at: string };
type Exposure = { id: string; owner: string; threat_id: string; verdict: string; status: string | null; first_seen_at: string };
type Ledger = { change_id: string; owner: string; channels_sent: string[]; attempts: number; notified_at: string | null; gave_up_at: string | null; created_at: string };
export type ChangeAlertSummary = { skipped: string | null; changes: number; messagesSent: number; accountsTold: number; gaveUp: number; errors: string[] };

const percent = (v: number | string | null) => `${Math.round(Number(v) * 100)}%`;
const EPSS_NOTE = "The likelihood is FIRST's EPSS score: the chance that attackers anywhere use the flaw in the next 30 days. It isn't your own chance of being attacked.";

export function changeLine(c: ThreatChange): string {
  if (c.kind === "likelihood") return `${c.cve_id} is now more likely to be used in attacks: ${percent(c.to_score)}, up from ${percent(c.from_score)}.`;
  if (c.kind === "exploit_public") return `Code that exploits ${c.cve_id} is now public, so attacks need less skill. Fix it sooner if you can.`;
  if (c.kind === "exploited") return `CISA now lists ${c.cve_id} as used in real attacks. Your fix deadline may have moved closer.`;
  if (c.kind === "ransomware") return `CISA says ${c.cve_id} is known to be used in ransomware attacks.`;
  return `${c.source === "nvd" ? "The vendor" : (FEED_LABELS[c.source as AdvisoryFeed] ?? "The vendor")} changed its fix advice for ${c.cve_id}. Check that the update you installed is still the one it recommends.`;
}

/** The stages worth a subject line of their own, the most serious news first. */
const LEAD_ORDER = ["exploited", "ransomware", "exploit_public"] as const;
const LEAD_TITLES: Record<(typeof LEAD_ORDER)[number], string> = { exploited: "Now used in attacks", ransomware: "Now used in ransomware attacks", exploit_public: "Exploit code now public" };

export function changeTitle(threat: ThreatMeta, changes: ThreatChange[]): string {
  // CISA adding a flaw and naming ransomware is one piece of news: that it is being used.
  const lead = LEAD_ORDER.find((kind) => changes.some((c) => c.kind === kind));
  if (lead) return `${LEAD_TITLES[lead]}: ${threat.name}`;
  if (changes.every((c) => c.kind === "likelihood")) return `Attacks now more likely: ${threat.name}`;
  if (changes.every((c) => c.kind === "fix_advice")) return `Fix advice changed: ${threat.name}`;
  return `New details: ${threat.name}`;
}

function changeLines(changes: ThreatChange[]): string[] {
  return [...changes.map(changeLine), ...(changes.some((c) => c.kind === "likelihood") ? [EPSS_NOTE] : [])];
}

export function changeEmail(threat: ThreatMeta, changes: ThreatChange[], assets: number, siteUrl: string, owner: string): { subject: string; html: string } {
  const lines = changes.map((c) => `<li>${escapeHtml(changeLine(c))}</li>`).join("");
  const note = changes.some((c) => c.kind === "likelihood") ? `<p style="color:#666;font-size:12px">${escapeHtml(EPSS_NOTE)}</p>` : "";
  const html =
    `<p>Something has changed about ${escapeHtml(threat.name)}, which affects or may affect ${assets === 1 ? "1 of your assets" : `${assets} of your assets`}.</p><ul>${lines}</ul>` +
    `<p><a href="${escapeHtml(threatLink(siteUrl, threat.slug, owner))}">See the fix and every affected asset</a></p>${note}` +
    `<p style="color:#666;font-size:12px">You can switch these off under Integrations, Threat Watch alerts.</p>`;
  return { subject: changeTitle(threat, changes), html };
}

/** The exposures a change is news to. Pure. */
export function affectedBy(change: ThreatChange, exposures: Exposure[]): Exposure[] {
  return exposures.filter(
    (e) =>
      e.threat_id === change.threat_id &&
      (e.verdict === "exposed" || e.verdict === "possibly_exposed") &&
      e.status !== null &&
      !SETTLED_STATUSES.has(e.status as ExposureStatus) &&
      Date.parse(e.first_seen_at) < Date.parse(change.created_at)
  );
}

/**
 * Who has been told about these changes, all of them: one change can have a
 * row for more accounts than a single answer holds, and a missing row reads as
 * "not told yet". The table has no id, so this pages by position; only the
 * job holding the lease writes to it.
 */
async function readLedger(supabase: SupabaseClient, changeIds: string[]): Promise<Ledger[]> {
  const out: Ledger[] = [];
  for (const ids of chunk(changeIds)) {
    for (let from = 0; ; ) {
      const { data, error } = await supabase
        .from("threat_change_alerts")
        .select("change_id, owner, channels_sent, attempts, notified_at, gave_up_at, created_at")
        .in("change_id", ids)
        .order("change_id", { ascending: true })
        .order("owner", { ascending: true })
        .range(from, from + PAGE_ROWS - 1);
      if (error) throw new Error(`Could not read who was told: ${error.message}`);
      const rows = (data ?? []) as Ledger[];
      if (rows.length === 0) break;
      out.push(...rows);
      from += rows.length;
    }
  }
  return out;
}

export async function runChangeAlerts(supabase: SupabaseClient, opts: { now?: Date; siteUrl?: string; deps?: Partial<AlertDeps> } = {}): Promise<ChangeAlertSummary> {
  const now = opts.now ?? new Date();
  const nowIso = now.toISOString();
  const deps: AlertDeps = { ...realDeps, ...(opts.deps ?? {}) };
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const out: ChangeAlertSummary = { skipped: null, changes: 0, messagesSent: 0, accountsTold: 0, gaveUp: 0, errors: [] };
  if (!threatWatchEnabled()) return { ...out, skipped: "THREAT_WATCH_ENABLED is not true" };
  const off = await readThreatSwitches(supabase);
  if (off === null) return { ...out, skipped: "could not read the kill switches", errors: ["Could not read tool_kill_switches; not sending change alerts."] };
  if (off.has("threat_watch.alerts")) return { ...out, skipped: "the threat_watch.alerts switch is off" };

  const since = new Date(now.getTime() - UNSENT_MAX_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const read = await supabase.from("threat_changes").select("id, threat_id, cve_id, kind, from_score, to_score, source, created_at").gte("created_at", since).order("created_at", { ascending: true }).limit(500);
  if (read.error) {
    if (isMissingSchemaError(read.error)) return { ...out, skipped: "migration 123 is not applied" };
    return { ...out, errors: [`Could not read threat changes: ${read.error.message}`] };
  }
  const changes = (read.data ?? []) as ThreatChange[];
  out.changes = changes.length;
  if (changes.length === 0) return out;

  // Shared with the exposure alerts, so two overlapping workflows can't both send.
  const lease = await takeLease(supabase, now);
  if (lease !== true) return { ...out, skipped: lease === false ? "another alert run is in progress" : lease, errors: lease === false ? [] : [lease] };
  try {
    const owners = new Map((await loadEligibleOwners(supabase)).map((o) => [o.ownerId, o]));
    const threatIds = [...new Set(changes.map((c) => c.threat_id))];
    const exposures: Exposure[] = [];
    // Paged: a widespread threat can have more exposures than one read returns.
    for (let from = 0; ; from += 1000) {
      const page = await supabase.from("threat_exposures").select("id, owner, threat_id, verdict, status, first_seen_at").in("threat_id", threatIds).in("verdict", ["exposed", "possibly_exposed"]).order("id", { ascending: true }).range(from, from + 999);
      if (page.error) throw new Error(`Could not read exposures: ${page.error.message}`);
      const rows = (page.data ?? []) as Exposure[];
      exposures.push(...rows.filter((e) => owners.has(e.owner)));
      if (rows.length < 1000) break;
    }
    const threats = await loadThreatMeta(supabase, threatIds);
    const settings = await loadOwnerSettings(supabase, [...new Set(exposures.map((e) => e.owner))]);
    const ledger = new Map((await readLedger(supabase, changes.map((c) => c.id))).map((l) => [`${l.change_id}|${l.owner}`, l]));

    // One message per account and threat, however many changes it covers.
    const groups = new Map<string, { owner: string; threat: ThreatMeta; changes: ThreatChange[]; exposures: Map<string, Exposure> }>();
    for (const c of changes) {
      const threat = threats.get(c.threat_id);
      if (!threat) continue;
      for (const e of affectedBy(c, exposures)) {
        const done = ledger.get(`${c.id}|${e.owner}`);
        if (done?.notified_at || done?.gave_up_at || (done && !retryDue(done.attempts, done.created_at, now))) continue;
        const key = `${e.owner}|${c.threat_id}`;
        const g = groups.get(key) ?? { owner: e.owner, threat, changes: [] as ThreatChange[], exposures: new Map<string, Exposure>() };
        if (!g.changes.includes(c)) g.changes.push(c);
        g.exposures.set(e.id, e);
        groups.set(key, g);
      }
    }

    for (const g of groups.values()) {
      const owner = owners.get(g.owner)!;
      const s = settingsFor(settings, g.owner);
      const access = accessFor(owner);
      const route = [...g.exposures.values()].some((e) => e.verdict === "exposed") ? "exposed" : "possibly";
      const save = async (rows: Array<Partial<Ledger> & { change_id: string }>) => {
        const { error } = await supabase.from("threat_change_alerts").upsert(rows.map((r) => ({ owner: g.owner, ...r })), { onConflict: "change_id,owner" });
        if (error) out.errors.push(`${g.owner} ${g.threat.slug}: could not record the change alert: ${error.message}`);
        return !error;
      };
      try {
        const people = s.changeAlerts ? await recipientIds(supabase, g.owner, false, access.chat ? s.extraRecipients : []) : [];
        const emails = people.length > 0 ? await emailsOf(supabase, people) : [];
        const needed = s.changeAlerts ? peopleChannels(route, s.routing, access, { email: emails.length > 0, slack: Boolean(owner.slackWebhookUrl), teams: Boolean(owner.teamsWebhookUrl), webhooks: true, siem: true }) : [];
        if (needed.length === 0) {
          // Switched off, or nowhere to send: settled now, so switching it on later doesn't send old news.
          await save(g.changes.map((c) => ({ change_id: c.id, notified_at: nowIso })));
          continue;
        }
        const sent = new Map(g.changes.map((c) => [c.id, new Set(ledger.get(`${c.id}|${g.owner}`)?.channels_sent ?? [])]));
        // Once, on the first try: a retry is for a channel that failed.
        const firstTry = g.changes.filter((c) => !ledger.has(`${c.id}|${g.owner}`));
        if (firstTry.length > 0) await recordNotice(supabase, { owner: g.owner, people, kind: "threat-change", title: changeTitle(g.threat, firstTry), path: threatPath(g.threat.slug, g.owner) });
        const failures: string[] = [];
        for (const channel of needed) {
          const lacking = g.changes.filter((c) => !sent.get(c.id)!.has(channel));
          if (lacking.length === 0) continue;
          const link = threatLink(siteUrl, g.threat.slug, g.owner);
          try {
            if (channel === "email") {
              const r = await deps.sendEmail({ to: emails, ...changeEmail(g.threat, lacking, g.exposures.size, siteUrl, g.owner) });
              if (!r.ok) throw new Error(r.error ?? "the email provider refused it");
            } else if (channel === "slack") await deps.sendSlack(owner.slackWebhookUrl!, changeTitle(g.threat, lacking), changeLines(lacking), link);
            else await deps.sendTeams(owner.teamsWebhookUrl!, changeTitle(g.threat, lacking), changeLines(lacking), link);
            out.messagesSent++;
            for (const c of lacking) sent.get(c.id)!.add(channel);
          } catch (err) {
            failures.push(`${channel}: ${(err as Error).message}`.slice(0, 300));
          }
        }
        const rows = g.changes.map((c) => {
          const channels = [...sent.get(c.id)!];
          const complete = needed.every((n) => channels.includes(n));
          const attempts = (ledger.get(`${c.id}|${g.owner}`)?.attempts ?? 0) + 1;
          return { change_id: c.id, channels_sent: channels, attempts, notified_at: complete ? nowIso : null, gave_up_at: !complete && attempts >= MAX_SEND_ATTEMPTS ? nowIso : null };
        });
        await save(rows);
        out.gaveUp += rows.filter((r) => r.gave_up_at).length;
        if (failures.length > 0) out.errors.push(`${g.owner} ${g.threat.slug}: ${failures.join("; ")}`);
        else out.accountsTold++;
        await deps.audit(supabase, {
          actorId: null, ownerId: g.owner, action: failures.length > 0 ? "threat_change_alert.failed" : "threat_change_alert.sent", resourceType: "threat", resourceId: g.changes[0].threat_id,
          metadata: { source: "threat-watch-alerts", threat: g.threat.slug, kinds: [...new Set(g.changes.map((c) => c.kind))], cves: [...new Set(g.changes.map((c) => c.cve_id))], channels: needed },
        });
      } catch (err) {
        // Left as it is: the next run tries again.
        out.errors.push(`${g.owner} ${g.threat.slug}: ${(err as Error).message}`);
      }
    }
  } catch (err) {
    out.errors.push((err as Error).message);
  } finally {
    await releaseLease(supabase);
  }
  return out;
}
