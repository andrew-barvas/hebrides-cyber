// Emails an owner before a monitored site's certificate runs out, at 30, 14, 7
// and 1 days (migration 131 records what was sent). The certificate is read
// again each day, so nobody is reminded about one they have renewed. A site
// that doesn't answer is left for tomorrow: no answer isn't evidence.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner } from "./attackSurfaceMonitor";
import { escapeHtml } from "./email";
import { validateNoSsrf } from "./ownership";
import { onlyPublic } from "./publicNetwork";
import { readAllRows } from "./pagedRead";
import { planGates } from "./planAccess";
import { forPublicLog } from "./publicLog";
import { readCertificate, type CertificateRead } from "./scanners/tls";

export type CertStage = 1 | 7 | 14 | 30;
const DAY_MS = 86_400_000;
/** Issued for this long or less, a certificate is nearly always renewed by a machine, well before a tenth of its life is left. */
const SHORT_LIFETIME_DAYS = 100;
const AT_ONCE = 8;

/** The reminder due for a certificate, or null. An expired one is a scan finding, not a reminder. */
export function stageFor(cert: Pick<CertificateRead, "validFrom" | "validTo">, now: Date): CertStage | null {
  const end = Date.parse(cert.validTo ?? "");
  const left = (end - now.getTime()) / DAY_MS;
  if (!(left >= 0)) return null;
  const life = (end - Date.parse(cert.validFrom ?? "")) / DAY_MS;
  // Not a stage it reaches at every renewal, or a healthy site gets an email each time.
  const stages = ([1, 7, 14, 30] as const).filter((s) => !(life <= SHORT_LIFETIME_DAYS) || s <= life / 10);
  // The last one goes from two days out: the daily job can start hours late, and could miss the final day.
  return stages.find((s) => left <= Math.max(s, 2)) ?? null;
}

export type CertReminder = { host: string; validTo: string; stage: CertStage; issuer: string };
const date = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export function certificateNotice(reminders: CertReminder[], siteUrl: string) {
  const [first] = reminders;
  const title = reminders.length === 1 ? `The certificate for ${first.host} runs out on ${date(first.validTo)}` : `${reminders.length} of your certificates run out soon`;
  const lines = reminders.map((r) => `${r.host}: runs out on ${date(r.validTo)} (issued by ${r.issuer})`);
  const dashboardUrl = `${siteUrl}/dashboard/assets`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(title)}</h2>
      <ul>${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
      <p>Once a certificate runs out, browsers warn visitors away from the site. Renew it, or ask whoever looks after the site to. If it renews by itself, this means it hasn't yet, so check that the renewal is working.</p>
      <p><a href="${escapeHtml(dashboardUrl)}">Open your assets</a></p>
      <p style="color:#4b5563;font-size:12px;">You get up to four reminders for each certificate, the last with a day or two to go. You can switch them off in your account settings.</p>
    </div>`;
  return { kind: "certificates" as const, subject: title, html, title, lines, dashboardUrl };
}

export type ReminderResult = { sites: number; unanswered: number; sent: number; errors: string[] };
export type ReminderDeps = { read?: (host: string) => Promise<CertificateRead | null | "no-answer">; safe?: (url: string) => Promise<unknown>; deliver?: typeof deliverNotice; now?: Date; siteUrl?: string };

/** For every account whose plan includes alerts. Its errors name no customer: the job's log is public. */
export async function sendCertificateReminders(supabase: SupabaseClient, deps: ReminderDeps = {}): Promise<ReminderResult> {
  const { read = (host: string) => onlyPublic(() => readCertificate(host)), safe = validateNoSsrf, deliver = deliverNotice, now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" } = deps;
  const out: ReminderResult = { sites: 0, unanswered: 0, sent: 0, errors: [] };
  const targets = await readAllRows<{ id: string; owner: string; target_url: string }>(() => supabase.from("monitored_targets").select("id, owner, target_url"));
  if (!targets.ok) throw new Error(`Could not read the monitored sites: ${targets.error.message}`);

  const owners = [...new Set(targets.rows.map((t) => t.owner))];
  const paid = new Set<string>();
  for (let i = 0; i < owners.length; i += 100) {
    const some = owners.slice(i, i + 100);
    const gate = await planGates(supabase, some);
    for (const o of some) {
      const answer = gate(o, "basic");
      if (answer === "ok") paid.add(o);
      if (answer === "error") out.errors.push("an account's plan could not be read");
    }
  }

  const wanted = new Map<string, Set<string>>();
  for (const t of targets.rows) {
    if (!paid.has(t.owner) || !URL.canParse(t.target_url)) continue;
    const { protocol, hostname, port } = new URL(t.target_url);
    // We read the certificate on 443; one on another port may be different.
    if (protocol === "https:" && !port) wanted.set(hostname, (wanted.get(hostname) ?? new Set()).add(t.owner));
  }
  out.sites = wanted.size;

  const due = new Map<string, CertReminder[]>();
  const hosts = [...wanted.keys()];
  for (let i = 0; i < hosts.length; i += AT_ONCE) {
    await Promise.all(
      hosts.slice(i, i + AT_ONCE).map(async (host) => {
        const cert = await safe(`https://${host}/`).then(() => read(host)).catch(() => null);
        if (!cert || cert === "no-answer" || !cert.validTo) return void out.unanswered++;
        const stage = stageFor(cert, now);
        if (!stage) return;
        const reminder = { host, validTo: new Date(cert.validTo).toISOString(), stage, issuer: cert.issuer };
        for (const owner of wanted.get(host)!) due.set(owner, [...(due.get(owner) ?? []), reminder]);
      }),
    );
  }

  for (const [owner, reminders] of due) {
    try {
      const { owner: account, email, wants } = await loadOwner(supabase, owner);
      if (!wants("certificates")) continue;
      // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
      const rows = reminders.map((r) => ({ owner, host: r.host, valid_to: r.validTo, stage: r.stage }));
      const { data, error } = await supabase.from("certificate_reminders").upsert(rows, { onConflict: "owner,host,valid_to,stage", ignoreDuplicates: true }).select("id, host");
      if (error) throw new Error(error.message);
      const claimed = (data ?? []) as Array<{ id: string; host: string }>;
      if (claimed.length === 0) continue;
      const won = new Set(claimed.map((c) => c.host));
      let delivered = false;
      try {
        const sent = await deliver(supabase, account, email, certificateNotice(reminders.filter((r) => won.has(r.host)).sort((a, b) => a.stage - b.stage), siteUrl));
        delivered = sent.delivered;
        out.errors.push(...sent.errors.map(forPublicLog));
      } finally {
        if (!delivered) {
          const undo = await supabase.from("certificate_reminders").delete().in("id", claimed.map((c) => c.id));
          if (undo.error) out.errors.push(`a reminder that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
        }
      }
      if (delivered) out.sent++;
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}
