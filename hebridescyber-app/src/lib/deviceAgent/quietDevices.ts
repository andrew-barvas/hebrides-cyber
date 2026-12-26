// Tells an owner once when a device with the agent has sent nothing for 14
// days. The devices page says "No recent report" after 7, but only to someone
// who looks. Migration 148 keeps which silence we wrote about, so a device
// that comes back and goes quiet again is told about again.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner } from "../attackSurfaceMonitor";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml } from "../email";
import { readAllRows } from "../pagedRead";
import { planGates } from "../planAccess";
import { forPublicLog } from "../publicLog";
import { DEVICE_AGENT_TIER } from "./access";

export const QUIET_NOTICE_DAYS = 14;
const DAY_MS = 86_400_000;
const MAX_LISTED = 20;

export type QuietDevice = { id: string; owner: string; name: string; last_seen_at: string; quiet_notified_for: string | null };
const date = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** Pure: quiet long enough, and not a silence already written about. */
export function isNewlyQuiet(d: Pick<QuietDevice, "last_seen_at" | "quiet_notified_for">, now: Date): boolean {
  const seen = Date.parse(d.last_seen_at);
  return now.getTime() - seen >= QUIET_NOTICE_DAYS * DAY_MS && Date.parse(d.quiet_notified_for ?? "") !== seen;
}

export function quietNotice(devices: Pick<QuietDevice, "name" | "last_seen_at">[], siteUrl: string) {
  const [first] = devices;
  const title = devices.length === 1 ? `${first.name} hasn't reported since ${date(first.last_seen_at)}` : `${devices.length} of your devices have stopped reporting`;
  const lines = devices.slice(0, MAX_LISTED).map((d) => `${d.name}: last reported on ${date(d.last_seen_at)}`);
  if (devices.length > MAX_LISTED) lines.push(`and ${devices.length - MAX_LISTED} more`);
  const dashboardUrl = `${siteUrl}/dashboard/cyber-essentials/devices`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(title)}</h2>
      <ul>${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
      <p>Until a device reports again we can't tell whether its updates are installed. It may only be switched off or put away. If it's in use, check the agent is still installed and can reach the internet. If it's gone for good, revoke it on the devices page. If your plan has just started again after a gap, we turned reports away until then, so give it a day.</p>
      <p>After 30 days without a report a device's token expires, and it has to be added again.</p>
      <p><a href="${escapeHtml(dashboardUrl)}">Open your devices</a></p>
      <p style="color:#4b5563;font-size:12px;">We write once each time a device goes quiet. You can switch these emails off in your account settings.</p>
    </div>`;
  return { kind: "quiet_devices" as const, subject: title, html, title, lines, dashboardUrl };
}

export type QuietResult = { quiet: number; sent: number; errors: string[] };

/** Its errors name no customer or device: the job's log is public. */
export async function sendQuietDeviceNotices(supabase: SupabaseClient, deps: { deliver?: typeof deliverNotice; now?: Date; siteUrl?: string } = {}): Promise<QuietResult> {
  const { deliver = deliverNotice, now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" } = deps;
  const out: QuietResult = { quiet: 0, sent: 0, errors: [] };
  const cutoff = new Date(now.getTime() - QUIET_NOTICE_DAYS * DAY_MS).toISOString();
  const read = await readAllRows<QuietDevice>(() => supabase.from("agent_devices").select("id, owner, name, last_seen_at, quiet_notified_for").is("revoked_at", null).lte("last_seen_at", cutoff));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 148
    throw new Error(`Could not read the devices: ${read.error.message}`);
  }
  const byOwner = new Map<string, QuietDevice[]>();
  for (const d of read.rows) if (isNewlyQuiet(d, now)) byOwner.set(d.owner, [...(byOwner.get(d.owner) ?? []), d]);

  const owners = [...byOwner.keys()];
  for (let i = 0; i < owners.length; i += 100) {
    const some = owners.slice(i, i + 100);
    const gate = await planGates(supabase, some);
    for (const owner of some) {
      const answer = gate(owner, DEVICE_AGENT_TIER);
      if (answer === "error") out.errors.push("an account's plan could not be read");
      if (answer !== "ok") continue;
      try {
        await tell(owner, byOwner.get(owner)!);
      } catch (err) {
        out.errors.push(forPublicLog((err as Error).message));
      }
    }
  }
  return out;

  async function tell(ownerId: string, devices: QuietDevice[]) {
    const { owner, email, wants } = await loadOwner(supabase, ownerId);
    if (!wants("quiet_devices")) return;
    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const claimed: QuietDevice[] = [];
    let delivered = false;
    try {
      for (const d of devices) {
        const claim = supabase.from("agent_devices").update({ quiet_notified_for: d.last_seen_at }).eq("id", d.id).eq("last_seen_at", d.last_seen_at).is("revoked_at", null);
        const { data, error } = await (d.quiet_notified_for ? claim.eq("quiet_notified_for", d.quiet_notified_for) : claim.is("quiet_notified_for", null)).select("id");
        if (error) throw new Error(error.message);
        if (data?.length) claimed.push(d);
      }
      if (claimed.length === 0) return;
      out.quiet += claimed.length;
      const sent = await deliver(supabase, owner, email, quietNotice(claimed, siteUrl));
      delivered = sent.delivered;
      out.errors.push(...sent.errors.map(forPublicLog));
      if (delivered) out.sent++;
    } finally {
      if (!delivered) {
        for (const d of claimed) {
          const undo = await supabase.from("agent_devices").update({ quiet_notified_for: d.quiet_notified_for }).eq("id", d.id).eq("quiet_notified_for", d.last_seen_at);
          if (undo.error) out.errors.push(`a notice that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
        }
      }
    }
  }
}
