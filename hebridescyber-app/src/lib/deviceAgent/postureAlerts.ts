// Tells an owner when a device's report shows something new to put right: a
// protection switched off, a disk nearly full, a restart put off, or a risky
// service opened. A device's first report only sets what is already known, so
// adding ten old laptops doesn't send ten lists of problems; those are on the
// devices page. Migration 177 keeps what each owner has been told.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner } from "../attackSurfaceMonitor";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml } from "../email";
import { readAllRows } from "../pagedRead";
import { forPublicLog } from "../publicLog";
import { forEachEntitledOwner } from "./ownerNotices";
import { nextTold, problemTitle, type PostureId, type StoredPosture } from "./posture";

/** An older report may describe a machine that has been put right since. */
const RECENT_DAYS = 3;
const MAX_LISTED = 20;

type Row = { id: string; owner: string; name: string; last_seen_at: string; posture: StoredPosture; posture_told: string | null };
type Change = Row & { told: string; fresh: PostureId[] };

export function postureNotice(devices: { name: string; posture: StoredPosture; fresh: PostureId[] }[], siteUrl: string) {
  const all = devices.flatMap((d) =>
    d.fresh.map((id) => {
      const detail = d.posture.items.find((i) => i.id === id)?.detail;
      return `${d.name}: ${problemTitle(id)}${detail ? `. ${detail}` : ""}`;
    })
  );
  const title = devices.length > 1 ? `${devices.length} of your devices need attention` : devices[0].fresh.length === 1 ? `${devices[0].name}: ${problemTitle(devices[0].fresh[0])}` : `${devices[0].name} needs attention`;
  const lines = all.slice(0, MAX_LISTED);
  if (all.length > MAX_LISTED) lines.push(`and ${all.length - MAX_LISTED} more`);
  const dashboardUrl = `${siteUrl}/dashboard/cyber-essentials/devices`;
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${escapeHtml(title)}</h2>
      <ul>${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
      <p>This is new since the device's earlier reports. If nobody changed it on purpose, find out who or what did. The devices page says how to put each one right.</p>
      <p><a href="${escapeHtml(dashboardUrl)}">Open your devices</a></p>
      <p style="color:#4b5563;font-size:12px;">We write once about each problem, and again only if it's fixed and comes back. You can switch these emails off in your account settings.</p>
    </div>`;
  return { kind: "device_protection" as const, subject: title, html, title, lines, dashboardUrl };
}

export type PostureAlertResult = { devices: number; sent: number; errors: string[] };

export async function sendPostureAlerts(supabase: SupabaseClient, deps: { deliver?: typeof deliverNotice; now?: Date; siteUrl?: string } = {}): Promise<PostureAlertResult> {
  const { deliver = deliverNotice, now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" } = deps;
  const out: PostureAlertResult = { devices: 0, sent: 0, errors: [] };
  const since = new Date(now.getTime() - RECENT_DAYS * 86_400_000).toISOString();
  const read = await readAllRows<Row>(() => supabase.from("agent_devices").select("id, owner, name, last_seen_at, posture, posture_told").is("revoked_at", null).not("posture", "is", null).gte("last_seen_at", since));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 177
    throw new Error(`Could not read the devices: ${read.error.message}`);
  }

  const changed: Change[] = [];
  for (const d of read.rows) {
    const next = nextTold(d.posture, d.posture_told ? d.posture_told.split(",") : []);
    const told = next.told.join(",");
    if (told === d.posture_told) continue;
    if (d.posture_told !== null && next.fresh.length > 0) changed.push({ ...d, told, fresh: next.fresh });
    // The first report, or only good news: noted without an email.
    else if (!(await note(d, told))) out.errors.push("what an owner has been told about a device could not be saved");
  }

  await forEachEntitledOwner(supabase, changed, out.errors, async (ownerId, devices) => {
    const { owner, email, wants } = await loadOwner(supabase, ownerId);
    if (!wants("device_protection")) return;
    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const claimed: Change[] = [];
    let delivered = false;
    try {
      for (const d of devices) if ((await claim(d, d.posture_told, d.told)).length > 0) claimed.push(d);
      if (claimed.length === 0) return;
      const sent = await deliver(supabase, owner, email, postureNotice(claimed, siteUrl));
      delivered = sent.delivered;
      out.errors.push(...sent.errors.map(forPublicLog));
      if (delivered) {
        out.sent++;
        out.devices += claimed.length;
      }
    } finally {
      if (!delivered) {
        for (const d of claimed) await claim(d, d.told, d.posture_told).catch((err) => out.errors.push(`a notice that wasn't sent is marked as sent: ${forPublicLog((err as Error).message)}`));
      }
    }
  });
  return out;

  async function claim(d: Row, from: string | null, to: string | null): Promise<unknown[]> {
    const q = supabase.from("agent_devices").update({ posture_told: to }).eq("id", d.id).is("revoked_at", null);
    const { data, error } = await (from === null ? q.is("posture_told", null) : q.eq("posture_told", from)).select("id");
    if (error) throw new Error(error.message);
    return data ?? [];
  }
  async function note(d: Row, told: string): Promise<boolean> {
    return claim(d, d.posture_told, told).then(
      () => true,
      () => false
    );
  }
}
