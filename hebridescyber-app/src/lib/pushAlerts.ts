// Urgent alerts on the account owner's own phones and computers (MB-04): a new
// critical finding, a flaw being exploited that affects them, a site down.
// Besides the email, never instead of it. Nothing here throws.
import type { SupabaseClient } from "@supabase/supabase-js";
import { readForSure } from "./saveForSure";
import type { ScanReport } from "./scanReport";
import { pushKeys, sendPush, type PushMessage, type PushTarget } from "./webPush";

export const MAX_PUSH_DEVICES = 10;

export type PushDevice = PushTarget & { id: string; session_id: string; device: string | null; created_at: string };

/** Returns how many there were to forget. */
export async function forgetDevices(db: SupabaseClient, ownerId: string, ids: string[]): Promise<number> {
  if (ids.length === 0) return 0;
  const { data, error } = await db.from("push_devices").delete().eq("owner", ownerId).in("id", ids).select("id");
  if (error) throw new Error(`could not forget a device: ${error.message}`);
  return data?.length ?? 0;
}

/** The person's devices that are still signed in. The rest are forgotten. Throws when it can't tell. */
export async function liveDevices(db: SupabaseClient, ownerId: string): Promise<PushDevice[]> {
  const devices = (await readForSure("the devices with alerts on", () =>
    db.from("push_devices").select("id, session_id, endpoint, p256dh, auth, device, created_at").eq("owner", ownerId).order("created_at").limit(100)
  )) as PushDevice[] | null;
  if (!devices?.length) return [];
  const sessions = (await readForSure("the sign-ins", () => db.rpc("account_sessions", { p_user: ownerId }))) as Array<{ id: string }> | null;
  const signedIn = new Set(sessions?.map((s) => s.id));
  await forgetDevices(db, ownerId, devices.filter((d) => !signedIn.has(d.session_id)).map((d) => d.id));
  return devices.filter((d) => signedIn.has(d.session_id));
}

/** `url` is all the message holds, so say where to look, not what is wrong. */
export async function sendPushAlert(db: SupabaseClient, ownerId: string, url: PushMessage["url"]): Promise<void> {
  if (!pushKeys()) return;
  try {
    const plan = await readForSure("the subscription", () => db.from("subscriptions").select("status").eq("owner", ownerId).maybeSingle());
    if (plan?.status !== "active") return;
    const devices = await liveDevices(db, ownerId);
    const outcomes = await Promise.all(devices.map((d) => sendPush(d, { url })));
    await forgetDevices(db, ownerId, devices.filter((_, i) => outcomes[i] === "gone").map((d) => d.id));
  } catch (err) {
    console.error("[pushAlerts] not sent:", (err as Error).message);
  }
}

/** The same findings that page an on-call team (oncallAlerts.ts), as one message. */
export async function pushNewCriticals(db: SupabaseClient, ownerId: string, report: ScanReport): Promise<void> {
  if (report.findings.some((f) => f.status === "new" && f.severity === "critical" && !f.triage)) await sendPushAlert(db, ownerId, `/dashboard/scans/${report.scan_id}`);
}
