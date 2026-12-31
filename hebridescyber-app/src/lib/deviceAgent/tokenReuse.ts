// Tells the owner that a device's old token was used again. After a renewal
// only a copy still has it: a restored backup, a cloned machine, or somebody
// who took the file. We can't tell which, so we refuse it and say so.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { notifyOwner } from "../engagementNotify";
import { recordNotice } from "../notices";

const QUIET_MS = 24 * 60 * 60 * 1000;

/** At most once a day per device, however often it's tried. Never throws: the token is refused either way. */
export async function warnTokenReused(db: SupabaseClient, device: { id: string; owner: string; name: string }, now: Date): Promise<boolean> {
  try {
    // Claimed in one write, so two attempts at once warn once.
    const { data, error } = await db
      .from("agent_devices")
      .update({ token_reused_at: now.toISOString() })
      .eq("id", device.id)
      .or(`token_reused_at.is.null,token_reused_at.lt.${new Date(now.getTime() - QUIET_MS).toISOString()}`)
      .select("id")
      .maybeSingle();
    if (error) throw error;
    if (!data) return false;
    await logAuditEvent(db, { ownerId: device.owner, action: "agent_device.token_reused", resourceType: "agent_device", resourceId: device.id, metadata: { name: device.name } });
    await recordNotice(db, { owner: device.owner, kind: "old-device-token", title: "An old device token was used", path: "/dashboard/cyber-essentials/devices" });
    await notifyOwner(
      db,
      device.owner,
      "An old device token was used",
      `Something tried to report as "${device.name}" with a token that device has already replaced. We refused it. This happens when a device is restored from a backup or copied to another machine. If you did neither, revoke the device and add it again.`,
      "/dashboard/cyber-essentials/devices",
      "Open your devices"
    );
    return true;
  } catch (err) {
    console.error("[deviceAgent] token reuse warning failed:", (err as Error).message);
    return false;
  }
}
