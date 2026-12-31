// The team members the asset register names as responsible for alerted assets
// (AR-07), so an alert can go to them as well as the account's own list. Each
// is told about their own assets only. Devices are left out: the register
// shows those to the account owner alone (docs/ASSET-REGISTER.md §10.3).
import type { SupabaseClient } from "@supabase/supabase-js";
import { readAllRows } from "../pagedRead";

/** Kept in threat_alerts.channels_sent, so nobody is emailed twice about an asset. */
export const personKey = (userId: string): string => `person:${userId}`;

type AssetRef = { id: string; kind: string; asset_key: string };

/** Threat Watch asset id → the user id responsible for it. Throws when it can't tell. */
export async function responsibleFor(supabase: SupabaseClient, ownerId: string, threatAssetIds: string[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const ids = [...new Set(threatAssetIds)];
  for (let i = 0; i < ids.length; i += 100) {
    const alerted = await readAllRows<AssetRef>(() => supabase.from("threat_assets").select("id, kind, asset_key").eq("owner", ownerId).in("id", ids.slice(i, i + 100)));
    if (!alerted.ok) throw new Error(`could not read the alerted assets: ${alerted.error.message}`);
    const refs = alerted.rows.filter((a) => a.kind !== "device");
    if (refs.length === 0) continue;
    const keys = [...new Set(refs.map((a) => a.asset_key))];
    const named = await readAllRows<{ id: string; kind: string; asset_key: string; responsible_user: string }>(() => supabase.from("assets").select("id, kind, asset_key, responsible_user").eq("owner", ownerId).in("asset_key", keys).not("responsible_user", "is", null));
    if (!named.ok) throw new Error(`could not read who is responsible: ${named.error.message}`);
    const person = new Map(named.rows.map((a) => [`${a.kind} ${a.asset_key}`, a.responsible_user]));
    for (const a of refs) {
      const who = person.get(`${a.kind} ${a.asset_key}`);
      if (who) out.set(a.id, who);
    }
  }
  return out;
}
