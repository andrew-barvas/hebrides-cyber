// The team members the asset register names as responsible for alerted assets
// (AR-07), so an alert can go to them as well as the account's own list. Each
// is told about their own assets only. Devices are left out: the register
// shows those to the account owner alone (docs/ASSET-REGISTER.md §10.3).
import type { SupabaseClient } from "@supabase/supabase-js";

/** Kept in threat_alerts.channels_sent, so nobody is emailed twice about an asset. */
export const personKey = (userId: string): string => `person:${userId}`;

type AssetRef = { id: string; kind: string; asset_key: string };

/** Threat Watch asset id → the user id responsible for it. Throws when it can't tell. */
export async function responsibleFor(supabase: SupabaseClient, ownerId: string, threatAssetIds: string[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const ids = [...new Set(threatAssetIds)];
  for (let i = 0; i < ids.length; i += 100) {
    const { data, error } = await supabase.from("threat_assets").select("id, kind, asset_key").eq("owner", ownerId).in("id", ids.slice(i, i + 100));
    if (error) throw new Error(`could not read the alerted assets: ${error.message}`);
    const refs = ((data ?? []) as AssetRef[]).filter((a) => a.kind !== "device");
    if (refs.length === 0) continue;
    const { data: assets, error: assetError } = await supabase.from("assets").select("kind, asset_key, responsible_user").eq("owner", ownerId).in("asset_key", [...new Set(refs.map((a) => a.asset_key))]).not("responsible_user", "is", null);
    if (assetError) throw new Error(`could not read who is responsible: ${assetError.message}`);
    const person = new Map(((assets ?? []) as Array<{ kind: string; asset_key: string; responsible_user: string }>).map((a) => [`${a.kind} ${a.asset_key}`, a.responsible_user]));
    for (const a of refs) {
      const who = person.get(`${a.kind} ${a.asset_key}`);
      if (who) out.set(a.id, who);
    }
  }
  return out;
}
