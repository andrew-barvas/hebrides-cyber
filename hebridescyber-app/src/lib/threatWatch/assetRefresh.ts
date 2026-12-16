// Called by the asset register's edit (assetRegister/service.ts) when a detail
// Threat Watch ranks by has changed. Apart from assetContext.ts, which calls
// that edit, so the two don't import each other.
import type { SupabaseClient } from "@supabase/supabase-js";
import { refreshPrioritiesQuietly } from "./priorityWrite";
import type { AssetKind } from "./reasons";

/** The exposures on that asset, and on a website's services, get their new priority. Never throws. */
export async function refreshForRegisterAsset(supabase: SupabaseClient, ownerId: string, asset: { kind: AssetKind; asset_key: string }, now: Date): Promise<void> {
  try {
    const { data, error } = await supabase.from("threat_assets").select("id").eq("owner", ownerId).eq("kind", asset.kind).eq("asset_key", asset.asset_key);
    if (error) throw new Error(error.message);
    const ids = ((data ?? []) as Array<{ id: string }>).map((r) => r.id);
    if (asset.kind === "web_host") {
      const host = asset.asset_key.replace(/[\\%_]/g, (c) => `\\${c}`);
      const services = await supabase.from("threat_assets").select("id").eq("owner", ownerId).eq("kind", "service").like("asset_key", `${host}:%`);
      if (services.error) throw new Error(services.error.message);
      ids.push(...((services.data ?? []) as Array<{ id: string }>).map((r) => r.id));
    }
    if (ids.length > 0) await refreshPrioritiesQuietly(supabase, ownerId, { assetIds: ids, now });
  } catch (err) {
    console.error(`[threatWatch] priorities not refreshed after a register edit: ${(err as Error).message}`);
  }
}
