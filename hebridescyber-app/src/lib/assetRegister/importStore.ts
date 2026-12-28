// Reading what an import is compared with, and saving it
// (docs/ASSET-REGISTER.md §8.4a). Every change goes through editAsset, so an
// import has the same role rules, history and audit log as editing by hand.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { KIT_CATALOGUE } from "../kitWatch/catalogue";
import { KIT_ITEM_COLUMNS, MAX_KIT_ITEMS, type KitItemRow } from "../kitWatch/job";
import { chunk, readAllRows } from "../pagedRead";
import type { RegisterRole } from "./access";
import { planImport, type ImportContext, type ImportRow, type KnownAsset, type NewKit } from "./importList";
import { kitAssetKey, type AssetKind } from "./keys";
import { kitLabel } from "./observe";
import { editAsset, loadTeamPeople, type ServiceResult } from "./service";
import { syncKitItem } from "./store";

const COLUMNS =
  "id, kind, asset_key, label, criticality, environment, internet_facing_manual, internet_facing_note, ownership_mark, status, status_reason, responsible_user, responsible_name, display_name, notes";
/** Assets saved at once within a request. */
const AT_ONCE = 5;

type Who = { ownerId: string; actorId: string; role: RegisterRole; kinds: AssetKind[]; now: Date };

/** The whole register, team and office kit list, or a failure: an import is never compared with part of them. */
export async function loadImportContext(sb: SupabaseClient, who: Who): Promise<ServiceResult<ImportContext>> {
  const [assets, kit, people] = await Promise.all([
    readAllRows<KnownAsset>(() => sb.from("assets").select(COLUMNS).eq("owner", who.ownerId).in("kind", who.kinds)),
    readAllRows<KitItemRow>(() => sb.from("kit_items").select(KIT_ITEM_COLUMNS).eq("owner", who.ownerId)),
    loadTeamPeople(sb, who.ownerId),
  ]);
  if (!assets.ok) return { ok: false, status: 500, error: "assets", cause: assets.error };
  if (!kit.ok) return { ok: false, status: 500, error: "kit", cause: kit.error };
  if (!people) return { ok: false, status: 500, error: "team", cause: { message: "team lookup failed" } };
  const canAdd = who.role === "owner" && who.kinds.includes("kit_item");
  return {
    ok: true,
    value: {
      role: who.role,
      actorId: who.actorId,
      assets: assets.rows,
      people,
      kit: canAdd ? { names: new Set(kit.rows.map((k) => kitLabel(k).toLowerCase())), room: MAX_KIT_ITEMS - kit.rows.length } : null,
      now: who.now,
    },
  };
}

export type SavedRow = { line: number; name: string; outcome: "updated" | "added" | "same" | "problem"; reason: string | null };

const NOT_SAVED = "This row couldn't be saved. Import the list again to retry it.";
const PART_SAVED = "Added to your office kit list, but its other details couldn't be saved. Import the list again to add them.";

/** Compares the rows again with what's there now, then saves the ones that change something. */
export async function saveImport(sb: SupabaseClient, who: Who, rows: readonly ImportRow[]): Promise<ServiceResult<SavedRow[]>> {
  const ctx = await loadImportContext(sb, who);
  if (!ctx.ok) return ctx;
  const planned = planImport(rows, ctx.value);
  const saved: SavedRow[] = [];
  const edit = (id: string, change: (typeof planned)[number]["edit"]) => editAsset(sb, { ownerId: who.ownerId, actorId: who.actorId, id, role: who.role, edit: change, now: who.now });

  for (const group of chunk(planned, AT_ONCE)) {
    saved.push(
      ...(await Promise.all(
        group.map(async (p): Promise<SavedRow> => {
          const done = (outcome: SavedRow["outcome"], reason: string | null = null): SavedRow => ({ line: p.row.line, name: p.row.name, outcome, reason });
          if (p.outcome === "problem" || p.outcome === "same") return done(p.outcome, p.reason);
          if (p.outcome === "update") {
            const r = await edit(p.assetId!, p.edit);
            if (r.ok) return done("updated");
            // 4xx words are for the customer; anything else is ours to log.
            if (r.status < 500) return done("problem", r.error);
            console.error("[assetRegister] import row not saved:", r.error, r.cause?.message);
            return done("problem", NOT_SAVED);
          }
          const item = await addKit(sb, who, p.kit!);
          if (!item) return done("problem", NOT_SAVED);
          const synced = await syncKitItem(sb, who.ownerId, item);
          if (Object.keys(p.edit).length === 0) return done("added");
          const { data } = synced ? await sb.from("assets").select("id").eq("owner", who.ownerId).eq("kind", "kit_item").eq("asset_key", kitAssetKey(item.id)).maybeSingle() : { data: null };
          const r = data ? await edit((data as { id: string }).id, p.edit) : null;
          return r?.ok ? done("added") : done("problem", PART_SAVED);
        }),
      )),
    );
  }
  return { ok: true, value: saved };
}

/** One office kit item. Its first check is left to the scheduled job, so a long list doesn't wait on it. */
async function addKit(sb: SupabaseClient, who: Who, kit: NewKit): Promise<KitItemRow | null> {
  const name = kit.name.toLowerCase();
  const entry = KIT_CATALOGUE.find((e) => e.name.toLowerCase() === name || `${e.vendor} ${e.name}`.toLowerCase() === name);
  const { data, error } = await sb
    .from("kit_items")
    .insert({
      owner: who.ownerId,
      catalogue_id: entry?.id ?? null,
      other_name: entry ? null : kit.name,
      label: kit.name,
      model: kit.model,
      version: kit.version,
      quantity: kit.quantity,
      created_by: who.actorId,
      version_updated_at: kit.version ? who.now.toISOString() : null,
    })
    .select(KIT_ITEM_COLUMNS)
    .single();
  if (error) {
    console.error("[assetRegister] import kit item not saved:", error.message);
    return null;
  }
  const item = data as KitItemRow;
  await logAuditEvent(sb, { actorId: who.actorId, ownerId: who.ownerId, action: "kit_item.created", resourceType: "kit_item", resourceId: item.id, metadata: { catalogue_id: entry?.id ?? null } });
  return item;
}
