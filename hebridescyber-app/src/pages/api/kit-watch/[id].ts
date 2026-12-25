// /api/kit-watch/[id] — one Kit Watch item. Pro plan and above, session only.
//   PATCH { catalogueId?, otherName?, label?, model?, version?, quantity?, notes? }
//         → { item }. Only the fields sent change; null or "" clears one.
//         A changed catalogue entry, model or version is checked again
//         straight away, and alerts the new version no longer matches are
//         cleared (the patch evidence they carry is kept).
//   DELETE → { ok: true }. The item's alerts go with it.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { syncKitItem, syncKitItemDeleted } from "@/lib/assetRegister/store";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { parseBody } from "@/lib/validate";
import { catalogueEntry } from "@/lib/kitWatch/catalogue";
import { itemFields, kitWatchGate, optionalText } from "@/lib/kitWatch/http";
import { KIT_ITEM_COLUMNS, type KitItemRow } from "@/lib/kitWatch/job";
import { NOT_ENABLED, checkItemNow, loadKitView, loadOwnedItem, requestDeps, toClientItem } from "@/lib/kitWatch/service";
import { loadKev } from "@/lib/scanners/threatIntel";

const ROUTE = "kit-watch/[id]";
const idSchema = z.string().uuid();

const patchSchema = z
  .object({
    catalogueId: z.string().regex(/^[a-z0-9-]{1,64}$/).optional().nullable(),
    otherName: optionalText(120),
    ...itemFields,
  })
  .refine((b) => !b.catalogueId || catalogueEntry(b.catalogueId) !== null, { message: "catalogueId is not a catalogue entry", path: ["catalogueId"] });

const COLUMN_FOR: Record<string, string> = {
  catalogueId: "catalogue_id",
  otherName: "other_name",
  label: "label",
  model: "model",
  version: "version",
  quantity: "quantity",
  notes: "notes",
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH" && req.method !== "DELETE") {
    res.setHeader("Allow", "PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Kit Watch can only be managed from a logged-in session." });
  const id = idSchema.safeParse(req.query.id);
  if (!id.success) return res.status(400).json({ error: "Not a Kit Watch item id." });
  if (!(await kitWatchGate(res, ROUTE, caller.ownerId))) return;

  if (req.method === "DELETE") {
    const { data, error } = await supabaseAdmin.from("kit_items").delete().eq("id", id.data).eq("owner", caller.ownerId).select("id").maybeSingle();
    if (error) {
      if (isMissingSchemaError(error)) return res.status(503).json({ error: NOT_ENABLED });
      return respondInternalError(res, ROUTE, error);
    }
    if (!data) return res.status(404).json({ error: "Item not found" });
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "kit_item.deleted", resourceType: "kit_item", resourceId: id.data });
    // The register keeps the asset, unknown with Retire offered (best-effort).
    await syncKitItemDeleted(supabaseAdmin, caller.ownerId, id.data);
    return res.status(200).json({ ok: true });
  }

  const body = parseBody(patchSchema, req.body, res);
  if (!body) return;
  const sent = Object.keys(COLUMN_FOR).filter((k) => req.body && typeof req.body === "object" && k in req.body);
  if (sent.length === 0) return res.status(400).json({ error: "Nothing to change." });

  const { item: current, error: readError } = await loadOwnedItem(supabaseAdmin, caller.ownerId, id.data);
  if (readError) {
    if (isMissingSchemaError(readError)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, readError);
  }
  if (!current) return res.status(404).json({ error: "Item not found" });

  const now = new Date();
  const update: Record<string, unknown> = { updated_at: now.toISOString() };
  for (const key of sent) update[COLUMN_FOR[key]] = (body as Record<string, unknown>)[key] ?? (key === "quantity" ? 1 : null);
  const nextCatalogue = "catalogue_id" in update ? (update.catalogue_id as string | null) : current.catalogue_id;
  const nextOther = "other_name" in update ? (update.other_name as string | null) : current.other_name;
  if (!nextCatalogue && !nextOther) return res.status(400).json({ error: "Pick an item from the catalogue, or name it under Other." });
  if ("version" in update && update.version !== current.version) update.version_updated_at = now.toISOString();

  const { data, error } = await supabaseAdmin.from("kit_items").update(update).eq("id", id.data).eq("owner", caller.ownerId).select(KIT_ITEM_COLUMNS).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!data) return res.status(404).json({ error: "Item not found" });
  const saved = data as KitItemRow;

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "kit_item.updated",
    resourceType: "kit_item",
    resourceId: id.data,
    metadata: { fields: sent },
  });
  await syncKitItem(supabaseAdmin, caller.ownerId, saved);

  const recheck = ["catalogue_id", "model", "version"].some((c) => c in update && update[c] !== current[c as keyof KitItemRow]);
  if (recheck || saved.check_status === "pending") {
    const checked = await checkItemNow(supabaseAdmin, saved, await requestDeps(supabaseAdmin, now));
    if (checked.error) console.warn(`[${ROUTE}] check deferred to the job: ${checked.error}`);
  }
  const view = await loadKitView(supabaseAdmin, caller.ownerId, await loadKev(now.getTime()), now).catch(() => null);
  return res.status(200).json({ item: view?.items.find((i) => i.id === saved.id) ?? toClientItem(saved, [], null, now) });
}
