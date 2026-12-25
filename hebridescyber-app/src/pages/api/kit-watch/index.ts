// /api/kit-watch — Kit Watch (src/lib/kitWatch/, migration 088). Pro plan and
// above, session only.
//   GET  → { enabled, catalogue, items, devices, evidence, kevAvailable }
//   POST { catalogueId | otherName, label?, model?, version?, quantity?, notes? }
//        → 201 { item }: saved, and checked against CISA's known-exploited
//          list and end-of-life dates straight away (the 6-hourly job
//          re-checks it after that)
//
// Alerts are only ever for a flaw on the KEV list or an end-of-life date;
// see src/lib/kitWatch/evaluate.ts for the evidence rules.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { syncKitItem } from "@/lib/assetRegister/store";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";
import { catalogueEntry, clientCatalogue } from "@/lib/kitWatch/catalogue";
import { KIT_ITEM_COLUMNS, MAX_KIT_ITEMS, type KitItemRow } from "@/lib/kitWatch/job";
import { itemFields, kitWatchGate, optionalText } from "@/lib/kitWatch/http";
import { CATEGORY_ORDER, KIT_CATEGORY_LABELS, NOT_ENABLED, checkItemNow, loadKitView, requestDeps, toClientItem } from "@/lib/kitWatch/service";
import { loadKev } from "@/lib/scanners/threatIntel";

const ROUTE = "kit-watch";
// Each save runs a check (KEV feed + index read), so a deliberate-action limit.
const SAVE_POLICY = { max: 120, windowSeconds: 3600 };

const createSchema = z
  .object({
    catalogueId: z.string().regex(/^[a-z0-9-]{1,64}$/, "catalogueId is not a catalogue entry").optional().nullable(),
    otherName: optionalText(120),
    ...itemFields,
  })
  .refine((b) => (b.catalogueId ? catalogueEntry(b.catalogueId) !== null : Boolean(b.otherName)), {
    message: "Pick an item from the catalogue, or name it under Other.",
    path: ["catalogueId"],
  });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Kit Watch can only be managed from a logged-in session." });
  if (!(await kitWatchGate(res, ROUTE, caller.ownerId))) return;

  const now = new Date();
  if (req.method === "GET") {
    try {
      const view = await loadKitView(supabaseAdmin, caller.ownerId, await loadKev(now.getTime()), now);
      return res.status(200).json({
        ...view,
        catalogue: clientCatalogue(),
        categories: CATEGORY_ORDER.map((id) => ({ id, label: KIT_CATEGORY_LABELS[id] })),
      });
    } catch (err) {
      return respondInternalError(res, ROUTE, err as { message?: string });
    }
  }

  const body = parseBody(createSchema, req.body, res);
  if (!body) return;

  const limit = await checkRateLimit(caller.ownerId, "kit-watch-save", SAVE_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const { count, error: countError } = await supabaseAdmin.from("kit_items").select("id", { count: "exact", head: true }).eq("owner", caller.ownerId);
  if (countError) {
    if (isMissingSchemaError(countError)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, countError);
  }
  if ((count ?? 0) >= MAX_KIT_ITEMS) return res.status(400).json({ error: `Kit Watch holds up to ${MAX_KIT_ITEMS} items. Remove one you no longer use first.` });

  const { data, error } = await supabaseAdmin
    .from("kit_items")
    .insert({
      owner: caller.ownerId,
      catalogue_id: body.catalogueId ?? null,
      other_name: body.catalogueId ? null : body.otherName,
      label: body.label,
      model: body.model,
      version: body.version,
      notes: body.notes,
      quantity: body.quantity ?? 1,
      created_by: caller.ownerId,
      version_updated_at: body.version ? now.toISOString() : null,
    })
    .select(KIT_ITEM_COLUMNS)
    .single();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, error);
  }

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "kit_item.created",
    resourceType: "kit_item",
    resourceId: (data as KitItemRow).id,
    metadata: { catalogue_id: body.catalogueId ?? null },
  });
  // Asset register (best-effort, never fails the save).
  await syncKitItem(supabaseAdmin, caller.ownerId, data as KitItemRow);

  // Saved either way: a check that can't run now is left "pending" for the job.
  const checked = await checkItemNow(supabaseAdmin, data as KitItemRow, await requestDeps(supabaseAdmin, now));
  if (checked.error) console.warn(`[${ROUTE}] check deferred to the job: ${checked.error}`);
  const view = await loadKitView(supabaseAdmin, caller.ownerId, await loadKev(now.getTime()), now).catch(() => null);
  const item = view?.items.find((i) => i.id === checked.item.id) ?? toClientItem(checked.item, [], null, now);
  return res.status(201).json({ item });
}
