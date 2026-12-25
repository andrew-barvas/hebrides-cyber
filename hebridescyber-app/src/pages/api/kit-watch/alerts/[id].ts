// /api/kit-watch/alerts/[id] — patch evidence for one Kit Watch alert. Pro
// plan and above, session only.
//   PATCH { patchedOn: "YYYY-MM-DD", note?, version? } → { item }
//         The customer installed the fix on that day. With a version, the
//         item's version is updated too and checked again, which clears the
//         alert when the new version is out of the vulnerable range.
//   PATCH { patchedOn: null } → { item }: undoes the "updated" mark.
//
// The date is the evidence the Cyber Essentials 14-day rule asks for, so it
// can't be in the future or before the alert was raised.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { parseBody } from "@/lib/validate";
import { kitWatchGate, optionalText } from "@/lib/kitWatch/http";
import { KIT_ITEM_COLUMNS, type KitItemRow } from "@/lib/kitWatch/job";
import { NOT_ENABLED, checkItemNow, loadKitView, loadOwnedItem, requestDeps, toClientItem } from "@/lib/kitWatch/service";
import { loadKev } from "@/lib/scanners/threatIntel";

const ROUTE = "kit-watch/alerts/[id]";
const idSchema = z.string().uuid();

const schema = z.object({
  patchedOn: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "patchedOn must be a date, YYYY-MM-DD")
    // A round trip, because Date.parse rolls 31 February over into March.
    .refine((d) => {
      const t = new Date(`${d}T00:00:00Z`);
      return !Number.isNaN(t.getTime()) && t.toISOString().slice(0, 10) === d;
    }, "patchedOn must be a real date")
    .nullable(),
  note: optionalText(500),
  version: optionalText(60),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH") {
    res.setHeader("Allow", "PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Kit Watch can only be managed from a logged-in session." });
  const id = idSchema.safeParse(req.query.id);
  if (!id.success) return res.status(400).json({ error: "Not an alert id." });
  if (!(await kitWatchGate(res, ROUTE, caller.ownerId))) return;

  const body = parseBody(schema, req.body, res);
  if (!body) return;

  const { data: alert, error } = await supabaseAdmin
    .from("emerging_threat_alerts")
    .select("id, kit_item_id, matched_at")
    .eq("id", id.data)
    .eq("owner", caller.ownerId)
    .not("kit_item_id", "is", null)
    .maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, error);
  }
  if (!alert) return res.status(404).json({ error: "Alert not found" });

  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  if (body.patchedOn && body.patchedOn > today) return res.status(400).json({ error: "The update date can't be in the future." });
  if (body.patchedOn && body.patchedOn < String(alert.matched_at).slice(0, 10)) {
    return res.status(400).json({ error: "The update date can't be before the alert. If you updated earlier, enter the new version instead: the alert clears when it's out of range." });
  }

  const { error: updateError } = await supabaseAdmin
    .from("emerging_threat_alerts")
    .update(
      body.patchedOn
        ? { patched_on: body.patchedOn, resolution_note: body.note, resolved_at: now.toISOString(), resolved_by: caller.ownerId }
        : { patched_on: null, resolution_note: null, resolved_at: null, resolved_by: null }
    )
    .eq("id", id.data)
    .eq("owner", caller.ownerId);
  if (updateError) return respondInternalError(res, ROUTE, updateError);

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: body.patchedOn ? "kit_alert.resolved" : "kit_alert.reopened",
    resourceType: "kit_alert",
    resourceId: id.data,
    metadata: { patched_on: body.patchedOn, version_changed: Boolean(body.version) },
  });

  const { item, error: itemError } = await loadOwnedItem(supabaseAdmin, caller.ownerId, alert.kit_item_id as string);
  if (itemError) return respondInternalError(res, ROUTE, itemError);
  if (!item) return res.status(404).json({ error: "Item not found" });

  let current: KitItemRow = item;
  if (body.version && body.version !== item.version) {
    const { data: saved, error: versionError } = await supabaseAdmin
      .from("kit_items")
      .update({ version: body.version, version_updated_at: now.toISOString(), updated_at: now.toISOString() })
      .eq("id", item.id)
      .eq("owner", caller.ownerId)
      .select(KIT_ITEM_COLUMNS)
      .maybeSingle();
    if (versionError) return respondInternalError(res, ROUTE, versionError);
    if (saved) {
      current = saved as KitItemRow;
      const checked = await checkItemNow(supabaseAdmin, current, await requestDeps(supabaseAdmin, now));
      if (checked.error) console.warn(`[${ROUTE}] check deferred to the job: ${checked.error}`);
    }
  }

  const view = await loadKitView(supabaseAdmin, caller.ownerId, await loadKev(now.getTime()), now).catch(() => null);
  return res.status(200).json({ item: view?.items.find((i) => i.id === current.id) ?? toClientItem(current, [], null, now) });
}
