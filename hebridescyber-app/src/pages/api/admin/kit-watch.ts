// Admin: Kit Watch's free-text "other" items, for mapping by hand.
//   GET   → { unmapped: [{ id, owner, other_name, model, version, created_at }], catalogue }
//           newest first, so the names customers type most can be added to
//           the catalogue (src/lib/kitWatch/catalogue.ts).
//   PATCH { id, catalogueId } → maps one item to a catalogue entry. The next
//           6-hourly Kit Watch run checks it (check_status goes back to
//           "pending"). Audited as kit_item.mapped.
// Raw error text on purpose: admin-only, the owner's diagnostic (CLAUDE.md 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { catalogueEntry, clientCatalogue } from "@/lib/kitWatch/catalogue";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin
      .from("kit_items")
      .select("id, owner, other_name, model, version, created_at")
      .is("catalogue_id", null)
      .order("created_at", { ascending: false })
      .limit(500);
    if (error) return res.status(500).json({ error: error.message });
    return res.status(200).json({ unmapped: data ?? [], catalogue: clientCatalogue().map(({ id, name }) => ({ id, name })) });
  }

  if (req.method === "PATCH") {
    const id = typeof req.body?.id === "string" ? req.body.id : "";
    const catalogueId = typeof req.body?.catalogueId === "string" ? req.body.catalogueId : "";
    if (!UUID_RE.test(id)) return res.status(400).json({ error: "id must be a kit item id" });
    if (!catalogueEntry(catalogueId)) return res.status(400).json({ error: "Unknown catalogue entry" });

    const { data, error } = await supabaseAdmin
      .from("kit_items")
      .update({ catalogue_id: catalogueId, check_status: "pending", check_note: null, updated_at: new Date().toISOString() })
      .eq("id", id)
      .select("id, owner, other_name")
      .maybeSingle();
    if (error) return res.status(500).json({ error: error.message });
    if (!data) return res.status(404).json({ error: "Item not found" });

    await logAuditEvent(supabaseAdmin, {
      actorId: adminId,
      ownerId: (data as { owner: string }).owner,
      action: "kit_item.mapped",
      resourceType: "kit_item",
      resourceId: id,
      metadata: { catalogue_id: catalogueId, other_name: (data as { other_name: string | null }).other_name, owner: (data as { owner: string }).owner },
    });
    return res.status(200).json({ ok: true });
  }

  res.setHeader("Allow", "GET, PATCH");
  return res.status(405).json({ error: "Method not allowed" });
}
