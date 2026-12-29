// /api/lookout/contacts/<id>: one of the caller's Lookout contacts.
//   PUT    the whole contact, as in POST → { contact }. It replaces what was saved.
//   DELETE → 204
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { changedFields, checkContact, LOOKOUT_CONTACT_COLUMNS, type LookoutContact } from "@/lib/lookoutContacts";
import { contactsOwner, mayChangeContacts, PLACE_TAKEN } from "@/lib/lookoutContactsHttp";

const ROUTE = "lookout/contacts/[id]";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NOT_FOUND = { error: "That contact wasn't found." };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const owner = contactsOwner(req, res, ["PUT", "DELETE"], await authenticateApiRequest(req));
  if (!owner) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json(NOT_FOUND);
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action, resourceType: "lookout_contact", resourceId: id, metadata });

  if (req.method === "DELETE") {
    if (!(await mayChangeContacts(res, owner))) return;
    const { data, error } = await supabaseAdmin.from("lookout_contacts").delete().eq("id", id).eq("owner", owner).select("id");
    if (error) return respondInternalError(res, ROUTE, error);
    if ((data ?? []).length === 0) return res.status(404).json(NOT_FOUND);
    await audit("lookout_contact.deleted", {});
    return res.status(204).end();
  }

  const checked = checkContact(req.body);
  if (!checked.ok) return res.status(400).json({ error: checked.error });
  if (!(await mayChangeContacts(res, owner))) return;
  const before = await supabaseAdmin.from("lookout_contacts").select(LOOKOUT_CONTACT_COLUMNS).eq("id", id).eq("owner", owner).maybeSingle();
  if (before.error) return respondInternalError(res, ROUTE, before.error);
  if (!before.data) return res.status(404).json(NOT_FOUND);

  const saved = await supabaseAdmin
    .from("lookout_contacts")
    .update({ ...checked.contact, updated_at: new Date().toISOString() })
    .eq("id", id)
    .eq("owner", owner)
    .select(LOOKOUT_CONTACT_COLUMNS)
    .maybeSingle();
  if (saved.error?.code === "23505") return res.status(409).json({ error: PLACE_TAKEN });
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  if (!saved.data) return res.status(404).json(NOT_FOUND);
  const contact = saved.data as unknown as LookoutContact;
  await audit("lookout_contact.updated", { fields: changedFields(before.data as unknown as LookoutContact, contact), gets_reports: contact.gets_reports, urgent_order: contact.urgent_order });
  return res.status(200).json({ contact });
}
