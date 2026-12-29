// /api/lookout/contacts: who to contact at a Lookout customer
// (src/lib/lookoutContacts.ts). Logged-in session only, the caller's own.
//   GET  → { contacts, limit }, the call list first
//   POST { name, role?, email?, phone?, gets_reports?, urgent_order? } → 201 { contact }
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkContact, LOOKOUT_CONTACT_COLUMNS, MAX_LOOKOUT_CONTACTS, sortContacts, type LookoutContact } from "@/lib/lookoutContacts";
import { contactsOwner, mayChangeContacts, PLACE_TAKEN } from "@/lib/lookoutContactsHttp";

const ROUTE = "lookout/contacts";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const owner = contactsOwner(req, res, ["GET", "POST"], await authenticateApiRequest(req));
  if (!owner) return;

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.from("lookout_contacts").select(LOOKOUT_CONTACT_COLUMNS).eq("owner", owner);
    if (error) return respondInternalError(res, ROUTE, error);
    return res.status(200).json({ contacts: sortContacts((data ?? []) as LookoutContact[]), limit: MAX_LOOKOUT_CONTACTS });
  }

  const checked = checkContact(req.body);
  if (!checked.ok) return res.status(400).json({ error: checked.error });
  if (!(await mayChangeContacts(res, owner))) return;

  const existing = await supabaseAdmin.from("lookout_contacts").select("id").eq("owner", owner);
  if (existing.error) return respondInternalError(res, ROUTE, existing.error);
  if ((existing.data ?? []).length >= MAX_LOOKOUT_CONTACTS) return res.status(400).json({ error: `You can keep up to ${MAX_LOOKOUT_CONTACTS} contacts. Remove one you no longer need first.` });

  const saved = await supabaseAdmin.from("lookout_contacts").insert({ owner, ...checked.contact }).select(LOOKOUT_CONTACT_COLUMNS).single();
  if (saved.error?.code === "23505") return res.status(409).json({ error: PLACE_TAKEN });
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  const contact = saved.data as unknown as LookoutContact;
  await logAuditEvent(supabaseAdmin, {
    actorId: owner,
    ownerId: owner,
    action: "lookout_contact.created",
    resourceType: "lookout_contact",
    resourceId: contact.id,
    metadata: { gets_reports: contact.gets_reports, urgent_order: contact.urgent_order },
  });
  return res.status(201).json({ contact });
}
