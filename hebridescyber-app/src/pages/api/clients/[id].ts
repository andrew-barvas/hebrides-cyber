// PATCH  /api/clients/:id { name?, archived?, hosts? }  rename, archive, or set which sites are theirs
// DELETE /api/clients/:id                               forget the client; its sites and scans stay. The owner only, on any plan
// ?account= changes an agency's whose team you're on (clientsHttp.ts)
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { dropLogo } from "@/lib/clientLogos";
import { deleteClient, updateClient } from "@/lib/clients";
import { clientName, requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { parseBody } from "@/lib/validate";

const bodySchema = z
  .object({ name: clientName.optional(), archived: z.boolean().optional(), hosts: z.array(z.string().min(1).max(253)).max(1000).optional() })
  .refine((b) => Object.values(b).some((v) => v !== undefined), "nothing to change");

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH" && req.method !== "DELETE") {
    res.setHeader("Allow", "PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), req.query.account, res, { heldToo: req.method === "DELETE", ownerOnly: req.method === "DELETE" });
  if (!caller) return;
  const { ownerId, actorId } = caller;
  const id = z.string().uuid().safeParse(req.query.id);
  if (!id.success) return res.status(404).json({ error: "Client not found" });

  if (req.method === "DELETE") {
    const gone = await deleteClient(supabaseAdmin, ownerId, id.data);
    if (!gone.ok) return respondClientFailure(res, gone);
    await dropLogo(ownerId, gone.logoUrl);
    await logAuditEvent(supabaseAdmin, { actorId, ownerId, action: "client.deleted", resourceType: "client", resourceId: id.data, metadata: { name: gone.name } });
    return res.status(200).json({ ok: true });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const done = await updateClient(supabaseAdmin, ownerId, id.data, body);
  if (!done.ok) return respondClientFailure(res, done);
  await logAuditEvent(supabaseAdmin, {
    actorId,
    ownerId,
    action: "client.updated",
    resourceType: "client",
    resourceId: id.data,
    metadata: { ...(body.name === undefined ? {} : { name: body.name }), ...(body.archived === undefined ? {} : { archived: body.archived }), ...(body.hosts ? { sites: body.hosts.length } : {}) },
  });
  return res.status(200).json({ ok: true });
}
