// GET /api/clients/sites                      the names to choose from, and whose each site is
// PUT /api/clients/sites { hosts, clientId }  make these sites one client's, or nobody's (null)
// For the Assets page: your own sites, on the Agency plan. /api/clients also
// works out every client's figures, which that page doesn't need.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { chooseClientFor, loadClients, siteClients } from "@/lib/clients";
import { requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ hosts: z.array(z.string().min(1).max(253)).min(1).max(1000), clientId: z.string().uuid().nullable() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PUT") {
    res.setHeader("Allow", "GET, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), undefined, res);
  if (!caller) return;
  const { ownerId, actorId } = caller;

  if (req.method === "GET") {
    const known = await loadClients(supabaseAdmin, ownerId);
    return known.ok ? res.status(200).json(siteClients(known.clients, known.clientOf)) : respondClientFailure(res, known);
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const done = await chooseClientFor(supabaseAdmin, ownerId, body.hosts, body.clientId);
  if (!done.ok) return respondClientFailure(res, done);
  await logAuditEvent(supabaseAdmin, { actorId, ownerId, action: "client.sites_chosen", resourceType: "client", resourceId: body.clientId, metadata: { client: done.name ?? "none", sites: body.hosts.length } });
  return res.status(200).json({ ok: true });
}
