// GET    /api/clients/:id/logo               the picture, for the Clients page
// PUT    /api/clients/:id/logo { dataUrl }   a PNG or JPEG for this client's reports
// DELETE /api/clients/:id/logo               no logo any more
// ?account= works on an agency's whose team you're on (clientsHttp.ts)
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { dropLogo, fetchLogo, logosAvailable, readLogo, storeLogo } from "@/lib/clientLogos";
import { clientLogo, setClientLogo } from "@/lib/clients";
import { requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { parseBody } from "@/lib/validate";

// 1 MB as base64, with room for the rest of the request.
export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

const bodySchema = z.object({ dataUrl: z.string().min(1) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PUT" && req.method !== "DELETE") {
    res.setHeader("Allow", "GET, PUT, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), req.query.account, res);
  if (!caller) return;
  const { ownerId, actorId } = caller;
  const id = z.string().uuid().safeParse(req.query.id);
  if (!id.success) return res.status(404).json({ error: "Client not found" });

  const current = await clientLogo(supabaseAdmin, ownerId, id.data);
  if (!current.ok) return respondClientFailure(res, current);

  if (req.method === "GET") {
    if (!current.logoUrl) return res.status(404).json({ error: "This client has no logo." });
    try {
      const file = await fetchLogo(ownerId, current.logoUrl);
      if (!file?.type) return res.status(404).json({ error: "This client has no logo." });
      res.setHeader("Content-Type", file.type);
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "private, no-store");
      return res.status(200).send(file.data);
    } catch (err) {
      return respondInternalError(res, "clients/logo", err as Error, { publicMessage: "Couldn't load the logo. Try again." });
    }
  }

  let logoUrl: string | null = null;
  if (req.method === "PUT") {
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    if (!logosAvailable()) return res.status(503).json({ error: "Logos can't be stored on this server yet." });
    const read = await readLogo(body.dataUrl);
    if (!read.ok) return res.status(400).json({ error: read.error });
    try {
      logoUrl = await storeLogo(ownerId, read.logo);
    } catch (err) {
      return respondInternalError(res, "clients/logo", err as Error, { publicMessage: "Couldn't save the logo. Try again." });
    }
  }

  const saved = await setClientLogo(supabaseAdmin, ownerId, id.data, logoUrl);
  if (!saved.ok) {
    await dropLogo(ownerId, logoUrl);
    return respondClientFailure(res, saved);
  }
  await dropLogo(ownerId, current.logoUrl);
  await logAuditEvent(supabaseAdmin, { actorId, ownerId, action: logoUrl ? "client.logo_changed" : "client.logo_removed", resourceType: "client", resourceId: id.data, metadata: { name: current.name } });
  return res.status(200).json({ ok: true });
}
