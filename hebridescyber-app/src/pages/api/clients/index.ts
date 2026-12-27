// GET  /api/clients           every client with their sites' figures, worst first
// POST /api/clients { name }  add one
// The account owner's own clients (src/lib/clients.ts), on the Agency plan.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { createClient, loadClients, summariseClients } from "@/lib/clients";
import { clientName, requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { loadPortfolioInput } from "@/lib/portfolioData";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ name: clientName });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const ownerId = await requireAgency(req, res);
  if (!ownerId) return;

  if (req.method === "POST") {
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    const made = await createClient(supabaseAdmin, ownerId, body.name);
    if (!made.ok) return respondClientFailure(res, made);
    await logAuditEvent(supabaseAdmin, { actorId: ownerId, ownerId, action: "client.created", resourceType: "client", resourceId: made.client.id, metadata: { name: made.client.name } });
    return res.status(201).json({ client: { id: made.client.id, name: made.client.name } });
  }

  try {
    const [input, known] = await Promise.all([loadPortfolioInput(supabaseAdmin, ownerId), loadClients(supabaseAdmin, ownerId)]);
    if (!known.ok) return respondClientFailure(res, known);
    return res.status(200).json(summariseClients(input, known.clients, known.clientOf));
  } catch (err) {
    return respondInternalError(res, "clients", err as Error, { publicMessage: "Could not load your clients. Try again." });
  }
}
