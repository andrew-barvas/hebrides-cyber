// GET  /api/clients           every client with their sites' figures, worst first
// POST /api/clients { name }  add one
// The caller's own clients (src/lib/clients.ts), or with ?account= an agency's
// whose team they're on (clientsHttp.ts), on the Agency plan.
// An account that has left the plan gets { kept } from GET: names and sites only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { clientReportsOf, type ClientsPage } from "@/lib/clientReports";
import { createClient, keptClients, loadClients, summariseClients } from "@/lib/clients";
import { loadClientSignals } from "@/lib/clientSignals";
import { clientName, requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { loadPortfolioInput } from "@/lib/portfolioData";
import { softwareByClient } from "@/lib/softwareListClients";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ name: clientName });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), req.query.account, res, { heldToo: req.method === "GET" });
  if (!caller) return;
  const { ownerId, actorId } = caller;

  if (req.method === "POST") {
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    const made = await createClient(supabaseAdmin, ownerId, body.name);
    if (!made.ok) return respondClientFailure(res, made);
    await logAuditEvent(supabaseAdmin, { actorId, ownerId, action: "client.created", resourceType: "client", resourceId: made.client.id, metadata: { name: made.client.name } });
    return res.status(201).json({ client: { id: made.client.id, name: made.client.name } });
  }

  if (!caller.onPlan) {
    const known = await loadClients(supabaseAdmin, ownerId);
    return known.ok ? res.status(200).json(keptClients(known.clients, known.clientOf)) : respondClientFailure(res, known);
  }
  try {
    const [input, known, scheduled, software] = await Promise.all([loadPortfolioInput(supabaseAdmin, ownerId), loadClients(supabaseAdmin, ownerId), clientReportsOf(supabaseAdmin, ownerId), softwareByClient(supabaseAdmin, ownerId)]);
    if (!known.ok) return respondClientFailure(res, known);
    if (!scheduled.ok) return respondClientFailure(res, scheduled);
    const signals = await loadClientSignals(supabaseAdmin, ownerId, input, known.clientOf, { shared: ownerId !== actorId });
    const answer = summariseClients(input, known.clients, known.clientOf, signals.byClient);
    const page: ClientsPage = { ...answer, clients: answer.clients.map((c) => ({ ...c, report: scheduled.reports.get(c.id) ?? null, software: software?.get(c.id) ?? null, signals: signals.byClient.get(c.id) })), softwareKnown: software !== null, signalsUnread: signals.couldNotCheck };
    return res.status(200).json(page);
  } catch (err) {
    return respondInternalError(res, "clients", err as Error, { publicMessage: "Could not load your clients. Try again." });
  }
}
