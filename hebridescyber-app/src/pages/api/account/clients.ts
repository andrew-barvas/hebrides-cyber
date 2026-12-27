// /api/account/clients: an agency's list of clients (MS-01, src/lib/clients.ts).
//   GET     { canEdit, clients, sites }
//   POST    { name, contactName?, contactEmail? }        adds one
//   PATCH   { clientId, name?, contact…?, archived? }    changes one
//   DELETE  { clientId }                                 its sites stay
//   PUT     { siteId, clientId | null }                  which client a site is for
// Session only, the caller's own account. Adding, changing and assigning need
// the Agency plan; reading, deleting and clearing don't, so nothing is stuck
// after a downgrade.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { MAX_CLIENTS, createClient, deleteClient, loadClients, setSiteClient, updateClient, type SaveResult } from "@/lib/clients";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";

const ROUTE = "account/clients";
const name = z.string().trim().min(1, "Give the client a name.").max(100, "Keep the name to 100 characters.");
const contact = {
  contactName: z.string().trim().max(100, "Keep the contact's name to 100 characters.").nullable().optional(),
  contactEmail: z.union([z.literal(""), z.string().trim().max(254).email("Enter a valid email address.")]).nullable().optional(),
};
const createSchema = z.object({ name, ...contact });
const updateSchema = z.object({ clientId: z.string().uuid(), name: name.optional(), ...contact, archived: z.boolean().optional() }).refine((b) => Object.keys(b).length > 1, "Nothing to change.");
const deleteSchema = z.object({ clientId: z.string().uuid() });
const assignSchema = z.object({ siteId: z.string().uuid(), clientId: z.string().uuid().nullable() });

const REFUSED = {
  name_taken: { status: 409, error: "You already have a client with that name." },
  too_many: { status: 409, error: `You can have up to ${MAX_CLIENTS} clients. Delete one you no longer need first.` },
  not_found: { status: 404, error: "That client isn't on your list. Reload the page and try again." },
} as const;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!["GET", "POST", "PATCH", "DELETE", "PUT"].includes(req.method ?? "")) {
    res.setHeader("Allow", "GET, POST, PATCH, DELETE, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Clients can only be managed when signed in, not with an API key." });
  const owner = caller.ownerId;
  res.setHeader("Cache-Control", "private, no-store");

  const answer = (result: SaveResult) => (result.status === "ok" ? res.status(200).json({ client: result.client }) : res.status(REFUSED[result.status].status).json({ error: REFUSED[result.status].error }));
  /** True once a refusal has been sent. */
  const needsAgency = async (): Promise<boolean> => {
    const gate = await planGate(supabaseAdmin, owner, "agency");
    if (gate === "error") respondInternalError(res, ROUTE, { message: "plan lookup failed" }, { publicMessage: "We couldn't check your plan. Please try again." });
    else if (gate === "denied") res.status(403).json({ error: "Client records are on the Agency plan and above.", code: "plan_required" });
    return gate !== "ok";
  };

  try {
    if (req.method === "GET") {
      const [records, gate] = await Promise.all([loadClients(supabaseAdmin, owner), planGate(supabaseAdmin, owner, "agency")]);
      if (gate === "error") throw new Error("plan lookup failed");
      return res.status(200).json({ canEdit: gate === "ok", ...records });
    }
    if (req.method === "POST") {
      const body = parseBody(createSchema, req.body, res);
      if (!body || (await needsAgency())) return;
      return answer(await createClient(supabaseAdmin, owner, body));
    }
    if (req.method === "PATCH") {
      const body = parseBody(updateSchema, req.body, res);
      if (!body || (await needsAgency())) return;
      const { clientId, ...fields } = body;
      return answer(await updateClient(supabaseAdmin, owner, clientId, fields));
    }
    if (req.method === "DELETE") {
      const body = parseBody(deleteSchema, req.body, res);
      if (!body) return;
      if (!(await deleteClient(supabaseAdmin, owner, body.clientId))) return res.status(404).json({ error: REFUSED.not_found.error });
      return res.status(200).json({ ok: true });
    }
    const body = parseBody(assignSchema, req.body, res);
    if (!body || (body.clientId !== null && (await needsAgency()))) return;
    if (!(await setSiteClient(supabaseAdmin, owner, body.siteId, body.clientId))) return res.status(404).json({ error: "That site or client isn't on your account. Reload the page and try again." });
    return res.status(200).json({ ok: true });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: req.method === "GET" ? "We couldn't load your clients. Please try again." : "That didn't save. Please try again." });
  }
}
