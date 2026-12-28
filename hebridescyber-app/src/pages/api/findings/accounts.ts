// GET /api/findings/accounts — whose findings the caller can read: their own
// account, then the owner of every team they're on (read-only, 007_teams.sql).
// Session only. Feeds the Findings Explorer's account switcher; the list
// itself is GET /api/findings?account=<ownerId>.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { rightsFor } from "@/lib/accountRights";
import { planGates } from "@/lib/planAccess";
import { listViewableAccounts } from "@/lib/teamAccess";
import { TICKET_PROVIDERS } from "@/lib/ticketProviderList";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(200).json({ accounts: [{ ownerId: caller.ownerId, email: null, role: "owner", own: true }] });

  const teams = await listViewableAccounts(supabaseAdmin, caller.ownerId);
  // A ticket on a team's scan goes to the owner's tracker, so whether there is
  // one matters only to a role that can raise it. Unread counts as none.
  const acting = teams.filter((t) => rightsFor(t.role).ticket).map((t) => t.ownerId);
  const { data: trackers } = acting.length > 0
    ? await supabaseAdmin.from("ticket_integrations").select("owner").in("owner", acting).in("provider", [...TICKET_PROVIDERS])
    : { data: [] };
  const tracked = new Set(((trackers ?? []) as Array<{ owner: string }>).map((t) => t.owner));
  // An agency's clients, for a role that includes them. A plan that couldn't be read leaves them out of the menu.
  const withClients = teams.filter((t) => rightsFor(t.role).clients).map((t) => t.ownerId);
  const plan = await planGates(supabaseAdmin, withClients);
  const hasClients = (id: string) => withClients.includes(id) && plan(id, "agency") === "ok";
  return res.status(200).json({
    accounts: [{ ownerId: caller.ownerId, email: null, role: "owner", own: true }, ...teams.map((t) => ({ ...t, own: false, ...(acting.includes(t.ownerId) ? { ticketing: tracked.has(t.ownerId) } : {}), ...(hasClients(t.ownerId) ? { clients: true } : {}) }))],
  });
}
