// The email domains people can be invited to the team from (migration 197).
//   GET                 { domains }, empty for anyone
//   PUT { domains }     replaces the list
// Session only, and only for the team's owner: an admin who can invite must not
// be able to widen who that covers.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { MAX_INVITE_DOMAINS } from "@/lib/inviteDomains";
import { normaliseDomain } from "@/lib/phishing/config";
import { parseBody } from "@/lib/validate";

const ROUTE = "team/invite-domains";
const bodySchema = z.object({ domains: z.array(z.string().max(300)).max(MAX_INVITE_DOMAINS, `Enter at most ${MAX_INVITE_DOMAINS} domains.`) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PUT") {
    res.setHeader("Allow", "GET, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Teams can only be managed from a logged-in session, not with an API key." });
  const owner = caller.ownerId;

  const { data, error } = await supabaseAdmin.from("teams").select("id, invite_domains").eq("owner_id", owner).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "Choosing email domains isn't enabled on this server yet (database migration 197 pending)." });
    return respondInternalError(res, ROUTE, error);
  }
  if (!data) return res.status(404).json({ error: "You don't have a team yet." });
  const team = data as { id: string; invite_domains: string[] };
  if (req.method === "GET") return res.status(200).json({ domains: team.invite_domains });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const domains = new Set<string>();
  for (const typed of body.domains) {
    const domain = normaliseDomain(typed.trim().replace(/^@/, ""));
    if (!domain) return res.status(400).json({ error: `"${typed.trim()}" isn't a domain. Enter one like example.com.` });
    domains.add(domain);
  }
  const list = [...domains];
  const saved = await supabaseAdmin.from("teams").update({ invite_domains: list }).eq("id", team.id);
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  await logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action: "team.invite_domains_changed", resourceType: "team", resourceId: team.id, metadata: { domains: list.length > 0 ? list : "any" } });
  return res.status(200).json({ domains: list });
}
