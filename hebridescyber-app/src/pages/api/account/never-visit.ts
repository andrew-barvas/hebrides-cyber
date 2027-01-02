// POST: the pages of one monitored site our scans must never visit
// (src/lib/leftOut.ts). Replaces the whole list; an empty one clears it.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { leftOutProblem, sameSiteHost, tidyLeftOut } from "@/lib/leftOutPaths";
import { readAllRows } from "@/lib/pagedRead";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ targetUrl: z.string().url(), paths: z.array(z.string().max(2_000)).max(500) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  const sites = await readAllRows<{ id: string; target_url: string }>(() => supabaseAdmin.from("monitored_targets").select("id, target_url").eq("owner", caller.ownerId));
  if (!sites.ok) return respondInternalError(res, "account/never-visit", sites.error);
  const site = sites.rows.find((s) => s.target_url === body.targetUrl);
  if (!site) return res.status(404).json({ error: "That site isn't one of your monitored sites." });

  const host = new URL(body.targetUrl).hostname;
  const onHost = sites.rows.map((s) => s.target_url).filter((u) => URL.canParse(u) && sameSiteHost(new URL(u).hostname, host));
  const paths = [...new Set(body.paths.filter((p) => p.trim()).map(tidyLeftOut))];
  const problem = leftOutProblem(paths, onHost);
  if (problem) return res.status(400).json({ error: problem });

  const { data, error } = await supabaseAdmin.from("monitored_targets").update({ never_visit: paths }).eq("owner", caller.ownerId).eq("id", site.id).select("id");
  if (error) return respondInternalError(res, "account/never-visit", error);
  if (!data?.length) return res.status(404).json({ error: "That site isn't one of your monitored sites." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "never_visit.updated",
    resourceType: "monitored_target",
    resourceId: site.id,
    metadata: { target_url: body.targetUrl, pages: paths.length },
  });
  return res.status(200).json({ ok: true, paths });
}
