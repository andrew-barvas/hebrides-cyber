// PATCH /api/v1/threats/{slug}/exposures/{id} — change an exposure's status,
// assignee or patched date (docs/THREAT-WATCH.md §7.2, docs/API.md).
//   body { status?: "open" | "in_progress" | "patched_unverified",
//          assignee?: uuid | null, patched_at?: ISO time | null }
// Scope threats:write (opt-in), Agency and Lookout Assured. A move the state
// machine refuses is 409; another account's exposure is 404. Risk acceptance
// stays in the dashboard: it needs a person.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { SLUG_RE, threatsApiGate, threatsApiOpen, UUID_RE } from "@/lib/threatWatch/apiV1";
import { tellAssignee } from "@/lib/threatWatch/assignedNotice";
import { exposureUpdateSchema, updateExposure } from "@/lib/threatWatch/exposureUpdate";
import { parseBody } from "@/lib/validate";

const ROUTE = "v1/threats/[slug]/exposures/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["PATCH"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:write"));
  if (!caller) return;

  const slug = typeof req.query.slug === "string" ? req.query.slug : "";
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!SLUG_RE.test(slug) || !UUID_RE.test(id)) return res.status(404).json({ error: "Exposure not found" });
  const update = parseBody(exposureUpdateSchema, req.body, res);
  if (!update) return;

  const { data: threat, error } = await supabaseAdmin.from("threats").select("id").eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!threat) return res.status(404).json({ error: "Exposure not found" });

  const result = await updateExposure(supabaseAdmin, {
    ownerId: caller.ownerId,
    actorId: caller.ownerId,
    threatId: (threat as { id: string }).id,
    exposureId: id,
    update,
    source: caller.via === "key" ? "api_key" : "api_session",
  });
  if (!result.ok) {
    if (result.status === 500) return respondInternalError(res, ROUTE, { message: result.error });
    return res.status(result.status).json({ error: result.error, ...(result.code ? { code: result.code } : {}) });
  }
  if (result.assignedTo) await tellAssignee(supabaseAdmin, { ownerId: caller.ownerId, actorId: caller.ownerId, assigneeId: result.assignedTo, count: 1 });
  return res.status(200).json({ exposure: result.exposure });
}
