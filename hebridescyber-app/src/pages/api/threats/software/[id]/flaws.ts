// /api/threats/software/<id>/flaws: say a flaw in one of the caller's parts
// lists doesn't affect them (src/lib/softwareFlawStatements.ts).
//   PUT    { e, n, v, flaw, justification, detail, reviewOn } → { statement }
//   DELETE { statementId } → 204, and the flaw counts again
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { MAX_REVIEW_DAYS, dayFrom } from "@/lib/softwareFlawStatements";
import { saveFlawStatement } from "@/lib/softwareFlawStatementStore";
import { MAX_PART_NAME, MAX_PART_VERSION, SOFTWARE_ECOSYSTEMS, type SoftwarePart } from "@/lib/softwareListParse";
import type { SoftwareListResult } from "@/lib/softwareLists";
import { threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";
import { NOT_AFFECTED_JUSTIFICATIONS, VEX_DETAIL_MAX, VEX_DETAIL_MIN } from "@/lib/threatWatch/vexJustifications";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/software/[id]/flaws";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EDITS = { max: 300, windowSeconds: 3600 };

const statementSchema = z.object({
  e: z.enum(SOFTWARE_ECOSYSTEMS),
  n: z.string().min(1).max(MAX_PART_NAME),
  v: z.string().min(1).max(MAX_PART_VERSION),
  flaw: z.string().min(1).max(100),
  justification: z.enum(NOT_AFFECTED_JUSTIFICATIONS),
  detail: z.string().trim().min(VEX_DETAIL_MIN).max(VEX_DETAIL_MAX),
  reviewOn: z.iso.date().refine((d) => d >= dayFrom(new Date(), 1) && d <= dayFrom(new Date(), MAX_REVIEW_DAYS), "choose a date from tomorrow to a year from now"),
});
const withdrawSchema = z.object({ statementId: z.string().regex(UUID_RE) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["PUT", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatBoardGate(res, ROUTE, caller)) || !caller) return;
  const { ownerId } = caller;
  if (!(await threatExposuresGate(res, ROUTE, ownerId))) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json({ error: "That list wasn't found." });
  const limit = await checkRateLimit(ownerId, "software-flaw-edit", EDITS);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const audit = (action: string, s: { part: string; version: string; flaw_id: string; justification?: string; review_on?: string }) =>
    logAuditEvent(supabaseAdmin, {
      actorId: ownerId, ownerId, action, resourceType: "software_list", resourceId: id,
      metadata: { part: `${s.part} ${s.version}`, flaw: s.flaw_id, ...(s.justification && { justification: s.justification, review_on: s.review_on }) },
    });

  if (req.method === "DELETE") {
    const body = parseBody(withdrawSchema, req.body, res);
    if (!body) return;
    const { data, error } = await supabaseAdmin.from("software_flaw_statements").delete().eq("id", body.statementId).eq("list_id", id).eq("owner", ownerId).select("part, version, flaw_id");
    if (error) return respondInternalError(res, ROUTE, error);
    const [gone] = (data ?? []) as Array<{ part: string; version: string; flaw_id: string }>;
    if (!gone) return res.status(404).json({ error: "That was already withdrawn." });
    await audit("software_flaw.counted_again", gone);
    return res.status(204).end();
  }

  const body = parseBody(statementSchema, req.body, res);
  if (!body) return;
  const { data, error } = await supabaseAdmin.from("software_lists").select("id, owner, components, result").eq("id", id).eq("owner", ownerId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!data) return res.status(404).json({ error: "That list wasn't found." });
  const saved = await saveFlawStatement(supabaseAdmin, data as { id: string; owner: string; components: SoftwarePart[]; result: SoftwareListResult | null }, body, new Date());
  if (saved.ok) {
    await audit("software_flaw.set_aside", saved.statement);
    return res.status(200).json({ statement: saved.statement });
  }
  if (saved.reason === "failed") return respondInternalError(res, ROUTE, saved.error);
  return res.status(saved.reason === "limit" ? 400 : 409).json({ error: saved.error });
}
