// POST /api/questionnaires/[id]/fill { dataUrl } → the customer's own Word file
// with their accepted answers written in (src/lib/questionnaire/wordFile.ts). We
// don't keep the file they uploaded, so they send it again, and one that no
// longer holds the same questions is refused. Only accepted answers go in: this
// is the file they send on. Pro plan and above, session only, the caller's own.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";
import { decodeUpload } from "@/lib/questionnaire/spreadsheet";
import { exportFileName, loadQuestionnaire, NOT_ENABLED } from "@/lib/questionnaire/store";
import { fillWordQuestionnaire } from "@/lib/questionnaire/wordFile";

const ROUTE = "questionnaires/[id]/fill";
const FILL_POLICY = { max: 30, windowSeconds: 3600 };

export const config = { api: { bodyParser: { sizeLimit: "7mb" } } };

const schema = z.object({ dataUrl: z.string().min(1) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Questionnaires can only be managed from a logged-in session." });

  const id = String(req.query.id ?? "");
  if (!z.string().uuid().safeParse(id).success) return res.status(400).json({ error: "id must be a questionnaire id" });
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  const gate = await planGate(supabaseAdmin, caller.ownerId, "pro");
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  if (gate === "denied") return res.status(403).json({ error: "The questionnaire autopilot is on the Pro plan and above.", code: "plan_required" });

  const limit = await checkRateLimit(caller.ownerId, "questionnaire-fill", FILL_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many files. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const loaded = await loadQuestionnaire(supabaseAdmin, caller.ownerId, id);
  if (!loaded.ok) {
    if (loaded.notFound) return res.status(404).json({ error: "Questionnaire not found" });
    if (isMissingSchemaError(loaded.error as { code?: string })) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, loaded.error as { message?: string });
  }
  if (loaded.questionnaire.source_format !== "docx") return res.status(400).json({ error: "This questionnaire didn't come from a Word file. Export it as .xlsx or .csv instead." });
  const accepted = new Map(loaded.answers.filter((a) => a.status === "accepted").map((a) => [a.row_index, a.answer]));
  if (accepted.size === 0) return res.status(400).json({ error: "Accept at least one answer first. Only accepted answers are written into the file." });

  const decoded = decodeUpload(body.dataUrl);
  if (!decoded.ok) return res.status(400).json({ error: decoded.error });
  const filled = fillWordQuestionnaire(decoded.bytes, loaded.questionnaire.rows, accepted);
  if (!filled.ok) return res.status(400).json({ error: filled.error });

  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
  res.setHeader("Content-Disposition", `attachment; filename="${exportFileName(loaded.questionnaire.name, "docx")}"`);
  return res.status(200).send(Buffer.from(filled.file));
}
