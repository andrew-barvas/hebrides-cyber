// POST /api/asset-register/import — a customer's own asset list
// (docs/ASSET-REGISTER.md §8.4a).
//   { fileName, dataUrl }  compares an .xlsx or .csv with the register and
//                          answers what each row would do. Saves nothing.
//   { rows }               saves up to 25 of those rows, comparing them again.
//   ?account=<owner id>    a team member working on that owner's register
// Hidden (404) while ASSET_REGISTER_ENABLED is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { canEditAny } from "@/lib/assetRegister/access";
import { firstQueryValue, resolveRegisterContext } from "@/lib/assetRegister/http";
import { HEADING_SCAN_ROWS, IMPORT_FIELDS, planImport, readList, type ImportField } from "@/lib/assetRegister/importList";
import { IMPORT_BATCH, IMPORT_MAX_ROWS } from "@/lib/assetRegister/importLimits";
import { loadImportContext, saveImport } from "@/lib/assetRegister/importStore";
import { decodeUpload, formatFromName, readSheets } from "@/lib/questionnaire/spreadsheet";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const ROUTE = "asset-register/import";
const READ_POLICY = { max: 30, windowSeconds: 60 * 60 };
// The longest list, saved twice.
const SAVE_POLICY = { max: (2 * IMPORT_MAX_ROWS) / IMPORT_BATCH, windowSeconds: 60 * 60 };

export const config = { api: { bodyParser: { sizeLimit: "7mb" } } };

const text = z.string().max(4000);
const rowSchema = z.object({ line: z.number().int().min(1), ...(Object.fromEntries(IMPORT_FIELDS.map((f) => [f, text])) as Record<ImportField, typeof text>) });
const bodySchema = z.union([z.object({ rows: z.array(rowSchema).min(1).max(IMPORT_BATCH) }), z.object({ fileName: z.string().trim().min(1).max(200), dataUrl: z.string().min(1) })]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const saving = "rows" in body;

  const limit = await checkRateLimit(caller.ownerId, saving ? "asset-register-import-save" : "asset-register-import", saving ? SAVE_POLICY : READ_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many imports. Please try again later." });
  }

  const ctx = await resolveRegisterContext(supabaseAdmin, res, ROUTE, caller.ownerId, firstQueryValue(req.query.account));
  if (!ctx) return;
  if (!canEditAny(ctx.role)) return res.status(403).json({ error: "Your team role can't change the asset register." });
  // Without this, their devices and kit would look as if they weren't on the register.
  if (!ctx.kindsComplete) return res.status(503).json({ error: "We couldn't check your plan for devices and office kit, so we can't compare your list. Please try again shortly." });
  const who = { ownerId: ctx.ownerId, actorId: caller.ownerId, role: ctx.role, kinds: ctx.kinds, now: new Date() };
  res.setHeader("Cache-Control", "no-store");

  if (saving) {
    const saved = await saveImport(supabaseAdmin, who, body.rows);
    if (!saved.ok) return respondInternalError(res, ROUTE, saved.cause ?? null, { publicMessage: "Could not save these rows." });
    return res.status(200).json({ results: saved.value });
  }

  const format = formatFromName(body.fileName);
  if (!format) return res.status(400).json({ error: "Upload an .xlsx or .csv file." });
  const upload = decodeUpload(body.dataUrl);
  if (!upload.ok) return res.status(400).json({ error: upload.error });
  // Enough rows to tell a list that's too long from one that fits.
  const sheets = await readSheets(upload.bytes, format, HEADING_SCAN_ROWS + IMPORT_MAX_ROWS + 1);
  if (!sheets.ok) return res.status(400).json({ error: sheets.error });
  const list = readList(sheets.sheets);
  if (!list.ok) return res.status(400).json({ error: list.error });

  const context = await loadImportContext(supabaseAdmin, who);
  if (!context.ok) return respondInternalError(res, ROUTE, context.cause ?? null, { publicMessage: "Could not compare your list with the register." });
  const rows = planImport(list.rows, context.value).map(({ row, outcome, changes, reason }) => ({ row, outcome, changes, reason }));
  return res.status(200).json({ rows, ignored: list.ignored });
}
