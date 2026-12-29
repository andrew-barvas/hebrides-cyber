// /api/threats/software: the caller's software parts lists (src/lib/softwareLists.ts).
// Pro and up, from a logged-in session.
//   GET  → { lists, limit }
//   POST { name, format, parts: [{ e, n, v }], total, skipped } → 201 { list }
//        The page reads the file in the browser, so only names and versions
//        arrive. A list with the same name is replaced. It is checked straight
//        away, and a check that fails is said to have failed.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { MAX_LIST_PARTS, MAX_PART_NAME, MAX_PART_VERSION, SOFTWARE_ECOSYSTEMS } from "@/lib/softwareListParse";
import { MAX_SOFTWARE_LISTS, SOFTWARE_CHECK_POLICY, SOFTWARE_LIST_SUMMARY_COLUMNS, checkAndSave } from "@/lib/softwareLists";
import { threatBoardGate, threatBoardOpen, threatExposuresGate } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/software";

const count = z.number().int().min(0).max(1_000_000);
const bodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  format: z.enum(["cyclonedx", "spdx"]),
  parts: z.array(z.object({ e: z.enum(SOFTWARE_ECOSYSTEMS), n: z.string().min(1).max(MAX_PART_NAME), v: z.string().min(1).max(MAX_PART_VERSION) })).min(1).max(MAX_LIST_PARTS),
  total: count,
  skipped: z.object({ unidentified: count, noVersion: count, unsupported: count, overLimit: count }),
});

export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "POST"])) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatBoardGate(res, ROUTE, caller)) || !caller) return;
  if (!(await threatExposuresGate(res, ROUTE, caller.ownerId))) return;

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.from("software_lists").select(SOFTWARE_LIST_SUMMARY_COLUMNS).eq("owner", caller.ownerId).order("name", { ascending: true }).limit(MAX_SOFTWARE_LISTS);
    if (error) return respondInternalError(res, ROUTE, error);
    return res.status(200).json({ lists: data ?? [], limit: MAX_SOFTWARE_LISTS });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(caller.ownerId, "software-list-check", SOFTWARE_CHECK_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many checks. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const existing = await supabaseAdmin.from("software_lists").select("id, name").eq("owner", caller.ownerId);
  if (existing.error) return respondInternalError(res, ROUTE, existing.error);
  const names = ((existing.data ?? []) as Array<{ name: string }>).map((l) => l.name);
  const replaced = names.includes(body.name);
  if (!replaced && names.length >= MAX_SOFTWARE_LISTS) return res.status(400).json({ error: `You can keep up to ${MAX_SOFTWARE_LISTS} lists. Delete one you no longer need first.` });

  const now = new Date();
  // A replaced list starts again: its old result was about other parts.
  const saved = await supabaseAdmin
    .from("software_lists")
    .upsert(
      { owner: caller.ownerId, name: body.name, format: body.format, components: body.parts, total_parts: body.total, skipped: body.skipped, result: null, checked_at: null, check_failed_at: null, told_flaws: [], updated_at: now.toISOString() },
      { onConflict: "owner,name" }
    )
    .select("id")
    .single();
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  const id = (saved.data as { id: string }).id;
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: replaced ? "software_list.replaced" : "software_list.created",
    resourceType: "software_list",
    resourceId: id,
    metadata: { name: body.name, parts: body.parts.length },
  });

  const checked = await checkAndSave(supabaseAdmin, { id, owner: caller.ownerId, components: body.parts }, now);
  if (checked.failed) console.warn(`[${ROUTE}] check failed: ${checked.failed}`);
  if (checked.error || !checked.row) return respondInternalError(res, ROUTE, checked.error ?? { message: "the list went missing" });
  return res.status(201).json({ list: checked.row });
}
