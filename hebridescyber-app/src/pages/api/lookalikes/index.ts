// PATCH /api/lookalikes { domain, status, reportedTo?, note? } → { case }
//
// Records what the owner did about one of their lookalike domains
// (src/lib/lookalikeCases.ts). Session only, and only ever the caller's own
// rows. The page reads the list itself (owner-readable under RLS).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { LOOKALIKE_CASE_STATUSES, LOOKALIKE_NOTE_MAX, LOOKALIKE_REPORT_PLACES } from "@/lib/lookalikeCases";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const ROUTE = "lookalikes";
const SAVE_POLICY = { max: 120, windowSeconds: 3600 };
const COLUMNS = "candidate_domain, case_status, reported_to, reported_at, case_note, case_updated_at, reopened_at";

const bodySchema = z.object({
  domain: z.string().trim().toLowerCase().min(3).max(253),
  status: z.enum(LOOKALIKE_CASE_STATUSES),
  reportedTo: z.array(z.enum(LOOKALIKE_REPORT_PLACES)).max(LOOKALIKE_REPORT_PLACES.length).default([]),
  note: z.string().trim().max(LOOKALIKE_NOTE_MAX).default(""),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH") {
    res.setHeader("Allow", "PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Lookalike domains can only be managed from a logged-in session." });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  const limit = await checkRateLimit(caller.ownerId, "lookalike-case-save", SAVE_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const found = await supabaseAdmin.from("lookalike_domains").select("case_status, reported_at").eq("owner", caller.ownerId).eq("candidate_domain", body.domain).maybeSingle();
  if (found.error) return respondInternalError(res, ROUTE, found.error);
  if (!found.data) return res.status(404).json({ error: "That lookalike domain isn't on your list." });
  const before = found.data as { case_status: string; reported_at: string | null };

  const now = new Date().toISOString();
  const reportedTo = LOOKALIKE_REPORT_PLACES.filter((p) => body.reportedTo.includes(p));
  const saved = await supabaseAdmin
    .from("lookalike_domains")
    .update({
      case_status: body.status,
      reported_to: reportedTo,
      reported_at: reportedTo.length > 0 ? (before.reported_at ?? now) : null,
      case_note: body.note,
      case_updated_at: now,
    })
    .eq("owner", caller.ownerId)
    .eq("candidate_domain", body.domain)
    .select(COLUMNS)
    .maybeSingle();
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  if (!saved.data) return res.status(404).json({ error: "That lookalike domain isn't on your list." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "lookalike_domain.updated",
    resourceType: "lookalike_domain",
    resourceId: body.domain,
    metadata: { domain: body.domain, from: before.case_status, to: body.status, reported_to: reportedTo },
  });
  return res.status(200).json({ case: saved.data });
}
