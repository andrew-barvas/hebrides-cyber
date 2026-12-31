// GET  /api/engagements — the caller's own engagements, for the status page.
//      Session only, like everything about an engagement.
// POST /api/engagements — create a booked engagement for an account. Admin session
// only: engagements are never self-serve (docs/EXPLOITABILITY-ENGINE.md §7.1), and
// requireAdmin refuses an API key. A database write only: nothing is sent to any target.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { authenticateApiRequest } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { ENGAGEMENT_COLUMNS, accountExists, copyFromPrevious, listOwnerEngagements, loadEngagement, sendEngagementFailure, type EngagementRow } from "@/lib/engagements";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements";

const bodySchema = z
  .object({
    owner: z.string().uuid(),
    reference: z.string().trim().min(1).max(200),
    scanProfile: z.enum(["safe", "exposure", "offensive"]).default("exposure"),
    windowStart: z.string().datetime().optional(),
    windowEnd: z.string().datetime().optional(),
    expiresAt: z.string().datetime().optional(),
    customerName: z.string().trim().min(1).max(200).optional(),
    // The finished engagement this one repeats: its systems and contacts are copied, and nothing anyone signed.
    previousEngagementId: z.string().uuid().optional(),
  })
  .refine((b) => !b.windowStart || !b.windowEnd || Date.parse(b.windowEnd) > Date.parse(b.windowStart), { message: "windowEnd must be after windowStart" })
  .refine((b) => !b.expiresAt || !b.windowEnd || Date.parse(b.expiresAt) >= Date.parse(b.windowEnd), { message: "expiresAt can't be before windowEnd" });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === "GET") return list(req, res);
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Forbidden" });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  // No foreign key to auth.users (the record outlives erasure), so check here.
  const account = await accountExists(supabaseAdmin, body.owner);
  if (account.status !== "ok") return sendEngagementFailure(res, ROUTE, account);
  if (!account.data) return res.status(400).json({ error: "No account with that id." });

  let previous: EngagementRow | null = null;
  if (body.previousEngagementId) {
    const loaded = await loadEngagement(supabaseAdmin, body.previousEngagementId);
    if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
    if (loaded.data.owner !== body.owner) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
    if (loaded.data.state !== "reported" && loaded.data.state !== "closed") return res.status(409).json({ error: "Only a finished engagement can be repeated." });
    previous = loaded.data;
  }

  const { data, error } = await supabaseAdmin
    .from("engagements")
    .insert({
      owner: body.owner,
      reference: body.reference,
      scan_profile: body.scanProfile,
      window_start: body.windowStart ?? null,
      window_end: body.windowEnd ?? null,
      expires_at: body.expiresAt ?? null,
      customer_name: body.customerName ?? previous?.customer_name ?? null,
      // What they asked for last time stands until someone changes it.
      ...(previous ? { previous_engagement_id: previous.id, max_requests_per_second: previous.max_requests_per_second ?? null } : {}),
      created_by: adminId,
    })
    .select(ENGAGEMENT_COLUMNS)
    .single();
  if (error) {
    if (error.code === "23505") return res.status(409).json({ error: "This account already has an engagement with that reference." });
    return sendEngagementFailure(res, ROUTE, isMissingSchemaError(error) ? { status: "unavailable" } : { status: "error", error });
  }

  const engagement = data as unknown as { id: string };
  await logAuditEvent(supabaseAdmin, {
    actorId: adminId,
    ownerId: body.owner,
    action: "engagement.created",
    resourceType: "engagement",
    resourceId: engagement.id,
    metadata: { reference: body.reference, owner: body.owner, ...(previous ? { repeats: previous.id } : {}) },
  });
  if (!previous) return res.status(201).json({ engagement: data });
  // The engagement exists from here, so a problem copying is reported, not failed.
  const copied = await copyFromPrevious(supabaseAdmin, { id: engagement.id, owner: body.owner }, previous.id, adminId);
  return res.status(201).json({ engagement: data, ...copied });
}

async function list(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Engagements can only be viewed from a logged-in session, not with an API key." });

  const listed = await listOwnerEngagements(supabaseAdmin, caller.ownerId);
  if (listed.status !== "ok") return sendEngagementFailure(res, ROUTE, listed);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ engagements: listed.data });
}
