// POST /api/training/complete { token, answers } — a person finishing a
// course from their own link (/training/<token>). The link is the
// credential (signed, and its hash stored). Passing the quiz marks the course
// done; not passing shows the explanations to try again. Rate-limited by IP.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";
import { readPhishingConfig } from "@/lib/phishing/config";
import { completeAssignment } from "@/lib/phishing/trainingAdmin";
import { assignmentForToken } from "@/lib/phishing/trainingStore";

const ROUTE = "training/complete";
const schema = z.object({ token: z.string().min(10).max(200), answers: z.array(z.number().int().min(0).max(10).nullable()).max(30) });
const POLICY = { max: 60, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "no-store");
  const limit = await checkRateLimit(getClientIp(req), "training-complete", POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many tries. Take a break and come back shortly." });
  }
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid request" });
  try {
    const assignment = await assignmentForToken(supabaseAdmin, parsed.data.token, readPhishingConfig());
    if (!assignment) return res.status(404).json({ error: "This course link has expired." });
    const r = await completeAssignment(supabaseAdmin, assignment, parsed.data.answers);
    if (!r.ok) return r.status >= 500 ? respondInternalError(res, ROUTE, { message: r.error }) : res.status(r.status).json({ error: r.error });
    if (r.value.completed && !r.value.alreadyDone) {
      await logAuditEvent(supabaseAdmin, { actorId: null, ownerId: assignment.owner, action: "training_assignment.completed", resourceType: "training_assignment", resourceId: assignment.id, metadata: { owner: assignment.owner, course_id: assignment.course_id, score: r.value.score } });
    }
    return res.status(200).json(r.value);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as { message?: string });
  }
}
