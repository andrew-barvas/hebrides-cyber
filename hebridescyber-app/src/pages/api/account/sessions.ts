// GET    /api/account/sessions: where the caller is signed in.
// DELETE /api/account/sessions { session } or { others: true }: ends one of
//        those sign-ins, or every one but this.
// It takes effect on the next request: the API asks Supabase whether a sign-in
// still exists every time, and so does the database (migration 146).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { deviceName } from "@/lib/deviceName";
import { checkRateLimit } from "@/lib/rateLimit";
import { tokenSessionId } from "@/lib/sessionAssurance";
import { parseBody } from "@/lib/validate";

const schema = z.union([z.object({ session: z.string().uuid() }).strict(), z.object({ others: z.literal(true) }).strict()]);

type SessionRow = { id: string; created_at: string; last_active: string; user_agent: string | null; two_step: boolean };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "DELETE") {
    res.setHeader("Allow", "GET, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Only available from a logged-in session." });
  const here = tokenSessionId((req.headers.authorization ?? "").replace(/^Bearer\s+/, ""));

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.rpc("account_sessions", { p_user: caller.ownerId });
    if (error) return respondInternalError(res, "account/sessions", error);
    const sessions = ((data ?? []) as SessionRow[]).map((s) => ({
      id: s.id,
      device: deviceName(s.user_agent),
      signed_in: s.created_at,
      last_active: s.last_active,
      two_step: s.two_step,
      current: s.id === here,
    }));
    return res.status(200).json({ sessions });
  }

  const body = parseBody(schema, req.body, res);
  if (!body) return;
  const one = "session" in body ? body.session : null;
  if (!here) return res.status(400).json({ error: "We couldn't tell which sign-in this is. Sign in again, then try once more." });
  if (one === here) return res.status(400).json({ error: "That's the sign-in you're using. Use Sign out instead." });
  const limit = await checkRateLimit(caller.ownerId, "end-sessions", { max: 60, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later." });
  }

  const { data, error } = await supabaseAdmin.rpc("end_account_sessions", { p_user: caller.ownerId, p_session: one, p_keep: here });
  if (error) return respondInternalError(res, "account/sessions", error);
  const ended = Number(data ?? 0);
  if (one && ended === 0) return res.status(404).json({ error: "That sign-in has already ended." });
  if (ended > 0) {
    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "session.ended",
      resourceType: "user",
      resourceId: caller.ownerId,
      metadata: { count: ended },
    });
  }
  return res.status(200).json({ ended });
}
