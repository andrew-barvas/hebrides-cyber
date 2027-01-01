// POST /api/account/sign-in-check { browser }: says which browser this sign-in
// is in, and emails its owner when it's one we don't recognise (migration 206).
// The answer never says which it was: whoever is signed in might not be them.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { checkRateLimit } from "@/lib/rateLimit";
import { tokenSessionId } from "@/lib/sessionAssurance";
import { signedInAt } from "@/lib/signInAge";
import { checkSignIn } from "@/lib/signInChecks";
import { parseBody } from "@/lib/validate";

const schema = z.object({ browser: z.string().regex(/^[A-Za-z0-9_-]{43}$/) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Only available from a logged-in session." });
  const body = parseBody(schema, req.body, res);
  if (!body) return;
  const token = (req.headers.authorization ?? "").replace(/^Bearer\s+/, "");
  const session = tokenSessionId(token);
  if (!session) return res.status(400).json({ error: "We couldn't tell which sign-in this is." });
  const limit = await checkRateLimit(caller.ownerId, "sign-in-check", { max: 60, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many checks. Try again later." });
  }

  // Before migration 206 there's nowhere to keep it. 503 makes the browser ask again.
  const ready = await supabaseAdmin.from("sign_in_checks").select("session_id").eq("session_id", session).limit(1);
  if (ready.error) {
    if (isMissingSchemaError(ready.error)) return res.status(503).json({ error: "Not available yet." });
    return respondInternalError(res, "account/sign-in-check", ready.error);
  }
  try {
    await checkSignIn(supabaseAdmin, { session, userId: caller.ownerId, signedIn: signedInAt(token) ?? new Date(), userAgent: req.headers["user-agent"] ?? null }, body.browser, process.env.NEXT_PUBLIC_SITE_URL || undefined);
  } catch (err) {
    return respondInternalError(res, "account/sign-in-check", err as Error);
  }
  return res.status(200).json({ ok: true });
}
