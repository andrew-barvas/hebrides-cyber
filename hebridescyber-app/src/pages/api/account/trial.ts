// /api/account/trial: the free trial of Pro (CO-02, src/lib/trial.ts).
//   GET   what this account can start: { available, days, sites }
//   POST  { domain } starts it for one proved site.
// Session only, and always for the caller's own account. Behind TRIALS_ENABLED.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { loadTrial, startTrial, trialsOffered } from "@/lib/trial";
import { parseBody } from "@/lib/validate";

const ROUTE = "account/trial";
const bodySchema = z.object({ domain: z.string().trim().toLowerCase().min(1, "Choose a website.").max(253) });

const REFUSED = {
  had_plan: { status: 409, error: "Free trials are for accounts that haven't had a plan before." },
  site_used: { status: 409, error: "This website has already had a free trial. You can choose another site you've proved, or see our plans." },
  not_proved: { status: 403, error: "Prove this website is yours first, then start the trial." },
} as const;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "A trial can only be started when signed in, not with an API key." });

  res.setHeader("Cache-Control", "private, no-store");
  if (!trialsOffered()) return req.method === "GET" ? res.status(200).json({ available: false }) : res.status(404).json({ error: "Free trials aren't open." });

  if (req.method === "GET") {
    try {
      return res.status(200).json(await loadTrial(supabaseAdmin, caller.ownerId));
    } catch (err) {
      return respondInternalError(res, ROUTE, err as Error);
    }
  }

  const limit = await checkRateLimit(caller.ownerId, "trial", { max: 10, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many attempts. Please try again later." });
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  try {
    const result = await startTrial(supabaseAdmin, caller.ownerId, body.domain);
    if (result.status !== "started") return res.status(REFUSED[result.status].status).json({ error: REFUSED[result.status].error });
    return res.status(200).json({ endsOn: result.endsOn, monitored: result.monitored });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "We couldn't start your trial. Please try again." });
  }
}
