// The checks every /api/work route starts with: the right method, a signed-in
// session on the account itself, and room under the rate limit. The route calls
// authenticateApiRequest itself, so rate-limit-coverage.test.ts sees it there.
import type { NextApiRequest, NextApiResponse } from "next";
import type { ApiCaller } from "./apiAuth";
import { checkRateLimit, type RateLimitPolicy } from "./rateLimit";

/** The caller's account id, or null once an answer has been sent. */
export async function workCaller(req: NextApiRequest, res: NextApiResponse, method: string, caller: ApiCaller | null, policy: RateLimitPolicy): Promise<string | null> {
  const refuse = (status: number, error: string) => {
    res.status(status).json({ error });
    return null;
  };
  if (req.method !== method) {
    res.setHeader("Allow", method);
    return refuse(405, "Method not allowed");
  }
  if (!caller) return refuse(401, "Unauthorized");
  if (caller.via !== "session") return refuse(403, "The work list can only be used from a logged-in session, not with an API key.");
  const limit = await checkRateLimit(caller.ownerId, `work-${method.toLowerCase()}`, policy);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return refuse(429, "Too many requests. Please try again shortly.");
  }
  return caller.ownerId;
}
