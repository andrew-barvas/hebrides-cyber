// What the /api/v1/engagements routes share: the limit, the paging and how a
// failed read is answered. Each route checks the method and the scope itself.
import type { NextApiRequest, NextApiResponse } from "next";
import { respondInternalError } from "./apiError";
import { isMissingSchemaError } from "./dbErrors";
import { checkRateLimit } from "./rateLimit";
import { decodeOffset, encodeOffset, readLimit } from "./threatWatch/apiV1";

/** False once a 429 has been sent. One allowance for the account, across the four routes. */
export async function engagementApiAllowed(res: NextApiResponse, ownerId: string): Promise<boolean> {
  res.setHeader("Cache-Control", "private, no-store");
  const limit = await checkRateLimit(ownerId, "api-engagements", { max: 120, windowSeconds: 60 * 60 });
  if (limit.allowed) return true;
  res.setHeader("Retry-After", String(limit.retryAfterSeconds));
  res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  return false;
}

export function engagementReadFailed(res: NextApiResponse, route: string, error: { code?: string; message: string }): void {
  if (isMissingSchemaError(error)) res.status(503).json({ error: "This isn't available yet." });
  else respondInternalError(res, route, error, { publicMessage: "Could not load this. Try again." });
}

/** `limit` and `cursor` as numbers, or null once a 400 has been sent. */
export function readPage(req: NextApiRequest, res: NextApiResponse): { limit: number; offset: number } | null {
  const limit = readLimit(req.query.limit);
  if (limit === null) {
    res.status(400).json({ error: "limit must be a number from 1 to 100" });
    return null;
  }
  const { cursor } = req.query;
  const offset = cursor === undefined || cursor === "" ? 0 : typeof cursor === "string" ? decodeOffset(cursor) : null;
  if (offset === null) {
    res.status(400).json({ error: "That cursor isn't valid." });
    return null;
  }
  return { limit, offset };
}

export function pageOf<T>(all: readonly T[], { limit, offset }: { limit: number; offset: number }): { rows: T[]; next_cursor: string | null } {
  return { rows: all.slice(offset, offset + limit), next_cursor: offset + limit < all.length ? encodeOffset(offset + limit) : null };
}
