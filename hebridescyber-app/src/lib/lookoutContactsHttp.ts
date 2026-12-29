// What both /api/lookout/contacts routes do before they touch a row.
import type { NextApiRequest, NextApiResponse } from "next";
import type { ApiCaller } from "./apiAuth";
import { checkRateLimit } from "./rateLimit";

const CHANGES = { max: 60, windowSeconds: 3600 };
export const PLACE_TAKEN = "Someone else already has that place in the call order. Choose another, or change theirs first.";

/** The signed-in owner's id, or null once the refusal has been sent. */
export function contactsOwner(req: NextApiRequest, res: NextApiResponse, methods: readonly string[], caller: ApiCaller | null): string | null {
  if (!methods.includes(req.method ?? "")) {
    res.setHeader("Allow", methods.join(", "));
    res.status(405).json({ error: "Method not allowed" });
    return null;
  }
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Lookout contacts can only be managed from a logged-in session." });
    return null;
  }
  return caller.ownerId;
}

/** False once a 429 has been sent. */
export async function mayChangeContacts(res: NextApiResponse, ownerId: string): Promise<boolean> {
  const limit = await checkRateLimit(ownerId, "lookout-contact-save", CHANGES);
  if (limit.allowed) return true;
  res.setHeader("Retry-After", String(limit.retryAfterSeconds));
  res.status(429).json({ error: "Too many changes. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  return false;
}
