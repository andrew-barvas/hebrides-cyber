// POST /api/mcp: lets a customer's own AI assistant read their account over the
// Model Context Protocol (docs/API.md, "AI assistants"). Read-only, and off until someone
// adds the assistant:read scope to a key.
//
// One request, one JSON answer: no stream, no session, nothing kept running.
// The key, its IP allowlist and its scopes are checked by the same code as
// /api/v1. Use is recorded as it is for any key, by its last-used time and the
// month's count of calls, so a talkative assistant adds no rows.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, respondAuthFailure, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { answer, rpcError } from "@/lib/assistant/protocol";
import { readOnlyDb } from "@/lib/assistant/readOnlyDb";
import { checkRateLimit } from "@/lib/rateLimit";

const SCOPE = "assistant:read";
const MAX_BODY_BYTES = 64 * 1024;
/** For the whole account, however many keys: each answer can read a site's full results. */
const RATE_LIMIT = { max: 300, windowSeconds: 60 * 60 };
const OUR_ORIGIN = new URL(process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").origin;

// Read here, so a body that isn't JSON gets the protocol's own error.
export const config = { api: { bodyParser: false } };

/** Null when it is longer than we accept. */
async function readBody(req: NextApiRequest): Promise<string | null> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const part of req as AsyncIterable<Buffer | string>) {
    const bytes = Buffer.from(part as Buffer);
    size += bytes.length;
    if (size > MAX_BODY_BYTES) return null;
    parts.push(bytes);
  }
  return Buffer.concat(parts).toString("utf8");
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  res.setHeader("Cache-Control", "private, no-store");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  // Only browsers send an Origin, and no web page has a reason to call this.
  const { origin } = req.headers;
  if (origin !== undefined && origin !== OUR_ORIGIN) return res.status(403).json({ error: "Requests from a web page aren't accepted." });

  const auth = await authenticateApiScope(req, SCOPE);
  // A signed-in browser session passes the scope check, but only a key someone turned this on for may use it.
  const refused = !auth.ok ? auth : auth.caller.via !== "key" || !auth.caller.scopes ? ({ ok: false, status: 401 } as const) : null;
  if (refused || !auth.ok) {
    const failure = refused ?? ({ ok: false, status: 401 } as const);
    res.setHeader("WWW-Authenticate", failure.status === 403 ? `Bearer error="insufficient_scope", scope="${SCOPE}"` : "Bearer");
    return respondAuthFailure(res, failure);
  }
  const { ownerId, scopes } = auth.caller;

  const limit = await checkRateLimit(ownerId, "api-assistant", RATE_LIMIT);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  }

  if (!/^application\/json\s*(?:;|$)/i.test(req.headers["content-type"] ?? "")) return res.status(415).json({ error: "Send the message as application/json." });

  try {
    const raw = await readBody(req);
    const reply = raw === null ? rpcError(413, -32600, "That message is too long.") : await answer(req, raw, { sb: readOnlyDb(supabaseAdmin), ownerId, scopes: scopes ?? [] });
    if (!reply.body) return res.status(reply.status).end();
    return res.status(reply.status).json(reply.body);
  } catch (err) {
    return respondInternalError(res, "mcp", err as Error);
  }
}
