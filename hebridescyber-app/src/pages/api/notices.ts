// The caller's own notices (src/lib/notices.ts).
// GET  ?count=1                     how many are unread, for the menu
// GET  ?unread=1&area=&before=      a page of them, newest first
// POST { ids } or { upTo }          marks them as read
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { NOTICE_AREAS } from "@/lib/noticeKinds";
import { listNotices, markRead, unreadNotices } from "@/lib/notices";
import { parseBody } from "@/lib/validate";

const when = z.string().datetime({ offset: true });
const querySchema = z.object({ count: z.literal("1").optional(), unread: z.literal("1").optional(), area: z.enum(NOTICE_AREAS.map((a) => a.title) as [string, ...string[]]).optional(), before: when.optional() });
const readSchema = z.union([z.object({ ids: z.array(z.string().uuid()).min(1).max(100) }).strict(), z.object({ upTo: when }).strict()]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Only available from a logged-in session." });
  res.setHeader("Cache-Control", "no-store");

  try {
    if (req.method === "POST") {
      const body = parseBody(readSchema, req.body, res);
      if (!body) return;
      await markRead(supabaseAdmin, caller.ownerId, body);
      return res.status(200).json({ ok: true });
    }
    const query = parseBody(querySchema, req.query, res);
    if (!query) return;
    if (query.count) return res.status(200).json({ unread: await unreadNotices(supabaseAdmin, caller.ownerId) });
    const kinds = NOTICE_AREAS.find((a) => a.title === query.area)?.kinds;
    return res.status(200).json(await listNotices(supabaseAdmin, caller.ownerId, { unread: query.unread === "1", kinds, before: query.before }));
  } catch (err) {
    return respondInternalError(res, "notices", err as Error, { publicMessage: "Couldn't read your notices. Try again." });
  }
}
