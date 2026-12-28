// GET /api/v1/engagements: the account's own penetration tests, newest first,
// with counts of confirmed findings. Needs engagements:read, which no key has
// unless someone chose it. Read-only on purpose: nothing about a test can be
// started, extended or widened with a key. Not launched (docs/EXPLOIT-API.md).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { loadApiEngagements } from "@/lib/engagementApi";
import { engagementApiAllowed, engagementReadFailed, pageOf, readPage } from "@/lib/engagementApiRoute";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, "engagements:read");
  if (!caller || !(await engagementApiAllowed(res, caller.ownerId))) return;
  const page = readPage(req, res);
  if (!page) return;

  const loaded = await loadApiEngagements(supabaseAdmin, caller.ownerId);
  if (!loaded.ok) return engagementReadFailed(res, "v1/engagements", loaded.error);
  const { rows, next_cursor } = pageOf(loaded.data, page);
  return res.status(200).json({ engagements: rows, next_cursor });
}
