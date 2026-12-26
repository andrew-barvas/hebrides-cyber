// GET/POST/DELETE /api/findings/comments — plain-text comments on one finding
// (migration 091, docs/FINDING-WORKFLOW.md). Session or API key. A finding is
// (site, checkId), as for triage, so its comments hold across scans.
//
//   GET    ?host=<host>&checkId=<id>[&account=<owner id>]
//          → { available, canAct, items: [{ id, body, createdAt, authorEmail, mine }] }
//            oldest first, the newest 200 at most
//   POST   { targetHost, checkId, body, account? } → 201 { item }
//   DELETE ?id=<comment id>[&account=<owner id>] — the author only
//
// The owner and any of their team members can read; the owner and the acting
// team roles (admin, developer) can comment. Only a comment's author can
// delete it. Text is stored and returned as typed and rendered as text,
// never HTML. Writes use the service role and are audited
// (finding.comment_added, finding.comment_deleted). Before migration 091 GET
// answers { available: false, items: [] } and writes 503.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveFindingAccount } from "@/lib/findingAccess";
import { normaliseTriageHost } from "@/lib/findingTriage";
import {
  COMMENTS_PER_FINDING_MAX,
  COMMENT_COLUMNS,
  normaliseCommentBody,
  toFindingComment,
  type CommentRow,
} from "@/lib/findingWork";
import { parseBody } from "@/lib/validate";

const ROUTE = "findings/comments";
const MIGRATION_PENDING = "Finding comments aren't enabled on this server yet (database migration 091 pending).";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const postSchema = z.object({
  targetHost: z.string().min(1).max(2048),
  checkId: z.string().trim().min(1, "is required").max(500),
  body: z.string().max(10000),
  account: z.string().max(64).optional(),
});

const query = (req: NextApiRequest, name: string) => (typeof req.query[name] === "string" ? (req.query[name] as string) : undefined);

async function emailsFor(ids: Array<string | null>): Promise<Map<string, string>> {
  const unique = [...new Set(ids.filter((id): id is string => Boolean(id)))];
  const emails = new Map<string, string>();
  if (unique.length === 0) return emails;
  const { data } = await supabaseAdmin.from("users").select("id, email").in("id", unique);
  for (const u of (data ?? []) as Array<{ id: string; email: string | null }>) if (u.email) emails.set(u.id, u.email);
  return emails;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST" && req.method !== "DELETE") {
    res.setHeader("Allow", "GET, POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  if (req.method === "GET") {
    const host = normaliseTriageHost(query(req, "host") ?? "");
    const checkId = query(req, "checkId")?.trim();
    if (!host) return res.status(400).json({ error: "host: is not a valid host name" });
    if (!checkId || checkId.length > 500) return res.status(400).json({ error: "checkId: is required" });
    const account = await resolveFindingAccount(supabaseAdmin, caller, query(req, "account"), "view");
    if (!account.ok) return res.status(account.status).json({ error: account.error });

    const { data, error } = await supabaseAdmin
      .from("finding_comments")
      .select(COMMENT_COLUMNS)
      .eq("owner", account.ownerId)
      .eq("target_host", host)
      .eq("check_id", checkId)
      .order("created_at", { ascending: false })
      .limit(COMMENTS_PER_FINDING_MAX);
    if (error) {
      if (isMissingSchemaError(error)) return res.status(200).json({ available: false, canAct: false, items: [] });
      return respondInternalError(res, ROUTE, error);
    }
    const rows = ((data ?? []) as CommentRow[]).reverse();
    const emails = await emailsFor(rows.map((r) => r.author));
    return res.status(200).json({ available: true, canAct: account.canAct, items: rows.map((r) => toFindingComment(r, caller.ownerId, emails)) });
  }

  if (req.method === "POST") {
    const input = parseBody(postSchema, req.body, res);
    if (!input) return;
    const host = normaliseTriageHost(input.targetHost);
    if (!host) return res.status(400).json({ error: "targetHost: is not a valid host name" });
    const body = normaliseCommentBody(input.body);
    if (!body.ok) return res.status(400).json({ error: body.error });
    const account = await resolveFindingAccount(supabaseAdmin, caller, input.account, "act");
    if (!account.ok) return res.status(account.status).json({ error: account.error });

    const { data, error } = await supabaseAdmin
      .from("finding_comments")
      .insert({ owner: account.ownerId, target_host: host, check_id: input.checkId, author: caller.ownerId, body: body.body })
      .select(COMMENT_COLUMNS)
      .single();
    if (error) {
      if (isMissingSchemaError(error)) return res.status(503).json({ error: MIGRATION_PENDING });
      return respondInternalError(res, ROUTE, error, { publicMessage: "Could not save the comment" });
    }
    const row = data as CommentRow;
    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: account.ownerId,
      action: "finding.comment_added",
      resourceType: "finding",
      resourceId: `${host}/${input.checkId}`,
      metadata: { via: caller.via, owner: account.ownerId, host, check_id: input.checkId, comment_id: row.id, length: Array.from(row.body).length },
    });
    const emails = await emailsFor([row.author]);
    return res.status(201).json({ item: toFindingComment(row, caller.ownerId, emails) });
  }

  // DELETE
  const id = query(req, "id") ?? (typeof req.body?.id === "string" ? (req.body.id as string) : undefined);
  if (!id || !UUID.test(id)) return res.status(400).json({ error: "id: must be a comment id" });
  const account = await resolveFindingAccount(supabaseAdmin, caller, query(req, "account") ?? req.body?.account, "view");
  if (!account.ok) return res.status(account.status).json({ error: account.error });

  const { data: existing, error: readError } = await supabaseAdmin
    .from("finding_comments")
    .select(COMMENT_COLUMNS)
    .eq("id", id)
    .eq("owner", account.ownerId)
    .maybeSingle();
  if (readError) {
    if (isMissingSchemaError(readError)) return res.status(503).json({ error: MIGRATION_PENDING });
    return respondInternalError(res, ROUTE, readError);
  }
  const row = existing as CommentRow | null;
  if (!row) return res.status(404).json({ error: "No such comment." });
  if (row.author !== caller.ownerId) return res.status(403).json({ error: "Only the person who wrote a comment can delete it." });

  const { error } = await supabaseAdmin.from("finding_comments").delete().eq("id", id).eq("author", caller.ownerId);
  if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not delete the comment" });
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: row.owner,
    action: "finding.comment_deleted",
    resourceType: "finding",
    resourceId: `${row.target_host}/${row.check_id}`,
    metadata: { via: caller.via, owner: row.owner, host: row.target_host, check_id: row.check_id, comment_id: row.id },
  });
  return res.status(200).json({ deleted: 1 });
}
