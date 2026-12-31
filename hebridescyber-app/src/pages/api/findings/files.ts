// GET/POST/DELETE /api/findings/files: files attached to one finding (migration
// 190, src/lib/findingFiles.ts). A logged-in session only.
//
//   GET    ?host=<host>&checkId=<id>[&account=<owner id>]
//          → { available, canAct, items: FindingFile[] }, oldest first
//   GET    ?id=<file id>[&account=<owner id>] → the file, always as a download
//   POST   { targetHost, checkId, name, dataUrl, account? } → 201 { item }
//   DELETE ?id=<file id>[&account=<owner id>]
//
// The owner and any of their team can read; the owner and the acting team roles
// can add, on Pro and above. Whoever added a file, or the account's owner, can
// delete it, whatever the plan is by then. Adding and deleting are audited,
// without the file's name.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveFindingAccount } from "@/lib/findingAccess";
import type { FindingFile } from "@/lib/findingFileRules";
import { addFindingFile, deleteFindingFile, listFindingFiles, openFindingFile, readFindingFile, type FindingFileRow } from "@/lib/findingFiles";
import { normaliseTriageHost } from "@/lib/findingTriage";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";

// 2 MB as base64, with room for the rest of the request.
export const config = { api: { bodyParser: { sizeLimit: "3mb" }, responseLimit: "3mb" } };

const ROUTE = "findings/files";
const PENDING = "Files on findings aren't available on this server yet.";
const GONE = "That file isn't here any more.";

const postSchema = z.object({
  targetHost: z.string().min(1).max(2048),
  checkId: z.string().trim().min(1, "is required").max(500),
  name: z.string().min(1, "is required").max(1000),
  dataUrl: z.string().regex(/^data:[^,]{0,200};base64,/, "is not a file"),
  account: z.string().max(64).optional(),
});

const query = (req: NextApiRequest, name: string) => (typeof req.query[name] === "string" ? (req.query[name] as string) : undefined);

type Listed = { ok: true; items: FindingFile[] } | { ok: false; error: { code?: string; message: string } };

async function toItems(rows: FindingFileRow[], callerId: string, ownerId: string): Promise<Listed> {
  const ids = [...new Set(rows.map((r) => r.added_by).filter((id): id is string => Boolean(id)))];
  const emails = new Map<string, string | null>();
  if (ids.length > 0) {
    const { data, error } = await supabaseAdmin.from("users").select("id, email").in("id", ids);
    if (error) return { ok: false, error };
    for (const u of (data ?? []) as Array<{ id: string; email: string | null }>) emails.set(u.id, u.email);
  }
  return {
    ok: true,
    items: rows.map((r) => ({ id: r.id, name: r.name, size: r.size_bytes, createdAt: r.created_at, addedByEmail: emails.get(r.added_by ?? "") ?? null, canDelete: callerId === ownerId || r.added_by === callerId })),
  };
}

/** Header-safe: an ASCII stand-in, then the real name (RFC 6266). */
function attachment(name: string): string {
  const encoded = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${name.replace(/[^\x20-\x7e]|["\\%]/g, "_")}"; filename*=UTF-8''${encoded}`;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST" && req.method !== "DELETE") {
    res.setHeader("Allow", "GET, POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Files on findings can only be used from a logged-in session." });
  const fail = (error: { code?: string; message: string }, publicMessage: string) =>
    isMissingSchemaError(error) ? res.status(503).json({ error: PENDING }) : respondInternalError(res, ROUTE, error, { publicMessage });

  if (req.method === "POST") {
    const input = parseBody(postSchema, req.body, res);
    if (!input) return;
    const host = normaliseTriageHost(input.targetHost);
    if (!host) return res.status(400).json({ error: "targetHost: is not a valid host name" });
    const account = await resolveFindingAccount(supabaseAdmin, caller, input.account, "act");
    if (!account.ok) return res.status(account.status).json({ error: account.error });
    const gate = await planGate(supabaseAdmin, account.ownerId, "pro");
    if (gate === "error") return res.status(500).json({ error: "Could not check your plan. Try again." });
    if (gate === "denied") return res.status(403).json({ error: "Attaching files is on the Pro plan and above." });
    const read = readFindingFile(input.name, Buffer.from(input.dataUrl.slice(input.dataUrl.indexOf(",") + 1), "base64"));
    if (!read.ok) return res.status(400).json({ error: read.error });

    const added = await addFindingFile(supabaseAdmin, { owner: account.ownerId, host, checkId: input.checkId, addedBy: caller.ownerId, file: read.file });
    if (!added.ok) return fail(added.error, "Could not save the file. Try again.");
    if (added.data.full !== null) return res.status(409).json({ error: added.data.full });
    const { row } = added.data;
    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: account.ownerId,
      action: "finding.file_added",
      resourceType: "finding",
      resourceId: `${host}/${input.checkId}`,
      metadata: { via: caller.via, owner: account.ownerId, host, check_id: input.checkId, file_id: row.id, bytes: row.size_bytes },
    });
    const items = await toItems([row], caller.ownerId, account.ownerId);
    // Saved either way, so a name we couldn't look up isn't a failure.
    return res.status(201).json({ item: items.ok ? items.items[0] : { id: row.id, name: row.name, size: row.size_bytes, createdAt: row.created_at, addedByEmail: null, canDelete: true } });
  }

  const account = await resolveFindingAccount(supabaseAdmin, caller, query(req, "account"), "view");
  if (!account.ok) return res.status(account.status).json({ error: account.error });
  const id = query(req, "id");

  if (req.method === "GET" && id === undefined) {
    const host = normaliseTriageHost(query(req, "host") ?? "");
    const checkId = query(req, "checkId")?.trim();
    if (!host) return res.status(400).json({ error: "host: is not a valid host name" });
    if (!checkId || checkId.length > 500) return res.status(400).json({ error: "checkId: is required" });
    const rows = await listFindingFiles(supabaseAdmin, { owner: account.ownerId, host, checkId });
    if (!rows.ok && isMissingSchemaError(rows.error)) return res.status(200).json({ available: false, canAct: false, items: [] });
    const listed = rows.ok ? await toItems(rows.data, caller.ownerId, account.ownerId) : rows;
    if (!listed.ok) return respondInternalError(res, ROUTE, listed.error, { publicMessage: "Could not load the files. Try again." });
    return res.status(200).json({ available: true, canAct: account.canAct, items: listed.items });
  }

  if (!z.string().uuid().safeParse(id).success) return res.status(404).json({ error: GONE });

  if (req.method === "GET") {
    const opened = await openFindingFile(supabaseAdmin, account.ownerId, id!);
    if (!opened.ok) return fail(opened.error, "That file couldn't be opened. Try again.");
    if (!opened.data) return res.status(404).json({ error: GONE });
    res.setHeader("Content-Type", opened.data.type);
    res.setHeader("Content-Disposition", attachment(opened.data.name));
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).send(opened.data.bytes);
  }

  // DELETE
  const { data, error } = await supabaseAdmin.from("finding_files").select("added_by, target_host, check_id").eq("id", id).eq("owner", account.ownerId).maybeSingle();
  if (error) return fail(error, "Could not delete the file. Try again.");
  const row = data as { added_by: string | null; target_host: string; check_id: string } | null;
  if (!row) return res.status(404).json({ error: GONE });
  if (caller.ownerId !== account.ownerId && row.added_by !== caller.ownerId) return res.status(403).json({ error: "Only the person who added a file, or the account's owner, can delete it." });
  const deleted = await deleteFindingFile(supabaseAdmin, account.ownerId, id!);
  if (!deleted.ok) return fail(deleted.error, "Could not delete the file. Try again.");
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: account.ownerId,
    action: "finding.file_deleted",
    resourceType: "finding",
    resourceId: `${row.target_host}/${row.check_id}`,
    metadata: { via: caller.via, owner: account.ownerId, host: row.target_host, check_id: row.check_id, file_id: id },
  });
  return res.status(200).json({ deleted: 1 });
}
