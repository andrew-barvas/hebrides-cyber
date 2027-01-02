// /api/threats/software: software parts lists (src/lib/softwareLists.ts). Your
// own, or with ?account= a team's you're on. Pro and up, from a logged-in session.
//   GET  → { lists, statements, canAct, clients, limit }: statements are the flaws
//        set aside ([id]/flaws.ts); clients the names to choose from, or null
//   GET ?find=lodash 4.17 → { found }: the lists that have a part (softwareSearch.ts)
//   POST { name, format, parts: [{ e, n, v }], total, skipped } → 201 { list }
//        The page reads the file in the browser, so only names and versions
//        arrive. A list with the same name is replaced. It is checked straight
//        away, and a check that fails is said to have failed.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { rightsFor } from "@/lib/accountRights";
import { respondInternalError } from "@/lib/apiError";
import { clientNames } from "@/lib/clients";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { loadFlawStatements } from "@/lib/softwareFlawStatementStore";
import { MAX_LIST_PARTS, MAX_PART_NAME, MAX_PART_VERSION, SOFTWARE_ECOSYSTEMS } from "@/lib/softwareListParse";
import { MAX_AGENCY_SOFTWARE_LISTS, MAX_SOFTWARE_LISTS, SOFTWARE_CHECK_POLICY, loadSoftwareLists, saveSoftwareList } from "@/lib/softwareLists";
import { findParts, MAX_SEARCH_CHARS, MIN_SEARCH_CHARS, type SearchableList } from "@/lib/softwareSearch";
import { threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/software";

const count = z.number().int().min(0).max(1_000_000);
const bodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  format: z.enum(["cyclonedx", "spdx"]),
  parts: z.array(z.object({ e: z.enum(SOFTWARE_ECOSYSTEMS), n: z.string().min(1).max(MAX_PART_NAME), v: z.string().min(1).max(MAX_PART_VERSION) })).min(1).max(MAX_LIST_PARTS),
  total: count,
  skipped: z.object({ unidentified: count, noVersion: count, unsupported: count, overLimit: count }),
});

export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "POST"])) return;
  const access = await threatAccountAccess(req, res, ROUTE, await authenticateApiRequest(req), req.method === "GET" ? "view" : "act");
  if (!access) return;
  const { callerId, ownerId } = access;

  if (req.method === "GET" && req.query.find !== undefined) {
    const text = String(req.query.find).trim();
    if (text.length < MIN_SEARCH_CHARS || text.length > MAX_SEARCH_CHARS) return res.status(400).json({ error: `Search for ${MIN_SEARCH_CHARS} to ${MAX_SEARCH_CHARS} characters.` });
    const { data, error } = await supabaseAdmin.from("software_lists").select("id, name, client_id, components, skipped, result").eq("owner", ownerId).order("name", { ascending: true }).limit(MAX_AGENCY_SOFTWARE_LISTS);
    if (error) return respondInternalError(res, ROUTE, error);
    const rows = (data ?? []) as unknown as Array<SearchableList & { client_id: string | null }>;
    return res.status(200).json({ found: findParts(rightsFor(access.role).clients ? rows : rows.filter((l) => !l.client_id), text) });
  }

  if (req.method === "GET") {
    const [{ lists, error }, said] = await Promise.all([loadSoftwareLists(supabaseAdmin, ownerId), loadFlawStatements(supabaseAdmin, ownerId)]);
    if (error) return respondInternalError(res, ROUTE, error);
    if (!said.ok) return respondInternalError(res, ROUTE, said.error);
    // A client may hold a read-only role, and mustn't learn who the others are.
    const { clients: seesClients } = rightsFor(access.role);
    const shown = seesClients ? lists : lists.filter((l) => !l.client_id);
    const ids = new Set(shown.map((l) => l.id));
    const agency = await planGate(supabaseAdmin, ownerId, "agency");
    if (agency === "error") return respondInternalError(res, ROUTE, { message: "plan check failed" });
    const known = seesClients && agency === "ok" ? await clientNames(supabaseAdmin, ownerId) : null;
    if (known && !known.ok) return respondInternalError(res, ROUTE, { message: known.error });
    return res.status(200).json({
      lists: shown,
      statements: said.rows.filter((s) => ids.has(s.list_id)),
      canAct: access.canAct,
      clients: known?.clients ?? null,
      limit: agency === "ok" ? MAX_AGENCY_SOFTWARE_LISTS : MAX_SOFTWARE_LISTS,
    });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(callerId, "software-list-check", SOFTWARE_CHECK_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many checks. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const { name, ...list } = body;
  const saved = await saveSoftwareList(supabaseAdmin, { owner: ownerId, actorId: callerId, name, via: "page", list });
  if (saved.ok) return res.status(201).json({ list: saved.row });
  if (saved.reason === "limit") return res.status(400).json({ error: saved.error });
  return respondInternalError(res, ROUTE, saved.error);
}
