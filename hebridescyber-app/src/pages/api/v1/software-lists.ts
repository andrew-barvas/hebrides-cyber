// /api/v1/software-lists: the account's software parts lists (SBOMs), so a
// build can send the list of what it ships (src/lib/softwareLists.ts).
//
//   GET   threats:read    → { lists, limit }
//   POST  software:write  { name, sbom } → 201 { list }
//         sbom is the CycloneDX or SPDX 2 document itself. It is read here and
//         only each part's registry, name and version are kept. The same name
//         replaces a list. A check that fails is said to have failed.
//
// Pro and up, as on the page (/api/threats/software).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { loadFlawStatements } from "@/lib/softwareFlawStatementStore";
import { parseSoftwareList } from "@/lib/softwareListParse";
import { SOFTWARE_CHECK_POLICY, apiSoftwareList, loadSoftwareLists, saveSoftwareList, softwareListLimit } from "@/lib/softwareLists";
import { THREAT_API_RATE_LIMIT, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { readThreatSwitches } from "@/lib/threatWatch/config";
import { BOARD_PAUSED, threatExposuresGate } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "v1/software-lists";
const bodySchema = z.object({ name: z.string().trim().min(1).max(120), sbom: z.unknown() });

// The page takes files up to 10 MB (MAX_LIST_BYTES); the rest is room for the request around one.
export const config = { api: { bodyParser: { sizeLimit: "11mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET", "POST"])) return;
  const caller = await requireApiScope(req, res, req.method === "POST" ? "software:write" : "threats:read");
  if (!caller) return;
  const { ownerId } = caller;
  const tooMany = (retryAfterSeconds: number | undefined) => {
    res.setHeader("Retry-After", String(retryAfterSeconds ?? 60));
    return res.status(429).json({ error: "Too many requests. Try again later.", code: "rate_limited" });
  };

  const calls = await checkRateLimit(ownerId, "threats-api", THREAT_API_RATE_LIMIT);
  if (!calls.allowed) return tooMany(calls.retryAfterSeconds);
  if (!(await threatExposuresGate(res, ROUTE, ownerId))) return;
  if ((await readThreatSwitches(supabaseAdmin))?.has("threat_watch.board")) return res.status(503).json({ error: BOARD_PAUSED, code: "paused" });
  res.setHeader("Cache-Control", "private, no-store");

  // Read before a list is saved: without it, the counts in the answer would be wrong.
  const said = await loadFlawStatements(supabaseAdmin, ownerId);
  if (!said.ok) return respondInternalError(res, ROUTE, said.error);

  if (req.method === "GET") {
    const { lists, error } = await loadSoftwareLists(supabaseAdmin, ownerId);
    if (error) return respondInternalError(res, ROUTE, error);
    const limit = await softwareListLimit(supabaseAdmin, ownerId);
    if (limit === null) return respondInternalError(res, ROUTE, { message: "plan check failed" });
    return res.status(200).json({ lists: lists.map((l) => apiSoftwareList(l, said.rows)), limit });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const parsed = parseSoftwareList(body.sbom);
  if (!parsed.ok) return res.status(400).json({ error: parsed.error });
  const checks = await checkRateLimit(ownerId, "software-list-check", SOFTWARE_CHECK_POLICY);
  if (!checks.allowed) return tooMany(checks.retryAfterSeconds);

  const saved = await saveSoftwareList(supabaseAdmin, { owner: ownerId, name: body.name, via: "api", list: parsed.list });
  if (saved.ok) return res.status(201).json({ list: apiSoftwareList(saved.row, said.rows) });
  if (saved.reason === "limit") return res.status(400).json({ error: saved.error, code: "list_limit" });
  return respondInternalError(res, ROUTE, saved.error);
}
