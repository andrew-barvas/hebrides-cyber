// /api/admin/finding-library — finding wording to use again (migration 159).
//   GET  → { entries, ready }
//        ready is the wording that comes with the product (readyWording.ts), less
//        any title we have saved our own version of.
//   POST { action: "save", engagementId, entry } → 201 { id }
//        engagementId is only used to check the wording names none of that
//        customer's systems. It isn't stored.
//   POST { action: "delete", id }
// Admins only. Never takes evidence.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { requireTester } from "@/lib/engagementStaff";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { findingFields } from "@/lib/engagementFindingFields";
import { loadEngagement } from "@/lib/engagements";
import { MAX_LIBRARY, customerDetails, everyHost, listLibrary } from "@/lib/findingLibrary";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { READY_WORDING } from "@/lib/readyWording";
import { parseBody } from "@/lib/validate";

const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("save"), engagementId: z.string().uuid(), entry: findingFields.omit({ evidence: true, cves: true }) }),
  z.object({ action: z.literal("delete"), id: z.string().uuid() }),
]);
const NOT_READY = "The library isn't available yet (database migration 159 pending).";
const USED = "There is already an entry with that title. Change the title, or delete the old one first.";

type DbError = { code?: string; message: string };
const sendFailed = (res: NextApiResponse, error: DbError) => (isMissingSchemaError(error) ? res.status(503).json({ error: NOT_READY }) : res.status(500).json({ error: error.message }));

async function list(res: NextApiResponse, forTester = false) {
  res.setHeader("Cache-Control", "private, no-store");
  const entries = await listLibrary(supabaseAdmin);
  if (entries.ok) {
    const saved = new Set(entries.data.map((e) => e.title.toLowerCase()));
    return res.status(200).json({ entries: entries.data, ready: READY_WORDING.filter((e) => !saved.has(e.title.toLowerCase())) });
  }
  return forTester ? respondInternalError(res, "admin/finding-library", entries.error) : sendFailed(res, entries.error);
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  // A tester with a live assignment reads the wording. Saving and deleting stay with us.
  if (!adminId && req.method === "GET" && (await requireTester(req))?.assignments.length) return list(res, true);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const db = supabaseAdmin;
  res.setHeader("Cache-Control", "private, no-store");
  const failed = (error: DbError) => sendFailed(res, error);

  if (req.method === "GET") return list(res);
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  if (body.action === "delete") {
    const { data, error } = await db.from("finding_library").delete().eq("id", body.id).select("id");
    if (error) return failed(error);
    if (!data?.length) return res.status(404).json({ error: "That entry has already been deleted." });
    await logAuditEvent(db, { actorId: adminId, ownerId: null, action: "finding_library.deleted", resourceType: "finding_library", resourceId: body.id });
    return res.status(200).json({ ok: true });
  }

  const { entry } = body;
  const words = [entry.title, entry.businessImpact ?? "", entry.remediation ?? ""];
  if (holdsSecret(...words)) return res.status(400).json({ error: HOLDS_SECRET });
  const engagement = await loadEngagement(db, body.engagementId);
  if (engagement.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (engagement.status !== "ok") return res.status(500).json({ error: "Could not load the engagement." });
  const hosts = await everyHost(db, body.engagementId);
  if (!hosts.ok) return res.status(500).json({ error: hosts.error.message });
  if (customerDetails(words, hosts.data)) return res.status(400).json({ error: "That still names one of the customer's systems, an IP address or an email address. Take it out before saving." });

  const { data: listed, error: listError } = await db.from("finding_library").select("title").limit(MAX_LIBRARY);
  if (listError) return failed(listError);
  const titles = ((listed ?? []) as Array<{ title: string }>).map((l) => l.title.toLowerCase());
  if (titles.includes(entry.title.toLowerCase())) return res.status(409).json({ error: USED });
  if (titles.length >= MAX_LIBRARY) return res.status(409).json({ error: `The library holds ${MAX_LIBRARY} entries at most, and it's full.` });
  const { data, error } = await db
    .from("finding_library")
    .insert({ title: entry.title, severity: entry.severity, area: entry.area ?? null, cvss_vector: entry.cvssVector ?? null, business_impact: entry.businessImpact ?? "", remediation: entry.remediation ?? "", created_by: adminId })
    .select("id")
    .single();
  // 23505: someone saved the same title a moment ago.
  if (error?.code === "23505") return res.status(409).json({ error: USED });
  if (error) return failed(error);
  const { id } = data as { id: string };
  await logAuditEvent(db, { actorId: adminId, ownerId: null, action: "finding_library.saved", resourceType: "finding_library", resourceId: id });
  return res.status(201).json({ id });
}
