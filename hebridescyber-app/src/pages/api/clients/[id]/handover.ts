// GET  /api/clients/:id/handover?file=findings|scans  this client's records, as a spreadsheet to give them
// POST /api/clients/:id/handover { hosts }            stop monitoring their sites and archive them; `hosts` is the sites agreed to
// The owner only: it takes records out of the account, and stops scans the plan pays for.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { clientRecords, finishClient, HANDOVER_FILES } from "@/lib/clientHandover";
import { requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

// Next warns about answers over 4 MB; a client with many sites can pass that.
export const config = { api: { responseLimit: false } };

const bodySchema = z.object({ hosts: z.array(z.string().min(1).max(253)).max(1000) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), req.query.account, res, { ownerOnly: true });
  if (!caller) return;
  const { ownerId } = caller;
  const id = z.string().uuid().safeParse(req.query.id);
  if (!id.success) return res.status(404).json({ error: "Client not found" });
  const event = { actorId: ownerId, ownerId, resourceType: "client", resourceId: id.data };

  if (req.method === "POST") {
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    const done = await finishClient(supabaseAdmin, ownerId, id.data, body.hosts);
    if (!done.ok) return respondClientFailure(res, done);
    await logAuditEvent(supabaseAdmin, { ...event, action: "client.finished", metadata: { name: done.name, sites: done.stopped } });
    return res.status(200).json({ ok: true });
  }

  const file = z.enum(HANDOVER_FILES).safeParse(req.query.file);
  if (!file.success) return res.status(400).json({ error: `file: must be one of ${HANDOVER_FILES.join(", ")}` });
  // It can read every scan the account has, so not without end; enough for several clients in one sitting.
  const limit = await checkRateLimit(ownerId, "client-records", { max: 30, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many downloads. Try again in a few minutes." });
  }
  const records = await clientRecords(supabaseAdmin, ownerId, id.data, file.data);
  if (!records.ok) return respondClientFailure(res, records);
  await logAuditEvent(supabaseAdmin, { ...event, action: "client.records_downloaded", metadata: { name: records.name, file: file.data, rows: records.rows } });
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="${file.data}-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.setHeader("Cache-Control", "no-store");
  return res.status(200).send(records.csv);
}
