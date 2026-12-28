// PUT    /api/clients/:id/report { frequency, recipients }  email this client's report each week or month
// DELETE /api/clients/:id/report                            stop it. On any plan
// The owner only: it writes to people outside the account.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { MAX_CLIENT_RECIPIENTS, saveClientReport, stopClientReport } from "@/lib/clientReports";
import { requireAgency, respondClientFailure } from "@/lib/clientsHttp";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({
  frequency: z.enum(["weekly", "monthly"]),
  recipients: z.array(z.string().trim().email()).min(1).max(MAX_CLIENT_RECIPIENTS),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PUT" && req.method !== "DELETE") {
    res.setHeader("Allow", "PUT, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireAgency(await authenticateApiRequest(req), req.query.account, res, { heldToo: req.method === "DELETE", ownerOnly: true });
  if (!caller) return;
  const { ownerId } = caller;
  const id = z.string().uuid().safeParse(req.query.id);
  if (!id.success) return res.status(404).json({ error: "Client not found" });
  const event = { actorId: ownerId, ownerId, resourceType: "client", resourceId: id.data };

  if (req.method === "DELETE") {
    const stopped = await stopClientReport(supabaseAdmin, ownerId, id.data);
    if (!stopped.ok) return respondClientFailure(res, stopped);
    await logAuditEvent(supabaseAdmin, { ...event, action: "client.report_stopped" });
    return res.status(200).json({ ok: true });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const saved = await saveClientReport(supabaseAdmin, ownerId, id.data, body);
  if (!saved.ok) return respondClientFailure(res, saved);
  // How many people, not who: the log is kept for longer than the schedule.
  await logAuditEvent(supabaseAdmin, { ...event, action: "client.report_scheduled", metadata: { frequency: body.frequency, recipients: body.recipients.length } });
  return res.status(200).json({ ok: true });
}
