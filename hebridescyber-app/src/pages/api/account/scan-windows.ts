import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { scanWindowProblem } from "@/lib/scanWindows";

const bodySchema = z.object({
  targetUrl: z.string().url(),
  scanWindowStart: z.string().regex(/^\d{2}:\d{2}$/).nullable(),
  scanWindowEnd: z.string().regex(/^\d{2}:\d{2}$/).nullable(),
  scanWindowTz: z.string().default("UTC"),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  // A window the scheduler can't read counts as none, and one that never opens
  // stops the site being scanned: refuse both rather than save them.
  const problem = scanWindowProblem({ startTime: body.scanWindowStart, endTime: body.scanWindowEnd, timezone: body.scanWindowTz });
  if (problem) return res.status(400).json({ error: problem });

  const { data, error } = await supabaseAdmin
    .from("monitored_targets")
    .update({
      scan_window_start: body.scanWindowStart,
      scan_window_end: body.scanWindowEnd,
      scan_window_tz: body.scanWindowTz,
    })
    .eq("owner", caller.ownerId)
    .eq("target_url", body.targetUrl)
    .select("id");

  if (error) return respondInternalError(res, "account/scan-windows", error);

  if (!data?.length) return res.status(404).json({ error: "That site isn't one of your monitored sites." });

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "scan_window.updated",
    resourceType: "monitored_target",
    resourceId: (data[0] as { id: string }).id,
    metadata: { start: body.scanWindowStart, end: body.scanWindowEnd, tz: body.scanWindowTz },
  });
  return res.status(200).json({ ok: true });
}
