// POST /api/clock/tick: the database's scheduler calling to start due jobs
// (src/lib/jobClock.ts, migration 131). Not for customers.
//
//   X-Clock-Signature: t=<unix seconds>,v1=<HMAC-SHA256 of "<t>.job-clock">
//     → 200 { started, failed }, 502 when a due job couldn't be started
//
// The signature is good for five minutes. Sending one again inside that time
// does nothing: each turn is started once. There is no rate limit on purpose:
// a call without the secret is refused before anything is read, and the clock
// must not stop when the rate-limit store does.
import type { NextApiRequest, NextApiResponse } from "next";
import { respondInternalError } from "@/lib/apiError";
import { CLOCK_MESSAGE, clockStore, runClockTick } from "@/lib/jobClock";
import { dispatchWorkflow } from "@/lib/onDemandScanTrigger";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { verifySignatureHeader } from "@/lib/webhooks";

const MIN_SECRET_LENGTH = 32;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const secret = process.env.JOB_CLOCK_SECRET ?? "";
  if (secret.length < MIN_SECRET_LENGTH) return res.status(503).json({ error: "The job clock isn't set up." });
  const signature = req.headers["x-clock-signature"];
  if (typeof signature !== "string" || !verifySignatureHeader(secret, CLOCK_MESSAGE, signature)) {
    return res.status(401).json({ error: "Unauthorised" });
  }
  try {
    const { started, failed } = await runClockTick({ store: clockStore(supabaseAdmin), dispatch: (workflow) => dispatchWorkflow(workflow) });
    if (failed.length > 0) console.error(`[clock] not started: ${failed.join(", ")}`);
    return res.status(failed.length > 0 ? 502 : 200).json({ started: started.length, failed: failed.length });
  } catch (err) {
    return respondInternalError(res, "clock/tick", err as { message?: string });
  }
}
