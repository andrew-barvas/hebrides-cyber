// GET /api/v1/devices: each device that reports to us, with its status against
// the 14-day patch rule (deviceAgent/patchRule.ts). Needs devices:read, on the
// plans with device reporting. Read-only on purpose: adding or revoking a
// device stays with a signed-in person (api/agent/devices.ts), because a key
// that could mint device tokens would let whoever leaked it plant fake ones.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadApiDevices } from "@/lib/deviceAgent/apiDevices";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "v1/devices";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, "devices:read");
  if (!caller) return;
  const { ownerId } = caller;

  const limit = await checkRateLimit(ownerId, "api-devices", { max: 60, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  }

  const loaded = await loadApiDevices(supabaseAdmin, ownerId);
  if (!loaded.ok) {
    if (loaded.reason === "plan") return res.status(403).json({ error: loaded.error, code: "plan_required" });
    return respondInternalError(res, ROUTE, loaded.cause, { publicMessage: loaded.error });
  }

  const { devices } = loaded;
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ devices, count: devices.length });
}
