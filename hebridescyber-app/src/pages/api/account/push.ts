// The browsers and phones a person gets urgent alerts on (src/lib/pushAlerts.ts).
// GET                                    which, and what a browser needs to join
// PUT    { endpoint, p256dh, auth }      this browser, from its PushSubscription
// POST   { id }                          send that one a test
// DELETE { id }                          stop
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { deviceName } from "@/lib/deviceName";
import { planGate } from "@/lib/planAccess";
import { forgetDevices, liveDevices, MAX_PUSH_DEVICES } from "@/lib/pushAlerts";
import { checkRateLimit } from "@/lib/rateLimit";
import { tokenSessionId } from "@/lib/sessionAssurance";
import { parseBody } from "@/lib/validate";
import { isPushAddress, pushKeys, sendPush } from "@/lib/webPush";

const bytes = (n: number) => z.string().max(200).refine((s) => Buffer.from(s, "base64url").length === n, "Not a browser's key");
const joinSchema = z.object({ endpoint: z.string().max(2000).refine(isPushAddress, "Not a browser's push address"), p256dh: bytes(65), auth: bytes(16) });
const idSchema = z.object({ id: z.string().uuid() });
const OFF = "Alerts on your devices aren't available yet.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!["GET", "PUT", "POST", "DELETE"].includes(req.method ?? "")) {
    res.setHeader("Allow", "GET, PUT, POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Only available from a logged-in session." });
  const { ownerId } = caller;
  const here = tokenSessionId((req.headers.authorization ?? "").replace(/^Bearer\s+/, ""));
  const keys = pushKeys();

  try {
    if (req.method === "GET") {
      if (!keys) return res.status(200).json({ available: false, devices: [] });
      const devices = await liveDevices(supabaseAdmin, ownerId);
      return res.status(200).json({ available: true, public_key: keys.publicKey, devices: devices.map((d) => ({ id: d.id, device: d.device, added: d.created_at, current: d.session_id === here })) });
    }

    if (req.method === "DELETE") {
      const body = parseBody(idSchema, req.body, res);
      if (!body) return;
      if ((await forgetDevices(supabaseAdmin, ownerId, [body.id])) === 0) return res.status(404).json({ error: "That device is already off." });
      await logAuditEvent(supabaseAdmin, { actorId: ownerId, ownerId, action: "push.disabled", resourceType: "push_device", resourceId: body.id, metadata: {} });
      return res.status(200).json({ ok: true });
    }

    if (!keys) return res.status(503).json({ error: OFF });
    const limit = await checkRateLimit(ownerId, "push-devices", { max: 30, windowSeconds: 60 * 60 });
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "Too many changes. Try again later." });
    }

    if (req.method === "POST") {
      const body = parseBody(idSchema, req.body, res);
      if (!body) return;
      const device = (await liveDevices(supabaseAdmin, ownerId)).find((d) => d.id === body.id);
      if (!device) return res.status(404).json({ error: "That device is already off." });
      const outcome = await sendPush(device, { url: "/dashboard/alerts" });
      if (outcome === "sent") return res.status(200).json({ ok: true });
      if (outcome === "failed") return res.status(502).json({ error: "The test didn't get through. Try again in a minute." });
      await forgetDevices(supabaseAdmin, ownerId, [device.id]);
      return res.status(410).json({ error: "That device no longer accepts alerts, so we've switched it off. Switch it on again from the device itself." });
    }

    const body = parseBody(joinSchema, req.body, res);
    if (!body) return;
    if (!here) return res.status(400).json({ error: "We couldn't tell which sign-in this is. Sign in again, then try once more." });
    const gate = await planGate(supabaseAdmin, ownerId, "basic");
    if (gate === "error") return res.status(500).json({ error: "Couldn't check your plan. Try again." });
    if (gate === "denied") return res.status(403).json({ error: "Alerts on your devices come with a paid plan." });
    const devices = await liveDevices(supabaseAdmin, ownerId);
    // A browser that joins again has a new address. One sign-in is one browser.
    const before = devices.filter((d) => d.session_id === here && d.endpoint !== body.endpoint).map((d) => d.id);
    const others = devices.filter((d) => d.session_id !== here && d.endpoint !== body.endpoint);
    if (others.length >= MAX_PUSH_DEVICES) return res.status(409).json({ error: `You can have up to ${MAX_PUSH_DEVICES} devices. Switch one off first.` });
    await forgetDevices(supabaseAdmin, ownerId, before);
    // The address is the browser's, so whoever signed in there before stops getting alerts on it.
    const { error } = await supabaseAdmin
      .from("push_devices")
      .upsert({ owner: ownerId, session_id: here, endpoint: body.endpoint, p256dh: body.p256dh, auth: body.auth, device: deviceName(req.headers["user-agent"] ?? null), created_at: new Date().toISOString() }, { onConflict: "endpoint" });
    if (error) throw new Error(error.message);
    await logAuditEvent(supabaseAdmin, { actorId: ownerId, ownerId, action: "push.enabled", resourceType: "push_device", resourceId: here, metadata: { device: deviceName(req.headers["user-agent"] ?? null) } });
    return res.status(200).json({ ok: true });
  } catch (err) {
    return respondInternalError(res, "account/push", err as Error, { publicMessage: "Couldn't change your alerts. Try again." });
  }
}
