// POST /api/webhooks/secret { id, step } replaces a webhook's signing secret
// without a gap (migration 203, docs/API.md "Replacing the secret"):
//
//   prepare  makes a new secret and returns it, once. Events are still signed
//            with the old one.
//   switch   starts signing with the new one, and forgets the old.
//   cancel   drops the new one.
//
// hc-signature never carries two signatures: the example code we publish
// accepts exactly one, so a second would make customers refuse our events.
// Session only, like webhook management itself.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { parseBody } from "@/lib/validate";
import { chatKind } from "@/lib/webhookChat";
import { generateWebhookSecret } from "@/lib/webhooks";

const ROUTE = "webhooks/secret";
const bodySchema = z.object({ id: z.string().uuid("id must be a webhook id"), step: z.enum(["prepare", "switch", "cancel"]) });
const ACTION = { prepare: "webhook.secret_prepared", switch: "webhook.secret_switched", cancel: "webhook.secret_cancelled" } as const;
const NONE_WAITING = "There is no new secret waiting on this webhook. Make one first.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Webhooks can only be managed from a logged-in session, not with an API key." });
  }
  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { id, step } = parsed;

  const { data, error } = await supabaseAdmin.from("webhooks").select("id, url, next_secret, next_secret_at").eq("id", id).eq("owner", caller.ownerId).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "Replacing a secret isn't enabled on this server yet (database migration 203 pending)." });
    return respondInternalError(res, ROUTE, error);
  }
  if (!data) return res.status(404).json({ error: "Webhook not found" });
  const hook = data as { url: string; next_secret: string | null; next_secret_at: string | null };
  if (chatKind(hook.url)) return res.status(400).json({ error: "Slack and Microsoft Teams messages aren't signed, so there is no secret to replace." });

  const mine = (patch: Record<string, unknown>) => supabaseAdmin.from("webhooks").update(patch).eq("id", id).eq("owner", caller.ownerId);
  const made = step === "prepare" ? generateWebhookSecret() : null;
  if (made) {
    const saved = await mine({ next_secret: made, next_secret_at: new Date().toISOString() }).select("id").maybeSingle();
    if (saved.error) return respondInternalError(res, ROUTE, saved.error);
    if (!saved.data) return res.status(404).json({ error: "Webhook not found" });
  } else {
    if (!hook.next_secret || !hook.next_secret_at) return res.status(409).json({ error: NONE_WAITING });
    // Only the one just read: another tab may have replaced it. Matched by its
    // time, because a filter goes in the address, where a secret mustn't be.
    const patch = { ...(step === "switch" && { secret: hook.next_secret }), next_secret: null, next_secret_at: null };
    const saved = await mine(patch).eq("next_secret_at", hook.next_secret_at).select("id").maybeSingle();
    if (saved.error) return respondInternalError(res, ROUTE, saved.error);
    if (!saved.data) return res.status(409).json({ error: "The new secret has just changed. Reload the page and try again." });
  }

  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: ACTION[step], resourceType: "webhook", resourceId: id });
  return made ? res.status(201).json({ secret: made }) : res.status(200).json({ ok: true });
}
