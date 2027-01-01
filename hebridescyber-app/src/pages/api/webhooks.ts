// Webhook management — GET (list), POST (create), PATCH (change the events a
// webhook receives), DELETE (remove).
//
// Events: scan.completed, scan.failed and findings.new (scanEvents.ts), and
// Threat Watch's threat.exposure.opened / .changed / .resolved (Pro and up,
// docs/THREAT-WATCH.md §7.3, §14), and an account with an engagement also has
// the engagement ones (engagementEvents.ts). A webhook created without `events` gets scan.completed only.
//
// Deliberately session-only, mirroring src/pages/api/keys.ts: a webhook can't
// read account data the way an API key can, but a forged completion event
// sent to whatever URL an attacker chose is still not something an API key
// should be able to set up on its own.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { generateWebhookSecret } from "@/lib/webhooks";
import { chatKind, chatLinkProblem, shownUrl } from "@/lib/webhookChat";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { choicesOffered, engagementOptions, notOneOf } from "@/lib/engagementOptions";
import { validateNoSsrf } from "@/lib/ownership";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { planGate } from "@/lib/planAccess";
import { THREAT_EVENT_TYPES, WEBHOOK_EVENT_TYPES, offeredEvents } from "@/lib/threatWatch/alertRouting";

const eventsSchema = z.array(z.enum(WEBHOOK_EVENT_TYPES, { error: () => notOneOf(offeredEvents(false)) })).min(1, "choose at least one event").max(10);

const createSchema = z.object({
  url: z.string().url("url must be a valid URL"),
  name: z.string().max(60).optional(),
  events: eventsSchema.optional(),
});

const updateEventsSchema = z.object({
  id: z.string().uuid("id must be a webhook id"),
  events: eventsSchema,
});

/** Threat Watch events are Pro and up (§14); the scan events are on every plan with webhooks. */
async function threatEventsAllowed(res: NextApiResponse, ownerId: string, events: readonly string[]): Promise<boolean> {
  if (!events.some((e) => (THREAT_EVENT_TYPES as readonly string[]).includes(e))) return true;
  const gate = await planGate(supabaseAdmin, ownerId, "pro");
  if (gate === "error") {
    respondInternalError(res, "webhooks", { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
    return false;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "Threat Watch webhook events are on the Pro plan and above.", code: "plan_required" });
    return false;
  }
  return true;
}

/** A webhook as the page sees it: never the part of a link that lets anyone post to it. */
const shown = <T extends { url: string }>(row: T) => ({ ...row, url: shownUrl(row.url), kind: chatKind(row.url) });

const deleteWebhookSchema = z.object({
  id: z.string().min(1, "id is required"),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  if (caller.via !== "session") {
    return res.status(403).json({ error: "Webhooks can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "GET") {
    // Never select `secret` for the list view — it only needs to exist
    // server-side, to sign outgoing deliveries.
    const COLUMNS = "id, name, url, events, failure_count, last_success_at, last_failure_at, last_error, disabled_at, created_at";
    const read = (columns: string) => supabaseAdmin.from("webhooks").select(columns).eq("owner", caller.ownerId).order("created_at", { ascending: false });
    // Before migration 203 no webhook has a new secret waiting.
    const { data, error } = await read(`${COLUMNS}, next_secret_at`).then((r) => (isMissingSchemaError(r.error) ? read(COLUMNS) : r));

    if (error) return respondInternalError(res, "webhooks", error);
    return res.status(200).json({ webhooks: ((data ?? []) as unknown as Array<{ url: string }>).map(shown), ...(await engagementOptions(supabaseAdmin, caller.ownerId, "webhooks")) });
  }

  if (req.method === "POST") {
    const body = parseBody(createSchema, req.body, res);
    if (!body) return;
    const { url, name } = body;
    if (!(await choicesOffered(res, "webhooks", supabaseAdmin, caller.ownerId, "events", body.events ?? [], offeredEvents(false)))) return;
    const events = [...new Set(body.events ?? ["scan.completed"])];
    if (!(await threatEventsAllowed(res, caller.ownerId, events))) return;

    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return res.status(400).json({ error: "url must be a valid URL" });
    }
    if (parsed.protocol !== "https:") {
      return res.status(400).json({ error: "url must use https — a plaintext http endpoint can't keep the signing secret confidential in transit" });
    }

    // A Slack or Teams link gets a readable message instead of the event
    // (webhookChat.ts), so it has the same plan rule as the other chat alerts.
    const problem = chatLinkProblem(url);
    if (problem) return res.status(400).json({ error: problem });
    if (chatKind(url)) {
      const gate = await planGate(supabaseAdmin, caller.ownerId, "pro");
      if (gate === "error") return respondInternalError(res, "webhooks", { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
      if (gate === "denied") return res.status(403).json({ error: "Slack and Microsoft Teams alerts need the Pro or Agency plan.", code: "plan_required" });
    }

    // Unlike the Slack/Teams vendor fields (webhookUrlValidation.ts's
    // hostname allowlist — this URL is genuinely arbitrary, owner-controlled
    // infrastructure, so the check here is validateNoSsrf's private-IP/
    // metadata-endpoint block rather than a fixed allowlist. This is
    // defense in depth for immediate customer feedback — the actual
    // enforcement that matters is in src/lib/webhooks.ts's deliverOne(),
    // which re-checks on every delivery rather than trusting this one-time
    // save-time result (DNS can legitimately repoint after registration).
    try {
      await validateNoSsrf(url);
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }

    const label = (name ?? "").trim().slice(0, 60) || null;

    const { data: existing, error: countError } = await supabaseAdmin
      .from("webhooks")
      .select("id")
      .eq("owner", caller.ownerId);
    if (countError) return respondInternalError(res, "webhooks", countError);

    if ((existing?.length ?? 0) >= 20) {
      return res.status(400).json({ error: "Webhook limit reached (20). Remove an unused one first." });
    }

    const secret = generateWebhookSecret();
    const { data, error } = await supabaseAdmin
      .from("webhooks")
      .insert({ owner: caller.ownerId, url, name: label, secret, events })
      .select("id, name, url, events, created_at")
      .single();

    if (error) return respondInternalError(res, "webhooks", error);

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "webhook.created",
      resourceType: "webhook",
      resourceId: data.id,
      metadata: { url: shownUrl(url), name: label, events },
    });

    // The only time the plaintext secret is ever returned. Unlike an API key,
    // it IS still readable server-side afterwards (see src/lib/webhooks.ts
    // for why), but the UI should still treat this as the one moment to
    // copy it down, rather than adding a "reveal" affordance later.
    return res.status(201).json({ ...shown(data), secret });
  }

  if (req.method === "PATCH") {
    const body = parseBody(updateEventsSchema, req.body, res);
    if (!body) return;
    if (!(await choicesOffered(res, "webhooks", supabaseAdmin, caller.ownerId, "events", body.events, offeredEvents(false)))) return;
    const events = [...new Set(body.events)];
    if (!(await threatEventsAllowed(res, caller.ownerId, events))) return;
    const { data, error } = await supabaseAdmin
      .from("webhooks")
      .update({ events })
      .eq("id", body.id)
      .eq("owner", caller.ownerId)
      .select("id, events")
      .maybeSingle();
    if (error) return respondInternalError(res, "webhooks", error);
    if (!data) return res.status(404).json({ error: "Webhook not found" });

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "webhook.events_changed",
      resourceType: "webhook",
      resourceId: body.id,
      metadata: { events },
    });
    return res.status(200).json(data);
  }

  if (req.method === "DELETE") {
    // The id can come in the address: not everything passes on a DELETE's body.
    const body = parseBody(deleteWebhookSchema, req.query?.id ? { id: req.query.id } : req.body, res);
    if (!body) return;
    const { id } = body;

    const { data: removed, error } = await supabaseAdmin
      .from("webhooks")
      .delete()
      .eq("id", id)
      .eq("owner", caller.ownerId)
      .select("id");

    if (error) return respondInternalError(res, "webhooks", error);
    if (!removed?.length) return res.status(404).json({ error: "Webhook not found. It may already have been removed." });

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "webhook.removed",
      resourceType: "webhook",
      resourceId: id,
    });

    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: "Method not allowed" });
}
