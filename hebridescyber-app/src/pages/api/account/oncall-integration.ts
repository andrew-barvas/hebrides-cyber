// POST/PATCH/DELETE /api/account/oncall-integration — E-54, customer-facing half
// of the PagerDuty/Opsgenie on-call alerting integration: lets an account
// owner save credentials for one provider, verifying (once, at save time)
// that they actually work before writing a row — same "verify access before
// saving" precedent as src/pages/api/account/ticket-integration.ts and
// connect-repo.ts.
//
// Reuses ticket_integrations (sql/migrations/028_oncall_integrations.sql
// extended its provider CHECK to allow 'pagerduty'/'opsgenie';
// sql/migrations/039_oncall_credential_columns.sql added the dedicated
// pagerduty_routing_key/opsgenie_api_key columns). Writes go through
// supabaseAdmin because that table ships with no insert/update/delete RLS
// policy — this route is the only place a pagerduty/opsgenie row gets
// written, and only after validatePagerDutyKey/validateOpsgenieKey (see
// src/lib/oncallIntegrations.ts) return ok.
//
// PATCH { provider, test: true } opens a page and closes it again. There is no
// toggle, unlike ticket-integration.ts's auto-close: for
// pagerduty/opsgenie a row's mere existence IS "alerting is active" (see
// src/lib/oncallAlerts.ts's header), so there is no flag to flip.
//
// Reads for status display go straight through the browser's own session
// against ticket_integrations' owner-scoped SELECT policy, same as
// TicketIntegration.tsx — the UI component only ever requests non-secret
// columns (provider, region, created_at, last_error, failing_since), never pagerduty_routing_key/
// opsgenie_api_key.
import type { NextApiRequest, NextApiResponse } from "next";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { validatePagerDutyKey, validateOpsgenieKey } from "@/lib/oncallIntegrations";
import { ONCALL_NAMES, noteAccepted, noteRefused, openConnection, sendToOncall, type OncallConnection } from "@/lib/oncallPages";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured, sealSecrets } from "@/lib/credentialEncryption";
import { respondInternalError } from "@/lib/apiError";

const deleteSchema = z.object({
  provider: z.enum(["pagerduty", "opsgenie"]),
});

const testSchema = z.object({ provider: z.enum(["pagerduty", "opsgenie"]), test: z.literal(true) });

/** A new key has been tested, so what was wrong before is over. */
const WORKING = { last_error: null, failing_since: null, failing_told_at: null };

const postSchema = z.discriminatedUnion("provider", [
  z.object({
    provider: z.literal("pagerduty"),
    routingKey: z.string().min(1, "routingKey is required"),
  }),
  z.object({
    provider: z.literal("opsgenie"),
    apiKey: z.string().min(1, "apiKey is required"),
    region: z.enum(["us", "eu"]),
  }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "PATCH" && req.method !== "DELETE") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "On-call integrations can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "DELETE") {
    const deleteParsed = parseBody(deleteSchema, req.body, res);
    if (!deleteParsed) return;
    const { provider } = deleteParsed;
    const { error } = await supabaseAdmin.from("ticket_integrations").delete().eq("owner", caller.ownerId).eq("provider", provider);
    if (error) return respondInternalError(res, "account/oncall-integration", error);
    return res.status(200).json({ ok: true });
  }

  if (req.method === "PATCH") {
    const parsed = parseBody(testSchema, req.body, res);
    if (!parsed) return;
    const limit = await checkRateLimit(caller.ownerId, "oncall-test", { max: 20, windowSeconds: 60 * 60 });
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "You've sent a lot of tests. Try again in an hour." });
    }
    const { data, error } = await supabaseAdmin.from("ticket_integrations").select("*").eq("owner", caller.ownerId).eq("provider", parsed.provider).maybeSingle();
    if (error) return respondInternalError(res, "account/oncall-integration", error);
    if (!data) return res.status(404).json({ error: "That service isn't connected." });
    const name = ONCALL_NAMES[parsed.provider];
    const connection = openConnection(data as OncallConnection);
    if (!connection) return res.status(409).json({ error: `We can't read the key we hold for ${name}. Choose "Change key" and enter it again.` });
    try {
      const key = `hc-test-${randomUUID()}`;
      const link = `${process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"}/dashboard/integrations`;
      const opened = await sendToOncall(connection, { key, page: { dedupKey: key, summary: "Test from Hebrides Cyber: nothing is wrong", description: "Someone on your account sent this to check that pages arrive. It closes by itself.", severity: "low", sourceUrl: link, detailsUrl: link } });
      if (!opened.ok) {
        await noteRefused(supabaseAdmin, connection, opened.error);
        return res.status(400).json({ error: `${name} didn't accept the test: ${opened.error}` });
      }
      const closed = await sendToOncall(connection, { key, page: null });
      await noteAccepted(supabaseAdmin, connection.id);
      return res.status(200).json({ ok: true, closed: closed.ok });
    } catch (err) {
      return respondInternalError(res, "account/oncall-integration", err as Error);
    }
  }

  const body = parseBody(postSchema, req.body, res);
  if (!body) return;

  // Keys are stored encrypted (credentialEncryption.ts); never fall back to plaintext.
  if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });

  if (body.provider === "pagerduty") {
    const { routingKey } = body;
    const check = await validatePagerDutyKey(routingKey);
    if (!check.ok) return res.status(400).json({ error: check.error });

    const { error } = await supabaseAdmin.from("ticket_integrations").upsert(
      sealSecrets({ owner: caller.ownerId, provider: "pagerduty", pagerduty_routing_key: routingKey, ...WORKING }, ["pagerduty_routing_key"]),
      { onConflict: "owner,provider" }
    );
    if (error) return respondInternalError(res, "account/oncall-integration", error);
    return res.status(200).json({ ok: true, provider: "pagerduty" });
  }

  const { apiKey, region } = body;
  const check = await validateOpsgenieKey(apiKey, region);
  if (!check.ok) return res.status(400).json({ error: check.error });

  const { error } = await supabaseAdmin.from("ticket_integrations").upsert(
    sealSecrets({ owner: caller.ownerId, provider: "opsgenie", opsgenie_api_key: apiKey, region, ...WORKING }, ["opsgenie_api_key"]),
    { onConflict: "owner,provider" }
  );
  if (error) return respondInternalError(res, "account/oncall-integration", error);
  return res.status(200).json({ ok: true, provider: "opsgenie" });
}
