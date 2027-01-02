// Opening and closing a page on a customer's on-call service (PagerDuty or
// Opsgenie). One it doesn't accept is kept in oncall_waiting (migration 214) and
// sent again by src/lib/oncallWaiting.ts: a page nobody received is the one kind
// of alert that can't just be logged.
import type { SupabaseClient } from "@supabase/supabase-js";
import { randomUUID } from "node:crypto";
import { revealSecrets } from "./credentialEncryption";
import { createOpsgenieAlert, createPagerDutyIncident, resolveOpsgenieAlert, resolvePagerDutyIncident } from "./oncallIntegrations";
import { forPublicLog } from "./publicLog";

export const ONCALL_NAMES = { pagerduty: "PagerDuty", opsgenie: "Opsgenie" } as const;

export type OncallConnection = {
  id: string;
  provider: "pagerduty" | "opsgenie";
  pagerduty_routing_key: string | null;
  opsgenie_api_key: string | null;
  region: "us" | "eu" | null;
  // Absent before migration 214.
  failing_since?: string | null;
};
export type OncallPage = { dedupKey: string; summary: string; description: string; severity: string; sourceUrl: string; detailsUrl: string };
/** What to say about one problem: its page to open, or null to close it. */
export type OncallItem = { key: string; page: OncallPage | null };
type Sent = { ok: true } | { ok: false; error: string };

/** The connection with its key opened, or null when it can't be: never sent as stored. */
export function openConnection<T extends OncallConnection>(row: T): T | null {
  const revealed = revealSecrets(row, ["pagerduty_routing_key", "opsgenie_api_key"]);
  if (!revealed) console.error(`[oncall] Could not decrypt the ${row.provider} key for connection ${row.id}; skipping it.`);
  return revealed;
}

const hasKey = (c: OncallConnection) => Boolean(c.provider === "pagerduty" ? c.pagerduty_routing_key : c.opsgenie_api_key);

export async function sendToOncall(c: OncallConnection, item: OncallItem): Promise<Sent> {
  const { key, page } = item;
  const region = c.region ?? "us";
  if (!page) {
    const ok = c.provider === "pagerduty" ? await resolvePagerDutyIncident(c.pagerduty_routing_key!, key) : await resolveOpsgenieAlert(c.opsgenie_api_key!, region, key);
    return ok ? { ok } : { ok, error: `${ONCALL_NAMES[c.provider]} didn't accept that a problem is fixed` };
  }
  return c.provider === "pagerduty"
    ? createPagerDutyIncident(c.pagerduty_routing_key!, { dedupKey: key, summary: page.summary, severity: page.severity, sourceUrl: page.sourceUrl, detailsUrl: page.detailsUrl })
    : createOpsgenieAlert(c.opsgenie_api_key!, region, { alias: key, message: page.summary, description: page.description, priority: page.severity, sourceUrl: page.sourceUrl });
}

export async function noteAccepted(db: SupabaseClient, id: string): Promise<void> {
  const { error } = await db.from("ticket_integrations").update({ last_error: null, failing_since: null }).eq("id", id);
  if (error) throw new Error(`connection ${id} couldn't be saved: ${error.message}`);
}
export async function noteRefused(db: SupabaseClient, c: Pick<OncallConnection, "id" | "failing_since">, reason: string, now: Date = new Date()): Promise<void> {
  const { error } = await db.from("ticket_integrations").update({ last_error: reason.slice(0, 500), failing_since: c.failing_since ?? now.toISOString() }).eq("id", c.id);
  if (error) throw new Error(`connection ${c.id} couldn't be saved: ${error.message}`);
}

/**
 * Says each thing to each connection, and keeps what one doesn't accept for
 * `hours`. After a refusal the rest wait for that connection untried, so a
 * service that is down can't hold up a scan. Never throws.
 */
export async function sendOrKeep(db: SupabaseClient, owner: string, connections: OncallConnection[], items: OncallItem[], hours: number): Promise<{ sent: number; errors: string[] }> {
  const out = { sent: 0, errors: [] as string[] };
  // Saving is never allowed to stop a page to the next connection.
  const save = async (what: () => Promise<void>) => {
    try {
      await what();
    } catch (err) {
      console.error(`[oncall] owner ${owner}: ${forPublicLog((err as Error).message)}`);
    }
  };
  for (const c of connections.filter(hasKey)) {
    let refused: string | null = null;
    for (const item of items) {
      if (refused === null) {
        const result = await sendToOncall(c, item).catch((err: Error): Sent => ({ ok: false, error: err.message }));
        if (result.ok) {
          out.sent++;
          // An older word on the same problem may be waiting.
          await save(async () => {
            const { error } = await db.from("oncall_waiting").delete().eq("integration_id", c.id).eq("dedup_key", item.key);
            if (error) throw new Error(`a page that was sent may be sent again: ${error.message}`);
          });
          continue;
        }
        refused = result.error;
        out.errors.push(`${c.provider}: ${refused}`);
        console.error(`[oncall] ${c.provider} didn't accept a page for owner ${owner}: ${forPublicLog(refused)}`);
      }
      await save(async () => {
        const now = Date.now();
        const row = { owner, integration_id: c.id, dedup_key: item.key, action: item.page ? "open" : "close", page: item.page, attempts: 1, version: randomUUID(), created_at: new Date(now).toISOString(), expires_at: new Date(now + hours * 3_600_000).toISOString() };
        const { error } = await db.from("oncall_waiting").upsert(row, { onConflict: "integration_id,dedup_key" });
        if (error) throw new Error(`a page ${c.provider} didn't accept couldn't be kept: ${error.message}`);
      });
    }
    await save(async () => {
      if (refused !== null) await noteRefused(db, c, refused);
      else if (c.failing_since) await noteAccepted(db, c.id);
    });
  }
  return out;
}
