// SIEM integration — forward audit events and scan findings to external
// SIEM/log aggregation systems. Supports webhook (JSON/CEF/LEEF) delivery.
//
// Called from scanExecution.ts after scan completion and from audit.ts
// for security-relevant events. Never blocks the action it's forwarding. An
// event their system doesn't accept waits in siem_waiting, and siemWaiting.ts
// sends it again.

import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { readForSure } from "./saveForSure";
import { revealSecrets } from "./credentialEncryption";
import { validateNoSsrf } from "./ownership";
import { publicFetch } from "./publicNetwork";
import { forPublicLog } from "./publicLog";

const REQUEST_TIMEOUT_MS = 10_000;

export type SiemEventType = "scan.completed" | "scan.failed" | "finding.new" | "finding.fixed" |
  "user.login" | "user.logout" | "api_key.created" | "api_key.revoked" |
  "team.member_added" | "team.member_removed" | "settings.changed" |
  "threat.exposure.opened" | "threat.exposure.changed" | "threat.exposure.resolved";

/** What a connection can be sent besides the activity log. */
export const SIEM_EVENTS = ["scan.completed", "threat.exposure.opened", "threat.exposure.changed", "threat.exposure.resolved"] as const;

export type SiemFormat = "json" | "cef" | "leef";

export type SiemPayload = {
  /** The same each time an event is sent, so a repeat can be spotted. forwardToSiem adds it. */
  id?: string;
  eventType: SiemEventType | string;
  timestamp: string;
  actorId?: string | null;
  actorEmail?: string | null;
  resourceType?: string | null;
  resourceId?: string | null;
  severity?: string;
  metadata?: Record<string, unknown>;
};

export type SiemConfig = {
  id: string;
  type: "webhook" | "syslog";
  endpoint: string;
  auth_header: string | null;
  format: SiemFormat;
  event_types: string[];
  failing_since: string | null;
};
export const SIEM_CONFIG = "id, type, endpoint, auth_header, format, event_types, failing_since";

/** Without line breaks or tabs, which would start another event or field. */
export const oneLine = (v: string) => v.replace(/[\r\n\t]+/g, " ");
/** For CEF's header, where | separates the parts. */
export const cefHeader = (v: string) => oneLine(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|");
/** For a CEF field's value, where = starts the next one. */
export const cefValue = (v: string) => oneLine(v).replace(/\\/g, "\\\\").replace(/=/g, "\\=");

function formatCef(payload: SiemPayload): string {
  const severity = payload.severity === "critical" ? 10 : payload.severity === "high" ? 7 :
    payload.severity === "medium" ? 4 : 1;
  const ext = [
    payload.id ? `externalId=${cefValue(payload.id)}` : "",
    payload.actorId ? `suid=${cefValue(payload.actorId)}` : "",
    payload.actorEmail ? `suser=${cefValue(payload.actorEmail)}` : "",
    payload.resourceId ? `cs1=${cefValue(payload.resourceId)}` : "",
    `msg=${payload.eventType}`,
  ].filter(Boolean).join(" ");
  return `CEF:0|HebridesCyber|Scanner|1.0|${payload.eventType}|${payload.eventType}|${severity}|${ext}`;
}

function formatLeef(payload: SiemPayload): string {
  const fields = [
    `devTime=${payload.timestamp}`,
    payload.id ? `externalId=${oneLine(payload.id)}` : "",
    payload.actorId ? `usrName=${payload.actorId}` : "",
    payload.actorEmail ? `identSrc=${oneLine(payload.actorEmail)}` : "",
    payload.resourceId ? `objectName=${oneLine(payload.resourceId)}` : "",
    payload.severity ? `sev=${payload.severity}` : "",
  ].filter(Boolean).join("\t");
  return `LEEF:2.0|HebridesCyber|Scanner|1.0|${payload.eventType}|${fields}`;
}

export function formatPayload(format: SiemFormat, payload: SiemPayload): string {
  return format === "cef" ? formatCef(payload) : format === "leef" ? formatLeef(payload) : JSON.stringify(payload);
}

/** Sends one request to a connection. `auth_header` as it is stored. */
export async function postToSiem(config: Pick<SiemConfig, "endpoint" | "auth_header" | "format">, body: string): Promise<{ ok: boolean; error?: string }> {
  const opened = revealSecrets({ auth_header: config.auth_header }, ["auth_header"]);
  if (!opened) return { ok: false, error: "The saved sign-in header can't be read right now." };
  const headers: Record<string, string> = { "Content-Type": config.format === "json" ? "application/json" : "text/plain" };
  if (opened.auth_header) headers["Authorization"] = opened.auth_header;

  try {
    // On every delivery, not only when saved: the name can be pointed at a
    // private address later. A redirect isn't followed, since its target isn't checked.
    await validateNoSsrf(config.endpoint);
    const res = await publicFetch(config.endpoint, {
      method: "POST",
      redirect: "manual",
      headers,
      body,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    return { ok: true };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

/** Their system accepted something, so any trouble is over. */
export async function noteSent(db: SupabaseClient, id: string, now: Date = new Date()): Promise<void> {
  const at = now.toISOString();
  const { error } = await db.from("siem_integrations").update({ last_sent: at, last_error: null, failing_since: null, updated_at: at }).eq("id", id);
  if (error) throw new Error(`connection ${id} couldn't be saved: ${error.message}`);
}

/** It didn't: why, and since when, which a later failure mustn't move. */
export async function noteFailed(db: SupabaseClient, config: Pick<SiemConfig, "id" | "failing_since">, reason: string | undefined, now: Date = new Date()): Promise<void> {
  const at = now.toISOString();
  const { error } = await db.from("siem_integrations").update({ last_error: (reason ?? "Failed").slice(0, 500), failing_since: config.failing_since ?? at, updated_at: at }).eq("id", config.id);
  if (error) throw new Error(`connection ${config.id} couldn't be saved: ${error.message}`);
}

/**
 * Forward an event to all enabled SIEM integrations for the given owner. One
 * that is already failing isn't tried: the event joins those waiting, so a
 * system that is down doesn't slow a scan. Logs errors but never throws.
 */
export async function forwardToSiem(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  payload: SiemPayload,
): Promise<void> {
  try {
    const integrations = await readForSure("the SIEM connections", () =>
      supabaseAdmin.from("siem_integrations").select(SIEM_CONFIG).eq("owner", ownerId).eq("enabled", true)
    );

    if (!integrations || integrations.length === 0) return;

    const event = { id: randomUUID(), ...payload };
    for (const config of integrations as SiemConfig[]) {
      // syslog type: future — needs UDP/TCP socket, not fetch
      if (config.type !== "webhook" || !config.event_types.includes(event.eventType)) continue;
      // One connection's trouble mustn't keep the event from the next.
      try {
        if (!config.failing_since) {
          const result = await postToSiem(config, formatPayload(config.format, event));
          if (result.ok) {
            await noteSent(supabaseAdmin, config.id);
            continue;
          }
          console.error(`[siem] webhook ${config.id} failed: ${forPublicLog(result.error)}`);
          await noteFailed(supabaseAdmin, config, result.error).catch((err: Error) => console.error(`[siem] ${forPublicLog(err.message)}`));
        }
        const { error } = await supabaseAdmin.from("siem_waiting").insert({ owner: ownerId, integration_id: config.id, event_type: event.eventType, payload: event });
        if (error) throw new Error(`an event couldn't be kept for connection ${config.id}: ${error.message}`);
      } catch (err) {
        console.error(`[siem] ${forPublicLog((err as Error).message)}`);
      }
    }
  } catch (err) {
    console.error("[siem] forwardToSiem threw:", (err as Error).message);
  }
}

/**
 * Validate a SIEM webhook endpoint by sending a test event.
 */
export async function validateSiemWebhook(
  endpoint: string,
  authHeader: string | null,
  format: SiemFormat,
): Promise<{ ok: boolean; error?: string }> {
  const testPayload: SiemPayload = {
    eventType: "test.connection",
    timestamp: new Date().toISOString(),
    metadata: { source: "hebridescyber", test: true },
  };
  return postToSiem({ endpoint, auth_header: authHeader, format }, formatPayload(format, testPayload));
}
