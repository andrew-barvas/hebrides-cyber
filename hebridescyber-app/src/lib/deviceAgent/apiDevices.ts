// The account's devices as the API gives them, plan check included: GET
// /api/v1/devices and the assistant's list_devices (src/lib/assistant) both
// read them here.
import type { SupabaseClient } from "@supabase/supabase-js";
import { readAllRows } from "../pagedRead";
import { deviceAgentGate } from "./access";
import { describePosture } from "./posture";
import { displayStatus, type PatchEvaluation, type PatchItem } from "./patchRule";

/** Overdue items listed for one device; overdue_count has them all. */
const MAX_ITEMS = 25;

type DeviceRow = {
  id: string;
  name: string;
  created_at: string;
  last_seen_at: string | null;
  token_expires_at: string;
  hostname: string | null;
  os_family: string | null;
  os_name: string | null;
  os_version: string | null;
  agent_version: string | null;
  patch_status: string;
  evaluation: PatchEvaluation | null;
  posture: unknown;
};
const COLUMNS = "id, name, created_at, last_seen_at, token_expires_at, hostname, os_family, os_name, os_version, agent_version, patch_status, evaluation, posture";

const toItem = (i: PatchItem) => ({ kind: i.kind, title: i.title, subject: i.subject, severity: i.severity, due_by: i.dueBy });

function toApiDevice(row: DeviceRow, now: Date) {
  const e = row.evaluation;
  return {
    id: row.id,
    name: row.name,
    hostname: row.hostname,
    os: { family: row.os_family, name: row.os_name, version: row.os_version },
    agent_version: row.agent_version,
    added_at: row.created_at,
    last_seen_at: row.last_seen_at,
    // A lapsed token or a silent device has no current evidence, whatever it last said.
    status: Date.parse(row.token_expires_at) <= now.getTime() ? "token_expired" : displayStatus(row.patch_status, row.last_seen_at, now),
    evaluated_at: e?.evaluatedAt ?? null,
    overdue_count: e ? e.overdue.length : null,
    due_soon_count: e ? e.dueSoon.length : null,
    overdue: (e?.overdue ?? []).slice(0, MAX_ITEMS).map(toItem),
    gaps: e?.gaps ?? [],
    protection: describePosture(row.posture),
  };
}

export type ApiDevice = ReturnType<typeof toApiDevice>;
export type ApiDevicesResult =
  | { ok: true; devices: ApiDevice[] }
  /** `error` is safe to send; `cause` is for our logs. */
  | { ok: false; reason: "plan" | "unread"; error: string; cause: { message: string; code?: string } | null };

export async function loadApiDevices(sb: SupabaseClient, ownerId: string): Promise<ApiDevicesResult> {
  const gate = await deviceAgentGate(sb, ownerId);
  if (gate === "error") return { ok: false, reason: "unread", error: "Could not check your plan. Try again.", cause: { message: "plan lookup failed" } };
  if (gate === "denied") return { ok: false, reason: "plan", error: "Device patch reporting needs a Pro plan or above.", cause: null };

  const read = await readAllRows<DeviceRow>(() => sb.from("agent_devices").select(COLUMNS).eq("owner", ownerId).is("revoked_at", null));
  if (!read.ok) return { ok: false, reason: "unread", error: "Could not load your devices. Try again.", cause: read.error };

  const now = new Date();
  return { ok: true, devices: read.rows.map((r) => toApiDevice(r, now)).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)) };
}
