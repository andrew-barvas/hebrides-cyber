// GET /api/v1/devices: each device that reports to us, with its status against
// the 14-day patch rule (deviceAgent/patchRule.ts). Needs devices:read, on the
// plans with device reporting. Read-only on purpose: adding or revoking a
// device stays with a signed-in person (api/agent/devices.ts), because a key
// that could mint device tokens would let whoever leaked it plant fake ones.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { deviceAgentGate } from "@/lib/deviceAgent/access";
import { displayStatus, type PatchEvaluation, type PatchItem } from "@/lib/deviceAgent/patchRule";
import { readAllRows } from "@/lib/pagedRead";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "v1/devices";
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
};
const COLUMNS = "id, name, created_at, last_seen_at, token_expires_at, hostname, os_family, os_name, os_version, agent_version, patch_status, evaluation";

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
  };
}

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

  const gate = await deviceAgentGate(supabaseAdmin, ownerId);
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  if (gate === "denied") return res.status(403).json({ error: "Device patch reporting needs a Pro plan or above.", code: "plan_required" });

  const read = await readAllRows<DeviceRow>(() => supabaseAdmin.from("agent_devices").select(COLUMNS).eq("owner", ownerId).is("revoked_at", null));
  if (!read.ok) return respondInternalError(res, ROUTE, read.error, { publicMessage: "Could not load your devices. Try again." });

  const now = new Date();
  const devices = read.rows.map((r) => toApiDevice(r, now)).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ devices, count: devices.length });
}
