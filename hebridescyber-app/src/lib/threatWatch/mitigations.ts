// Mitigations: a compensating control on an exposure, such as "blocked at the
// firewall", with who recorded it and when (docs/THREAT-WATCH.md §3.8).
//
// A mitigation is not a fix. It never touches the status, the deadline or the
// verdict, and nothing that counts fixes (Cyber Essentials, the evidence pack,
// the metrics) reads it. It lowers the priority and shows beside the status,
// and stays on the record after it's removed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { refreshPrioritiesQuietly } from "./priorityWrite";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";

export const MAX_ACTIVE_MITIGATIONS = 10;
export const mitigationSchema = z.object({ description: z.string().trim().min(3, "say what is in place").max(500, "must be 500 characters or fewer") }).strict();

export type MitigationRow = { id: string; description: string; recorded_by: string | null; recorded_at: string; removed_at: string | null; removed_by: string | null };
export const MITIGATION_COLUMNS = "id, description, recorded_by, recorded_at, removed_at, removed_by";

export type MitigationFailure = { ok: false; status: 404 | 409 | 500 | 503; error: string };
const failure = (error: { message: string; code?: string }): MitigationFailure =>
  isMissingSchemaError(error) ? { ok: false, status: 503, error: "Mitigations aren't available on this server yet." } : { ok: false, status: 500, error: error.message };

type Args = { ownerId: string; actorId: string; exposureId: string; threatId: string; now?: Date };

async function record(supabase: SupabaseClient, args: Args, kind: "mitigation_recorded" | "mitigation_removed", row: MitigationRow, at: string): Promise<void> {
  const { error } = await supabase
    .from("threat_exposure_events")
    .insert({ exposure_id: args.exposureId, owner: args.ownerId, actor: args.actorId, at, kind, from_value: null, to_value: null, detail: { mitigation_id: row.id, description: row.description } });
  if (error) console.error(`[threatWatch] exposure ${args.exposureId}: ${kind} but its history could not be written: ${error.message}`);
  await logAuditEvent(supabase, {
    actorId: args.actorId,
    ownerId: args.ownerId,
    action: `threat_exposure.${kind}`,
    resourceType: "threat_exposure",
    resourceId: args.exposureId,
    metadata: { threat_id: args.threatId, mitigation_id: row.id, description: row.description },
  });
  await refreshPrioritiesQuietly(supabase, args.ownerId, { exposureIds: [args.exposureId], now: args.now });
}

export async function addMitigation(supabase: SupabaseClient, args: Args & { description: string }): Promise<{ ok: true; id: string } | MitigationFailure> {
  const at = (args.now ?? new Date()).toISOString();
  const { data: exposure, error: readError } = await supabase.from("threat_exposures").select("id, status").eq("id", args.exposureId).eq("owner", args.ownerId).maybeSingle();
  if (readError) return failure(readError);
  if (!exposure) return { ok: false, status: 404, error: "Exposure not found" };
  const status = (exposure as { status: ExposureStatus | null }).status;
  if (status === null || SETTLED_STATUSES.has(status)) return { ok: false, status: 409, error: "There's nothing open here to mitigate." };
  const active = await supabase.from("threat_exposure_mitigations").select("id").eq("exposure_id", args.exposureId).is("removed_at", null).limit(MAX_ACTIVE_MITIGATIONS);
  if (active.error) return failure(active.error);
  if (((active.data ?? []) as unknown[]).length >= MAX_ACTIVE_MITIGATIONS) return { ok: false, status: 409, error: `An exposure can have ${MAX_ACTIVE_MITIGATIONS} mitigations at once. Remove one first.` };
  const { data, error } = await supabase
    .from("threat_exposure_mitigations")
    .insert({ owner: args.ownerId, exposure_id: args.exposureId, description: args.description, recorded_by: args.actorId, recorded_at: at })
    .select(MITIGATION_COLUMNS)
    .maybeSingle();
  if (error) return failure(error);
  const row = data as MitigationRow;
  await record(supabase, args, "mitigation_recorded", row, at);
  return { ok: true, id: row.id };
}

export async function removeMitigation(supabase: SupabaseClient, args: Args & { mitigationId: string }): Promise<{ ok: true } | MitigationFailure> {
  const at = (args.now ?? new Date()).toISOString();
  const { data, error } = await supabase
    .from("threat_exposure_mitigations")
    .update({ removed_at: at, removed_by: args.actorId })
    .eq("id", args.mitigationId)
    .eq("exposure_id", args.exposureId)
    .eq("owner", args.ownerId)
    .is("removed_at", null)
    .select(MITIGATION_COLUMNS);
  if (error) return failure(error);
  const row = ((data ?? []) as MitigationRow[])[0];
  if (!row) return { ok: false, status: 404, error: "That mitigation isn't there any more." };
  await record(supabase, args, "mitigation_removed", row, at);
  return { ok: true };
}
