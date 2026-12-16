// The "Patched isn't clean" checklist (docs/THREAT-WATCH.md §3.5): the
// curated after-patch steps of a threat, ticked per asset, with who and when.
// Guidance, not proof of a clean system, and the UI says so.
//
// Shown only where it matters: once the asset has been Exposed at any point,
// read from its event log. A tick belongs to the wording it was made against:
// when a curator rewords or reorders a step, the old tick no longer shows.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import type { GuidanceStep } from "./catalogue";
import type { Verdict } from "./reasons";

export type ChecklistTick = { item_position: number; item_text: string; completed_by: string | null; completed_at: string };
export type ChecklistItem = { position: number; text: string; linkUrl: string | null; done: { by: string | null; at: string } | null };

/** Was this asset ever Exposed? From its verdict now and the verdicts in its history. */
export function everExposed(verdict: Verdict, events: ReadonlyArray<{ kind: string; from_value?: string | null; to_value?: string | null }>): boolean {
  if (verdict === "exposed") return true;
  const VERDICT_KINDS = new Set(["first_assessed", "verdict_changed", "evidence_changed"]);
  return events.some((e) => VERDICT_KINDS.has(e.kind) && (e.from_value === "exposed" || e.to_value === "exposed"));
}

export function buildChecklist(steps: readonly GuidanceStep[], ticks: readonly ChecklistTick[]): ChecklistItem[] {
  const byPosition = new Map(ticks.map((t) => [t.item_position, t]));
  return steps.map((s, position) => {
    const tick = byPosition.get(position);
    return { position, text: s.text, linkUrl: s.linkUrl, done: tick && tick.item_text === s.text ? { by: tick.completed_by, at: tick.completed_at } : null };
  });
}

export type ChecklistResult = { ok: true } | { ok: false; status: 404 | 500 | 503; error: string };

/** Tick or untick one step. Repeating the same answer changes nothing and logs nothing. */
export async function setChecklistItem(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; exposureId: string; threatId: string; steps: readonly GuidanceStep[]; position: number; done: boolean; now?: Date }
): Promise<ChecklistResult> {
  const step = args.steps[args.position];
  if (!step) return { ok: false, status: 404, error: "That step isn't on this checklist any more. Reload the page." };
  const at = (args.now ?? new Date()).toISOString();
  const { data, error } = await supabase
    .from("threat_checklist_progress")
    .select("item_position, item_text, completed_by, completed_at")
    .eq("exposure_id", args.exposureId)
    .eq("item_position", args.position)
    .maybeSingle();
  if (error) return isMissingSchemaError(error) ? { ok: false, status: 503, error: "The checklist can't be saved on this server yet." } : { ok: false, status: 500, error: error.message };
  const ticked = (data as ChecklistTick | null)?.item_text === step.text;
  if (ticked === args.done) return { ok: true };

  const write = args.done
    ? await supabase
        .from("threat_checklist_progress")
        .upsert({ owner: args.ownerId, exposure_id: args.exposureId, item_position: args.position, item_text: step.text, completed_by: args.actorId, completed_at: at }, { onConflict: "exposure_id,item_position" })
    : await supabase.from("threat_checklist_progress").delete().eq("exposure_id", args.exposureId).eq("item_position", args.position);
  if (write.error) return { ok: false, status: 500, error: write.error.message };

  await logAuditEvent(supabase, {
    actorId: args.actorId,
    ownerId: args.ownerId,
    action: args.done ? "threat_checklist.item_completed" : "threat_checklist.item_reopened",
    resourceType: "threat_exposure",
    resourceId: args.exposureId,
    metadata: { threat_id: args.threatId, position: args.position, item: step.text.slice(0, 200) },
  });
  return { ok: true };
}
