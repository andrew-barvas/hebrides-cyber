// Bridges a customer's saved nuclei checks into a scan: plan check, load,
// run (src/worker/tools/customNuclei.ts), and shape results as Findings.
// Never throws and never fails a scan; a problem is logged and the scan
// carries on without the custom checks.
//
// The scan stores `record` as extended.customNuclei. findingLifecycle.ts counts
// a missing custom finding as fixed only when its template is in templatesRun,
// so anything short of a finished run must not be "completed" (CLAUDE.md rule 7).
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Finding } from "./scanners";
import { CUSTOM_CHECK_PREFIX } from "./extendedToolCheckIds";
import { planGate } from "./planAccess";
import { runCustomNuclei, type CustomTemplateRow } from "../worker/tools/customNuclei";

export type CustomChecksRecord =
  | { status: "completed"; templatesRun: string[]; templatesSkipped: string[] }
  | { status: "not_configured" }
  /** The account has checks switched on, and only the active-testing switch kept them from running. */
  | { status: "paused" }
  | { status: "error"; note: string };

export type CustomChecksOutcome = { findings: Finding[]; record: CustomChecksRecord };

const notRun = (record: CustomChecksRecord): CustomChecksOutcome => ({ findings: [], record });

/** The owner's checks that a scan would run, or the record to store when there is nothing to run. */
async function loadOwnerChecks(supabaseAdmin: SupabaseClient, ownerId: string): Promise<{ rows: CustomTemplateRow[] } | { record: CustomChecksRecord }> {
  // Checked again at scan time: a plan that has lapsed stops its checks running.
  const gate = await planGate(supabaseAdmin, ownerId, "agency");
  if (gate === "error") return { record: { status: "error", note: "The plan could not be checked." } };
  if (gate !== "ok") return { record: { status: "not_configured" } };
  const { data, error } = await supabaseAdmin.from("custom_nuclei_templates").select("template_id, yaml").eq("owner", ownerId).eq("enabled", true);
  if (error) {
    console.error("[custom-checks] could not load templates:", error.message);
    return { record: { status: "error", note: "The custom checks could not be loaded." } };
  }
  const rows = (data ?? []) as CustomTemplateRow[];
  return rows.length === 0 ? { record: { status: "not_configured" } } : { rows };
}

/** What a scan stores when active testing is off and it would otherwise have run the owner's checks. Never throws. */
export async function pausedCustomChecks(supabaseAdmin: SupabaseClient, ownerId: string): Promise<CustomChecksRecord> {
  try {
    const loaded = await loadOwnerChecks(supabaseAdmin, ownerId);
    return "record" in loaded ? loaded.record : { status: "paused" };
  } catch (err) {
    console.error("[custom-checks] failed:", (err as Error).message);
    return { status: "error", note: "The custom checks could not be loaded." };
  }
}

export async function runCustomChecksForOwner(supabaseAdmin: SupabaseClient, ownerId: string, targetUrl: string, run: typeof runCustomNuclei = runCustomNuclei): Promise<CustomChecksOutcome> {
  try {
    const loaded = await loadOwnerChecks(supabaseAdmin, ownerId);
    if ("record" in loaded) return notRun(loaded.record);

    const result = await run(targetUrl, loaded.rows);
    if (result.skipped.length > 0) console.warn(`[custom-checks] templates not run, or not to the end: ${result.skipped.join(", ")}`);
    if (result.status === "error") {
      console.error(`[custom-checks] ${result.note}`);
      return notRun({ status: "error", note: "The custom checks did not finish." });
    }
    if (result.status === "not_configured") return notRun({ status: "not_configured" });

    const findings = result.findings.map((f) => ({
      checkId: `${CUSTOM_CHECK_PREFIX}${f.templateId}`,
      severity: f.severity,
      title: `[Custom check] ${f.title}`,
      detail: f.detail,
      remediation: "This finding comes from a check you wrote. Review the matched response against your template, then fix the exposure it describes.",
    }));
    return { findings, record: { status: "completed", templatesRun: result.ran, templatesSkipped: result.skipped } };
  } catch (err) {
    console.error("[custom-checks] failed:", (err as Error).message);
    return notRun({ status: "error", note: "The custom checks did not finish." });
  }
}
