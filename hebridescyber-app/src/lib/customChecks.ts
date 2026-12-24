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
  | { status: "error"; note: string };

export type CustomChecksOutcome = { findings: Finding[]; record: CustomChecksRecord };

const notRun = (record: CustomChecksRecord): CustomChecksOutcome => ({ findings: [], record });

export async function runCustomChecksForOwner(supabaseAdmin: SupabaseClient, ownerId: string, targetUrl: string, run: typeof runCustomNuclei = runCustomNuclei): Promise<CustomChecksOutcome> {
  try {
    // Checked again at scan time: a plan that has lapsed stops its checks running.
    const gate = await planGate(supabaseAdmin, ownerId, "agency");
    if (gate === "error") return notRun({ status: "error", note: "The plan could not be checked." });
    if (gate !== "ok") return notRun({ status: "not_configured" });
    const { data, error } = await supabaseAdmin.from("custom_nuclei_templates").select("template_id, yaml").eq("owner", ownerId).eq("enabled", true);
    if (error) {
      console.error("[custom-checks] could not load templates:", error.message);
      return notRun({ status: "error", note: "The custom checks could not be loaded." });
    }
    const rows = (data ?? []) as CustomTemplateRow[];
    if (rows.length === 0) return notRun({ status: "not_configured" });

    const result = await run(targetUrl, rows);
    if (result.skipped.length > 0) console.warn(`[custom-checks] skipped templates that no longer validate: ${result.skipped.join(", ")}`);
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
