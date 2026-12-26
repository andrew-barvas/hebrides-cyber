// The scan behind "Check it's fixed" (threatWatch/recheck.ts) and the same-day
// KEV recheck (kevRecheck/): it reads versions, and does nothing else.
//
//   website   the page itself, its scripts, and Drupal's or Joomla's own
//             version file (webapp.ts's readWebVersions)
//   services  only when the recheck's config asks: the open ports and the
//             version each service announces (nmap, networkExposure)
//
// Separate from executeScan() on purpose. That runs the whole passive suite,
// including test logins and probes for exposed files, which is more than the
// customer asked for; and it updates findings, scores, inventories and alerts,
// which a look this narrow says nothing about. See migration 100 for how the
// result is stored.
//
// Evidence discipline: whatever couldn't be read is an error. A missing
// product is how a fix looks, so nothing unread may look like one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { runNetworkExposure } from "../worker/tools/networkExposure";
import { runNmap } from "../worker/tools/nmap";
import { logAuditEvent } from "./audit";
import { createCveIndex } from "./cveIndex";
import { objectCveIndexStore } from "./cveIndexObjects";
import { isMissingSchemaError } from "./dbErrors";
import { cveIndexObjectStore } from "./objectStore";
import { resolveToolConfig, type ExtendedToolName, type ScanProfile } from "./scanProfiles";
import { checkFingerprint, getCmsType, type FingerprintResult } from "./scanners/fingerprint";
import { readWebVersions, type WebVersions } from "./scanners/webapp";
import { applyKillSwitch, parseDisabledTools, type KillSwitchRow } from "./toolKillSwitch";

export type RecheckConfig = { profile: ScanProfile; toolOverrides?: Partial<Record<ExtendedToolName, boolean>> };
export type VersionRecheckResult = { ok: true } | { ok: false; error: string };

type WebEvidence = { fingerprint: FingerprintResult; webapp: WebVersions };

const messageOf = (err: unknown) => (err instanceof Error ? err.message : "unknown error");
const orError = <T>(run: Promise<T>) => run.catch((err) => ({ status: "error" as const, ports: [], note: messageOf(err) }));

async function readWeb(targetUrl: string): Promise<WebEvidence> {
  const unread = (note: string): WebEvidence => ({ fingerprint: { status: "error", note }, webapp: { status: "error", note } });
  const fingerprint = await checkFingerprint(targetUrl);
  if (fingerprint.status !== "checked") return unread(fingerprint.note);
  // An error page shows no products, which is not the same as having none.
  if (fingerprint.httpStatus) return unread(`the site answered with an error page (${fingerprint.httpStatus})`);
  const webapp = await readWebVersions(targetUrl, getCmsType(fingerprint.technologies));
  // Half a reading isn't one: a library we failed to read would look removed.
  return webapp.status === "checked" ? { fingerprint, webapp } : unread(webapp.note);
}

/** The tools an admin has switched off. Throws when that can't be read, so nothing runs that shouldn't. */
async function disabledTools(supabase: SupabaseClient): Promise<Set<ExtendedToolName>> {
  const { data, error } = await supabase.from("tool_kill_switches").select("tool_name, disabled");
  if (error && !isMissingSchemaError(error)) throw new Error(`Could not read the tool switches: ${error.message}`);
  return parseDisabledTools((data as KillSwitchRow[] | null) ?? []);
}

export async function executeVersionRecheck(supabase: SupabaseClient, scanId: string, ownerId: string, targetUrl: string, config: RecheckConfig): Promise<VersionRecheckResult> {
  try {
    const tools = applyKillSwitch(resolveToolConfig(config.profile, config.toolOverrides), await disabledTools(supabase));
    await supabase.from("scans").update({ started_at: new Date().toISOString() }).eq("id", scanId);

    const [web, nmap, networkExposure] = await Promise.all([
      readWeb(targetUrl),
      tools.nmap ? orError(runNmap(targetUrl)) : null,
      tools.networkExposure
        ? orError(cveIndexObjectStore(supabase).then((store) => runNetworkExposure(targetUrl, { cveIndex: createCveIndex(objectCveIndexStore(store)), versionsOnly: true })))
        : null,
    ]);
    const extended = { ...(nmap ? { nmap } : {}), ...(networkExposure ? { networkExposure } : {}) };
    const evidence = { target_url: targetUrl, ...web, ...(nmap || networkExposure ? { extended } : {}) };

    const { error: saveError } = await supabase.from("version_reads").upsert({ scan_id: scanId, owner: ownerId, evidence, read_at: new Date().toISOString() }, { onConflict: "scan_id" });
    if (saveError) throw new Error(`Could not save the versions read: ${saveError.message}`);
    const { error: statusError } = await supabase.from("scans").update({ status: "rechecked", completed_at: new Date().toISOString() }).eq("id", scanId);
    if (statusError) throw new Error(`Could not finish the recheck: ${statusError.message}`);

    await logAuditEvent(supabase, { actorId: ownerId, ownerId, action: "scan.rechecked", resourceType: "scan", resourceId: scanId, metadata: { target_url: targetUrl, tools: Object.keys(extended) } });
    return { ok: true };
  } catch (err) {
    const error = messageOf(err);
    const { error: failError } = await supabase.from("scans").update({ status: "failed", error_detail: error.slice(0, 2000) }).eq("id", scanId);
    if (failError) console.error(`[versionRecheck] scan ${scanId} failed, and its status could not be written: ${failError.message}`);
    return { ok: false, error };
  }
}
