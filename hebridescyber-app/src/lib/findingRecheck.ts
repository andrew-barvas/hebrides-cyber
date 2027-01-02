// Runs one deep finding's recheck: the tools that reported it (findingRetest.ts)
// and nothing else, as the site's own profile runs them.
//
// Separate from executeScan() for the reason versionRecheck.ts gives: that runs
// the whole suite and updates every finding, the score, inventories and alerts,
// and a look at one finding says nothing about the rest. Only this finding's row
// in finding_lifecycle changes. The next full scan sends the "fixed" webhook and
// closes the ticket, as it does today.
//
// Evidence discipline (CLAUDE.md rule 7): a fix looks exactly like a tool that saw
// nothing. So a site we couldn't read, a tool that errored and a tool this worker
// doesn't have are all "not checked". They are never "fixed".
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import type { LeftOutResult } from "./checkGaps";
import { hostOf } from "./findingLifecycle";
import { recheckOutcome, type RetestOutcome } from "./findingRetest";
import { currentLeftOut } from "./leftOut";
import { pickRepoForTarget, type RepoConnectionRow } from "./repoTargets";
import { MAX_AUTO_RETRIES } from "./scanFailure";
import { EXTENDED_TOOL_NAMES, isNonIntrusiveProfile, KEEPS_TO_LEFT_OUT, type ExtendedToolName, type ScanProfile } from "./scanProfiles";
import { activeTestingEnabled } from "./activeTesting";
import { runExtendedTools } from "./scanExecution";
import { checkFingerprint } from "./scanners/fingerprint";
import { assertNotHalted } from "./toolHalt";
import { disabledToolsForScan, loadKillSwitchRows } from "./toolKillSwitch";

export type RecheckJob = { id: string; owner: string; target_url: string; retry_count?: number | null };
export type FindingRecheckPlan = { checkIds: string[]; tools: ExtendedToolName[]; profile: ScanProfile };
export type FindingRecheckResult = { ok: true; outcome: RetestOutcome } | { ok: false; error: string; temporary?: true };

const REPO_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>(["secretScan", "dependencyManifest", "dockerBaseImage", "trivyImage", "trivyConfig", "sast", "workflowSecurity", "scorecard"]);

/** Thrown when another worker may do better. */
class TryAnotherWorker extends Error {}

/** When a scan last saw it: a passive run, or one held to a list of pages never to visit, can only call it fixed if one like it has seen it. */
async function lastSeenAt(sb: SupabaseClient, job: RecheckJob, checkId: string): Promise<string | null> {
  const { data, error } = await sb.from("finding_lifecycle").select("last_seen_at").eq("owner", job.owner).eq("target_host", hostOf(job.target_url) ?? "").eq("check_id", checkId).maybeSingle();
  if (error) throw new Error(`Could not read when the finding was last seen: ${error.message}`);
  return (data as { last_seen_at?: string } | null)?.last_seen_at ?? null;
}

async function look(sb: SupabaseClient, job: RecheckJob, plan: FindingRecheckPlan): Promise<RetestOutcome> {
  const switches = await loadKillSwitchRows(sb);
  if (switches === null) throw new Error("Could not read the tool switches.");
  const disabled = disabledToolsForScan(switches);
  // One of the tools that reported it won't run, so its silence would prove nothing.
  if (plan.tools.length === 0 || plan.tools.some((t) => disabled.has(t))) return "not_checked";
  // The same for a tool that can't keep to the site's list of pages never to visit (leftOut.ts).
  const own = currentLeftOut();
  if (own && plan.tools.some((t) => !KEEPS_TO_LEFT_OUT.has(t))) return "not_checked";

  let repo: string | null = null;
  if (plan.tools.some((t) => REPO_TOOLS.has(t))) {
    const { data, error } = await sb.from("repo_connections").select("github_repo, target_host, connected_at").eq("owner", job.owner);
    if (error) throw new Error(`Could not read the linked repository: ${error.message}`);
    repo = pickRepoForTarget((data ?? []) as RepoConnectionRow[], job.target_url);
    if (!repo) return "not_checked";
  }

  // nuclei and the CMS tools choose what to run from the software the site shows.
  let technologies: string[] = [];
  if (plan.tools.some((t) => !REPO_TOOLS.has(t))) {
    const page = await checkFingerprint(job.target_url);
    if (page.status !== "checked" || page.httpStatus) return "not_checked";
    technologies = page.technologies.map((t) => t.name);
  }

  const wanted = new Set(plan.tools);
  const config = Object.fromEntries(EXTENDED_TOOL_NAMES.map((t) => [t, wanted.has(t)])) as Record<ExtendedToolName, boolean>;
  const { extended, findings } = await runExtendedTools(job.target_url, repo, null, technologies, config, sb, job.owner, [], isNonIntrusiveProfile(plan.profile));
  // A stopped tool also sees nothing, and that isn't a fix.
  assertNotHalted();
  const leftOut: LeftOutResult | null = own ? { status: "checked", paths: own.paths, notRun: [], since: own.since ?? null } : null;
  const outcome = recheckOutcome(plan.checkIds, { findings, extended, ...(leftOut ? { leftOut } : {}) }, activeTestingEnabled() && !own ? null : await lastSeenAt(sb, job, plan.checkIds[0]));
  // The quick-scan worker has none of these tools and can pick this job up first.
  const missing = plan.tools.some((t) => (extended[t] as { status?: string } | undefined)?.status === "not_configured");
  if (outcome === "not_checked" && missing && (job.retry_count ?? 0) < MAX_AUTO_RETRIES) throw new TryAnotherWorker("This worker doesn't have the tool that found it.");
  return outcome;
}

async function must(write: PromiseLike<{ error: { message: string } | null }>, what: string): Promise<void> {
  const { error } = await write;
  if (error) throw new Error(`${what}: ${error.message}`);
}

/** The caller has checked ownership, the plan, the site's profile and its scan window. It also settles the job. */
export async function executeFindingRecheck(sb: SupabaseClient, job: RecheckJob, scanId: string, plan: FindingRecheckPlan): Promise<FindingRecheckResult> {
  const startedAt = new Date().toISOString();
  try {
    await sb.from("scans").update({ started_at: startedAt }).eq("id", scanId);
    const outcome = await look(sb, job, plan);
    const now = new Date().toISOString();

    if (outcome !== "not_checked") {
      const change = outcome === "fixed" ? { resolved_at: now } : { last_seen_at: now };
      const row = sb.from("finding_lifecycle").update(change).eq("owner", job.owner).eq("target_host", hostOf(job.target_url) ?? "").eq("check_id", plan.checkIds[0]).is("resolved_at", null);
      // A full scan that saw it after this began knows better.
      await must(outcome === "fixed" ? row.lt("last_seen_at", startedAt) : row, "Could not update the finding");
    }
    await must(sb.from("scan_jobs").update({ retest_outcome: outcome }).eq("id", job.id), "Could not save the recheck's result");
    await must(sb.from("scans").update({ status: "rechecked", completed_at: now }).eq("id", scanId), "Could not finish the recheck");
    await logAuditEvent(sb, { actorId: job.owner, ownerId: job.owner, action: "scan.rechecked", resourceType: "scan", resourceId: scanId, metadata: { target_url: job.target_url, tools: plan.tools, check_id: plan.checkIds[0], outcome } });
    return { ok: true, outcome };
  } catch (err) {
    const error = err instanceof Error ? err.message : "unknown error";
    return err instanceof TryAnotherWorker ? { ok: false, error, temporary: true } : { ok: false, error };
  }
}
