// Re-checks the offensive gate while an offensive scan runs, and halts the
// scan's tools the moment it no longer passes (src/lib/toolHalt.ts). The gate
// at claim time decides whether a run may start; this decides whether it may
// carry on. So stopping an engagement, revoking an authorisation, the window or
// a testing window closing, the engagement expiring or the plan lapsing all stop
// a run already under way, within one interval.
//
// Fail-closed: a check that throws, or never answers, halts the run, like a refusal.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { describeRefusal, evaluateOffensiveGate, type OffensiveGateDecision } from "./offensiveGate";
import { loadEngagementScopeFacts } from "./exploitability/load";
import { scopeHostFromUrl } from "./exploitability/scope/scopeGuard";
import { currentHalt, HaltController, runWithHalt } from "./toolHalt";
import { loadOffLimits } from "./assetRegister/ownershipStore";
import { forPublicLog } from "./publicLog";

/** How often the gate is asked again during an offensive run. */
export const WATCHDOG_INTERVAL_MS = 20_000;
/** A check that takes longer than this counts as failed. Without it, one that hung would leave the run unwatched. */
export const CHECK_TIMEOUT_MS = 10_000;

export type Watchdog = { stop: () => void };

/** Why the watchdog halted a run: a gate refusal, or a check that threw. */
export type HaltDecision = Extract<OffensiveGateDecision, { allowed: false }> | { allowed: false; reason: "check_failed" } | { allowed: false; reason: "host_off_limits" } | { allowed: false; reason: "host_taken_out" };

/** The sentence a halted scan's error detail carries, e.g. "Testing was stopped part-way: <this>". */
export function haltText(decision: HaltDecision): string {
  if (decision.reason === "check_failed") return "the authorisation could not be re-checked";
  if (decision.reason === "host_off_limits") return "one of the hosts was marked as not to be tested";
  if (decision.reason === "host_taken_out") return "one of the systems was taken out of the test";
  return describeRefusal(decision);
}

export function startOffensiveWatchdog(options: {
  controller: HaltController;
  check: () => Promise<OffensiveGateDecision | HaltDecision>;
  onHalt: (decision: HaltDecision) => void | Promise<void>;
  intervalMs?: number;
}): Watchdog {
  const { controller, check, onHalt, intervalMs = WATCHDOG_INTERVAL_MS } = options;
  let stopped = false;
  let checking = false;

  const tick = async () => {
    if (stopped || checking || controller.halted) return;
    checking = true;
    let decision: OffensiveGateDecision | HaltDecision;
    try {
      decision = await withTimeout(check(), CHECK_TIMEOUT_MS);
    } catch {
      decision = { allowed: false, reason: "check_failed" };
    }
    checking = false;
    if (stopped || decision.allowed || controller.halted) return;
    controller.halt(haltText(decision));
    try {
      await onHalt(decision);
    } catch {
      // Recording the halt is best-effort; the tools are already stopped.
    }
  };

  const timer = setInterval(() => void tick(), intervalMs);
  timer.unref?.();
  return {
    stop: () => {
      stopped = true;
      clearInterval(timer);
    },
  };
}

function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("check timed out")), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

/**
 * The hosts an engagement run may contact: its signed scope, exclusions winning,
 * plus the target, which the gate has just passed. If the scope can't be read,
 * the target alone. Undefined without an engagement: there is no list to apply.
 * `offLimits` is null when the customer's marks couldn't be read (UP-02): the
 * target alone too, which the gate has just checked.
 */
async function hostsForRun(admin: SupabaseClient, job: { owner: string; target_url: string }, engagementId: string | null, offLimits: readonly string[] | null): Promise<string[] | undefined> {
  if (!engagementId && offLimits) return undefined;
  const target = scopeHostFromUrl(job.target_url);
  if (!target) return [];
  if (!engagementId || !offLimits) return [target];
  const facts = await loadEngagementScopeFacts(admin, engagementId, target);
  if (facts.lookupFailed || facts.engagement?.owner !== job.owner) return [target];
  const excluded = new Set(facts.scopeHosts.filter((h) => !h.included).map((h) => h.host.toLowerCase()));
  return [target, ...facts.scopeHosts.filter((h) => h.included && !excluded.has(h.host.toLowerCase())).map((h) => h.host)];
}

/**
 * Runs an offensive scan under a halt controller with the watchdog asking the
 * gate again throughout. A halt is audited as `offensive_scan.halted` on the
 * job, with the engagement, so the engagement's history shows the stop took
 * effect on a run already under way.
 */
export async function runOffensiveScan<T>(
  admin: SupabaseClient,
  job: { id: string; owner: string; target_url: string },
  scanId: string,
  engagementId: string | null,
  run: () => Promise<T>,
  options: { intervalMs?: number; check?: () => Promise<OffensiveGateDecision> } = {},
): Promise<T> {
  const marks = await loadOffLimits(admin, job.owner);
  const offLimits = marks.ok ? marks.rows.map((a) => a.asset_key) : null;
  const allowedHosts = await hostsForRun(admin, job, engagementId, offLimits);
  const controller = new HaltController({ allowedHosts, blockedHosts: offLimits ?? [] });
  const gate = options.check ?? (() => evaluateOffensiveGate(admin, job.owner, job.target_url));
  const site = (scopeHostFromUrl(job.target_url) ?? "").replace(/^www\./, "");
  // A tool may already have been handed a host that is marked part-way, so the run stops rather than carrying on without it.
  const check = async (): Promise<OffensiveGateDecision | HaltDecision> => {
    const decision = await gate();
    if (!decision.allowed) return decision;
    const now = await loadOffLimits(admin, job.owner);
    if (!now.ok) return { allowed: false, reason: "check_failed" };
    // Without an engagement every host is allowed, so only one on this site counts.
    const marked = now.rows.some((a) => controller.allowsHost(a.asset_key) && (engagementId !== null || a.asset_key === site || a.asset_key.endsWith(`.${site}`)));
    if (marked) return { allowed: false, reason: "host_off_limits" };
    // The gate asks about the target. The run may reach the other systems in scope too, so one taken out since it started stops it as well.
    const others = (allowedHosts ?? []).filter((h) => h.toLowerCase() !== scopeHostFromUrl(job.target_url));
    if (!engagementId || others.length === 0) return decision;
    const facts = await loadEngagementScopeFacts(admin, engagementId, others[0]);
    if (facts.lookupFailed) return { allowed: false, reason: "check_failed" };
    const stillIn = (host: string) => facts.scopeHosts.some((s) => s.host.toLowerCase() === host) && !facts.scopeHosts.some((s) => s.host.toLowerCase() === host && !s.included);
    return others.every((h) => stillIn(h.toLowerCase())) ? decision : { allowed: false, reason: "host_taken_out" };
  };
  // The customer cancelling the scan halts the run around this one; pass it on.
  const outer = currentHalt();
  const unlink = outer?.onHalt(() => {
    controller.halt(outer.reason ?? "stopped");
    return controller.settled();
  });
  const watchdog = startOffensiveWatchdog({
    controller,
    intervalMs: options.intervalMs,
    check,
    onHalt: async (decision) => {
      const reason = decision.reason;
      const scopeRefusal = "scopeRefusal" in decision ? (decision.scopeRefusal ?? null) : null;
      console.warn(`[job ${job.id}] offensive run halted part-way (${reason}${scopeRefusal ? `: ${forPublicLog(scopeRefusal)}` : ""}); stopping its tools`);
      await logAuditEvent(admin, {
        actorId: job.owner,
        ownerId: job.owner,
        action: "offensive_scan.halted",
        resourceType: "scan_job",
        resourceId: job.id,
        metadata: { target_url: job.target_url, scan_id: scanId, engagement_id: engagementId, reason, scope_refusal: scopeRefusal, tools_running: controller.running },
      });
    },
  });
  try {
    return await runWithHalt(controller, run);
  } finally {
    unlink?.();
    watchdog.stop();
    // The worker may exit straight after this, so wait until anything that
    // ignored the stop has been forced.
    await controller.settled();
  }
}
