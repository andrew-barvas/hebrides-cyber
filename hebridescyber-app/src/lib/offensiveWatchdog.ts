// Re-checks the offensive gate while an offensive scan runs, and halts the
// scan's tools the moment it no longer passes (src/lib/toolHalt.ts). The gate
// at claim time decides whether a run may start; this decides whether it may
// carry on. So stopping or pausing an engagement, revoking an authorisation, the window or
// a testing window closing, the engagement expiring or the plan lapsing all stop
// a run already under way, within one interval. A run belongs to the engagement
// it started under: passing under another one stops it too, and so does any host
// on its list that no longer passes the scope guard. Where the customer agreed a
// speed limit the run is held to it (pace.ts), and a lower one stops it.
//
// Fail-closed: a check that throws, or never answers, halts the run, like a refusal.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { activeToolsRefusal, describeRefusal, evaluateOffensiveGate, type OffensiveGateDecision, type Refusal } from "./offensiveGate";
import { loadEngagementScopeFacts } from "./exploitability/load";
import { checkScope, scopeHostFromUrl } from "./exploitability/scope/scopeGuard";
import type { ScopeRefusal } from "./exploitability/types";
import { limitedTestOn, type LimitedTestRead } from "./limitedTest";
import { chunk } from "./pagedRead";
import { installPacedFetch } from "./testPace";
import { assertNotHalted, currentHalt, HaltController, runWithHalt } from "./toolHalt";
import { loadOffLimits } from "./assetRegister/ownershipStore";
import { forPublicLog } from "./publicLog";

/** How often the gate is asked again during an offensive run. */
export const WATCHDOG_INTERVAL_MS = 20_000;
/** A check that takes longer than this counts as failed. Without it, one that hung would leave the run unwatched. */
export const CHECK_TIMEOUT_MS = 10_000;

/** `checkNow` makes one check without waiting for the interval. */
export type Watchdog = { stop: () => void; checkNow: () => Promise<void> };

/** Why the watchdog halted a run: a gate refusal, a check that threw, or what the run may touch having changed. */
export type HaltDecision =
  | Refusal
  | { allowed: false; reason: "check_failed" }
  | { allowed: false; reason: "host_off_limits" }
  | { allowed: false; reason: "host_taken_out" }
  | { allowed: false; reason: "engagement_changed" }
  | { allowed: false; reason: "speed_limit_lowered" }
  | { allowed: false; reason: "host_left_scope"; scopeRefusal: ScopeRefusal };

/** The sentence a halted scan's error detail carries, e.g. "Testing was stopped part-way: <this>". */
export function haltText(decision: HaltDecision): string {
  if (decision.reason === "check_failed") return "the authorisation could not be re-checked";
  if (decision.reason === "host_off_limits") return "one of the hosts was marked as not to be tested";
  if (decision.reason === "host_taken_out") return "one of the systems was taken out of the test";
  if (decision.reason === "engagement_changed") return "the authorisation now belongs to a different engagement";
  if (decision.reason === "speed_limit_lowered") return "a lower speed limit now applies";
  if (decision.reason === "host_left_scope") return `one of the hosts may no longer be tested (${decision.scopeRefusal})`;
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
    checkNow: tick,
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

/** Hosts checked at once: each takes several reads. */
const HOSTS_AT_ONCE = 10;

/** Which of these hosts the engagement doesn't let us test now, and why. Proof of ownership and authorisation belong to each host, so each is asked about. */
async function refusedHosts(admin: SupabaseClient, owner: string, engagementId: string, hosts: readonly string[]): Promise<Map<string, ScopeRefusal>> {
  const refused = new Map<string, ScopeRefusal>();
  for (const some of chunk(hosts, HOSTS_AT_ONCE)) {
    await Promise.all(
      some.map(async (host) => {
        const facts = await loadEngagementScopeFacts(admin, engagementId, host);
        const scope = checkScope(host, facts, new Date(), "active");
        if (!scope.ok) refused.set(host, scope.reason);
        else if (facts.engagement?.owner !== owner) refused.set(host, "engagement_not_found");
      }),
    );
  }
  return refused;
}

/**
 * The hosts an engagement run may contact: those in its signed scope that pass
 * the scope guard now. None if the scope can't be read. Undefined without an
 * engagement: there is no list to apply.
 */
async function hostsForRun(admin: SupabaseClient, job: { owner: string; target_url: string }, engagementId: string | null): Promise<string[] | undefined> {
  if (!engagementId) return undefined;
  const target = scopeHostFromUrl(job.target_url);
  if (!target) return [];
  const facts = await loadEngagementScopeFacts(admin, engagementId, target);
  const listed = [...new Set(facts.scopeHosts.filter((h) => h.included).map((h) => h.host.toLowerCase()))];
  const refused = await refusedHosts(admin, job.owner, engagementId, listed);
  return listed.filter((h) => !refused.has(h));
}

type Job = { id: string; owner: string; target_url: string };

const speedNow = (admin: SupabaseClient, job: Job): Promise<LimitedTestRead> => limitedTestOn(admin, job.owner, scopeHostFromUrl(job.target_url) ?? "");

/** Why a run started under `began` may not carry on: the limit is lower now, or new, or can't be read. */
async function speedRefusal(admin: SupabaseClient, job: Job, began: LimitedTestRead): Promise<HaltDecision | null> {
  const now = began.ok ? await speedNow(admin, job) : began;
  if (!began.ok || !now.ok) return { allowed: false, reason: "check_failed" };
  if (now.test && (!began.test || now.test.perSecond < began.test.perSecond)) return { allowed: false, reason: "speed_limit_lowered" };
  return null;
}

/** Runs an offensive scan under the watchdog, held to its engagement and that engagement's hosts. */
export async function runOffensiveScan<T>(
  admin: SupabaseClient,
  job: Job,
  scanId: string,
  engagementId: string | null,
  run: () => Promise<T>,
  options: { intervalMs?: number; check?: () => Promise<OffensiveGateDecision> } = {},
): Promise<T> {
  const marks = await loadOffLimits(admin, job.owner);
  const offLimits = marks.ok ? marks.rows.map((a) => a.asset_key) : null;
  const allowedHosts = await hostsForRun(admin, job, engagementId);
  const limit = await speedNow(admin, job);
  const controller = new HaltController({ allowedHosts, blockedHosts: offLimits ?? [], speed: limit.ok ? limit.test : null });
  const toRecheck = (allowedHosts ?? []).filter((h) => controller.allowsHost(h));
  const target = scopeHostFromUrl(job.target_url) ?? "";
  const gate = options.check ?? (() => evaluateOffensiveGate(admin, job.owner, job.target_url));
  const site = target.replace(/^www\./, "");
  // A tool may already have been handed a host that is marked part-way, so the run stops rather than carrying on without it.
  const check = async (): Promise<OffensiveGateDecision | HaltDecision> => {
    const decision = await gate();
    if (!decision.allowed) return decision;
    if (decision.engagementId !== engagementId) return { allowed: false, reason: "engagement_changed" };
    const speed = await speedRefusal(admin, job, limit);
    if (speed) return speed;
    // The gate passes the target but it isn't on our list: we couldn't read the scope.
    if (engagementId && !toRecheck.includes(target)) return { allowed: false, reason: "check_failed" };
    const now = await loadOffLimits(admin, job.owner);
    if (!now.ok) return { allowed: false, reason: "check_failed" };
    // Without an engagement every host is allowed, so only one on this site counts.
    const marked = now.rows.some((a) => controller.allowsHost(a.asset_key) && (engagementId !== null || a.asset_key === site || a.asset_key.endsWith(`.${site}`)));
    if (marked) return { allowed: false, reason: "host_off_limits" };
    if (!engagementId) return decision;
    // The gate asks about the target. The run may reach the other systems in scope too, so any of them no longer allowed stops it as well.
    const refusals = [...(await refusedHosts(admin, job.owner, engagementId, toRecheck)).values()];
    if (refusals.length === 0) return decision;
    if (refusals.includes("lookup_failed")) return { allowed: false, reason: "check_failed" };
    // It was in scope when the run began, and once testing is authorised only taking it out rules it out.
    if (refusals.includes("host_explicitly_excluded")) return { allowed: false, reason: "host_taken_out" };
    return { allowed: false, reason: "host_left_scope", scopeRefusal: refusals[0] };
  };
  return watched(admin, job, scanId, controller, { check, engagementId, intervalMs: options.intervalMs }, run);
}

/**
 * Runs an ordinary scan or recheck whose tools send test input. No engagement
 * need allow it, but one that is stopped, or that leaves the host out, ends it.
 */
export async function runActiveScan<T>(admin: SupabaseClient, job: Job, scanId: string, run: () => Promise<T>, options: { intervalMs?: number } = {}): Promise<T> {
  const limit = await speedNow(admin, job);
  const check = async (): Promise<OffensiveGateDecision | HaltDecision> => (await activeToolsRefusal(admin, job.owner, job.target_url)) ?? (await speedRefusal(admin, job, limit)) ?? { allowed: true, engagementId: null };
  return watched(admin, job, scanId, new HaltController({ speed: limit.ok ? limit.test : null }), { check, engagementId: null, intervalMs: options.intervalMs }, run);
}

/**
 * Runs `run` under `controller` with the watchdog asking `check` throughout, and
 * once before anything starts: on a refusal then, `run` is never called and this
 * throws ToolHaltedError. A halt is audited as `offensive_scan.halted` on the
 * job, with the engagement, so the engagement's history shows the stop took
 * effect on a run already under way.
 */
async function watched<T>(
  admin: SupabaseClient,
  job: Job,
  scanId: string,
  controller: HaltController,
  watch: { check: () => Promise<OffensiveGateDecision | HaltDecision>; engagementId: string | null; intervalMs?: number },
  run: () => Promise<T>,
): Promise<T> {
  // The customer cancelling the scan halts the run around this one; pass it on.
  const outer = currentHalt();
  const unlink = outer?.onHalt(() => {
    controller.halt(outer.reason ?? "stopped");
    return controller.settled();
  });
  const watchdog = startOffensiveWatchdog({
    controller,
    intervalMs: watch.intervalMs,
    check: watch.check,
    onHalt: async (decision) => {
      const reason = decision.reason;
      const scopeRefusal = "scopeRefusal" in decision ? (decision.scopeRefusal ?? null) : null;
      const engagementId = watch.engagementId ?? ("engagementId" in decision ? decision.engagementId : null);
      console.warn(`[job ${job.id}] test halted (${reason}${scopeRefusal ? `: ${forPublicLog(scopeRefusal)}` : ""}); stopping its tools`);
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
  const plainFetch = controller.pace ? installPacedFetch() : undefined;
  try {
    // The gate passed when the job was claimed, which may be a while ago now.
    await watchdog.checkNow();
    return await runWithHalt(controller, async () => {
      assertNotHalted();
      return run();
    });
  } finally {
    plainFetch?.();
    unlink?.();
    watchdog.stop();
    // The worker may exit straight after this, so wait until anything that
    // ignored the stop has been forced.
    await controller.settled();
  }
}
