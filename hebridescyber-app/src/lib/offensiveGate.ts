// The offensive-tools gate (docs/EXPLOITABILITY-ENGINE.md §10.2,
// docs/EXPLOIT-PRODUCT-PLAN.md "Gate extension"). run-queued-scan-jobs.ts asks
// this before any configuration that enables an offensive-only tool, and the
// halt watchdog asks it again while one runs. It is the only place the
// offensive suite is unlocked.
//
// An offensive run needs, all at once:
//   0. the offensive suite not switched off (the offensive.all kill-switch row,
//      read fresh each time, so the watchdog's 20-second re-check stops a run
//      under way within one tick; an unreadable table counts as switched off),
//   1. the owner on Tier A (planAccess, status-aware),
//   2. a current per-target authorisation (offensive_scan_authorizations),
//   2a. the owner's own proof of the target's domain (isDomainVerifiedByOwner,
//      with no admin shortcut: audit gap G-03),
//   3. that authorisation signed for an engagement, and the target inside that
//      engagement's signed scope, now (checkScope "active": state
//      authorised/in_window, not paused, inside the window and any testing window, before
//      the expiry, host listed and not excluded, domain verified, authorisation
//      linked to this engagement), and the engagement allowing the offensive
//      profile.
// The worker's own ownership check runs before this, but it lets an admin
// account through; 2a does not.
//
// An authorisation with no engagement (every one from before engagements) is
// refused. OFFENSIVE_REQUIRE_ENGAGEMENT=0 on the scan workers is the one way
// back, and is the owner's call (EXPLOITABILITY-ENGINE.md §13 Q2). Even then it
// never works on a host that an open or stopped engagement names
// (engagementHold.ts), so it can't be a way round one.
//
// Fail-closed: every lookup here degrades to "no", never to "yes".
import type { SupabaseClient } from "@supabase/supabase-js";
import { activeTestingEnabled } from "./activeTesting";
import { logAuditEvent } from "./audit";
import { activeToolsHold, unlinkedAuthorizationHold, type EngagementHold } from "./engagementHold";
import { loadEngagementScopeFacts } from "./exploitability/load";
import { checkScope } from "./exploitability/scope/scopeGuard";
import type { ScopeRefusal } from "./exploitability/types";
import { authHostFromUrl, loadCurrentOffensiveAuthorization } from "./offensiveAuthorization";
import { isDomainVerifiedByOwner } from "./ownership";
import { hasTierAAccess } from "./planAccess";
import { loadKillSwitchRows, offensiveSuiteSwitchedOff } from "./toolKillSwitch";

export type OffensiveRefusal =
  | "offensive_switched_off"
  | "not_tier_a"
  | "no_authorization"
  | "domain_not_verified"
  | "engagement_required"
  | "out_of_engagement_scope"
  | "engagement_profile_disallows"
  | "engagement_stopped"
  | "engagement_paused"
  | "authorization_outside_engagement"
  | "engagement_unreadable";

export type OffensiveGateDecision =
  | { allowed: true; engagementId: string | null }
  | { allowed: false; reason: OffensiveRefusal; engagementId: string | null; scopeRefusal?: ScopeRefusal };

/** Is an engagement mandatory for every offensive run? Yes, unless the owner sets exactly "0". */
export function requireEngagementForOffensive(env: Record<string, string | undefined> = process.env): boolean {
  return env.OFFENSIVE_REQUIRE_ENGAGEMENT !== "0";
}

const REASON_TEXT: Record<OffensiveRefusal, string> = {
  offensive_switched_off: "offensive tools are switched off platform-wide, or the switch couldn't be read",
  domain_not_verified: "the owner hasn't verified this domain",
  not_tier_a: "owner is not on Tier A",
  no_authorization: "no current offensive-scan authorization for this target",
  engagement_required: "offensive runs need an engagement and this authorization has none",
  out_of_engagement_scope: "target is outside the engagement's signed scope or window",
  engagement_profile_disallows: "the engagement doesn't allow the offensive profile",
  engagement_stopped: "the engagement for this target was stopped",
  engagement_paused: "testing of this target is paused",
  authorization_outside_engagement: "this target belongs to an engagement and the authorization wasn't signed for it",
  engagement_unreadable: "we couldn't read whether an engagement covers this target",
};

export type Refusal = Extract<OffensiveGateDecision, { allowed: false }>;

const ENGAGEMENT_REFUSALS: ReadonlySet<OffensiveRefusal> = new Set<OffensiveRefusal>([
  "out_of_engagement_scope",
  "engagement_stopped",
  "engagement_paused",
  "authorization_outside_engagement",
  "engagement_unreadable",
]);

/**
 * Did an engagement say no: stopped, or this host or time is outside it? Then the
 * job ends. Any other refusal lowers it to a passive scan. So does an engagement
 * whose agreed profile is a passive one, which agrees to exactly that.
 */
export function isEngagementRefusal(decision: Refusal): boolean {
  return ENGAGEMENT_REFUSALS.has(decision.reason);
}

function holdRefusal(hold: EngagementHold): Refusal {
  if (hold.reason === "unreadable") return { allowed: false, reason: "engagement_unreadable", engagementId: null };
  if (hold.reason === "excluded") return { allowed: false, reason: "out_of_engagement_scope", engagementId: hold.engagementId, scopeRefusal: "host_explicitly_excluded" };
  if (hold.reason === "paused") return { allowed: false, reason: "engagement_paused", engagementId: hold.engagementId };
  return { allowed: false, reason: hold.reason === "stopped" ? "engagement_stopped" : "authorization_outside_engagement", engagementId: hold.engagementId };
}

/**
 * Why an ordinary scan may not use tools that send test input on this target,
 * or null when it may. It needs no authorisation, but a stop or an exclusion binds it.
 */
export async function activeToolsRefusal(admin: SupabaseClient, owner: string, targetUrl: string): Promise<Refusal | null> {
  const host = authHostFromUrl(targetUrl);
  const hold = host ? await activeToolsHold(admin, owner, host) : null;
  return hold && holdRefusal(hold);
}

/** A plain sentence for logs and the audit record. */
export function describeRefusal(decision: Refusal): string {
  return decision.scopeRefusal ? `${REASON_TEXT[decision.reason]} (${decision.scopeRefusal})` : REASON_TEXT[decision.reason];
}

export async function evaluateOffensiveGate(
  admin: SupabaseClient,
  owner: string,
  targetUrl: string,
  now: Date = new Date(),
  options: { requireEngagement?: boolean } = {},
): Promise<OffensiveGateDecision> {
  const requireEngagement = options.requireEngagement ?? requireEngagementForOffensive();
  const [killRows, tierOk, authorization, domainVerified] = await Promise.all([
    loadKillSwitchRows(admin),
    hasTierAAccess(admin, owner).catch(() => false),
    loadCurrentOffensiveAuthorization(admin, owner, targetUrl, now),
    isDomainVerifiedByOwner(admin, owner, targetUrl).catch(() => false),
  ]);
  if (killRows === null || offensiveSuiteSwitchedOff(killRows)) {
    return { allowed: false, reason: "offensive_switched_off", engagementId: authorization?.engagementId ?? null };
  }
  if (!tierOk) return { allowed: false, reason: "not_tier_a", engagementId: authorization?.engagementId ?? null };
  if (!authorization) return withoutAuthorization(admin, owner, targetUrl);
  if (!domainVerified) return { allowed: false, reason: "domain_not_verified", engagementId: authorization.engagementId };

  const { engagementId } = authorization;
  const host = authHostFromUrl(targetUrl);
  if (!engagementId) {
    const hold = host ? await unlinkedAuthorizationHold(admin, owner, host) : null;
    if (hold) return holdRefusal(hold);
    return requireEngagement || !host ? { allowed: false, reason: "engagement_required", engagementId: null } : { allowed: true, engagementId: null };
  }

  if (!host) return { allowed: false, reason: "out_of_engagement_scope", engagementId, scopeRefusal: "host_not_in_scope" };
  const facts = await loadEngagementScopeFacts(admin, engagementId, host);
  // Linking already requires the same owner (checkAuthorizationLink); this is
  // defence in depth, so an authorisation can never borrow another account's engagement.
  if (facts.engagement && facts.engagement.owner !== owner) return { allowed: false, reason: "out_of_engagement_scope", engagementId, scopeRefusal: "engagement_not_found" };
  const scope = checkScope(host, facts, now, "active");
  if (!scope.ok && scope.reason === "engagement_paused") return { allowed: false, reason: "engagement_paused", engagementId };
  if (!scope.ok) return { allowed: false, reason: "out_of_engagement_scope", engagementId, scopeRefusal: scope.reason };
  if (facts.engagement?.scanProfile !== "offensive") return { allowed: false, reason: "engagement_profile_disallows", engagementId };
  return { allowed: true, engagementId };
}

/** Stopping an engagement withdraws its authorisations, and they run out with its window, so say when an engagement is why there is none. */
async function withoutAuthorization(admin: SupabaseClient, owner: string, targetUrl: string): Promise<OffensiveGateDecision> {
  const host = authHostFromUrl(targetUrl);
  const hold = host ? await unlinkedAuthorizationHold(admin, owner, host) : null;
  if (hold && hold.reason !== "open") return holdRefusal(hold);
  if (hold?.state === "authorised" || hold?.state === "in_window") return { allowed: false, reason: "out_of_engagement_scope", engagementId: hold.engagementId, scopeRefusal: "authorization_missing" };
  return { allowed: false, reason: "no_authorization", engagementId: null };
}

/**
 * Audits a gate decision against a scan job. A refusal is `offensive_scan.refused`
 * and, when an engagement was involved, `engagement_scope.refused` on the
 * engagement too, so its own history shows the attempt. A pass is
 * `offensive_scan.ran`, carrying the engagement id that tied it to a signed scope,
 * and whether active tools could run at all (activeTesting.ts).
 * Best-effort, like every audit call: it never decides anything.
 */
export async function auditOffensiveGate(
  admin: SupabaseClient,
  job: { id: string; owner: string; target_url: string },
  decision: OffensiveGateDecision,
  profile: string,
): Promise<void> {
  if (decision.allowed) {
    await logAuditEvent(admin, {
      actorId: job.owner,
      ownerId: job.owner,
      action: "offensive_scan.ran",
      resourceType: "scan_job",
      resourceId: job.id,
      metadata: { target_url: job.target_url, profile, engagement_id: decision.engagementId, active_testing: activeTestingEnabled() },
    });
    return;
  }
  await logAuditEvent(admin, {
    actorId: job.owner,
    ownerId: job.owner,
    action: "offensive_scan.refused",
    resourceType: "scan_job",
    resourceId: job.id,
    metadata: {
      target_url: job.target_url,
      reason: describeRefusal(decision),
      code: decision.reason,
      scope_refusal: decision.scopeRefusal ?? null,
      profile,
      engagement_id: decision.engagementId,
    },
  });
  await auditOnEngagement(admin, job, decision);
}

/** An ordinary scan that had to leave out the tools that send test input. */
export async function auditActiveToolsRefusal(admin: SupabaseClient, job: { id: string; owner: string; target_url: string }, refusal: Refusal, profile: string): Promise<void> {
  await logAuditEvent(admin, {
    actorId: job.owner,
    ownerId: job.owner,
    action: "active_scan.refused",
    resourceType: "scan_job",
    resourceId: job.id,
    metadata: { target_url: job.target_url, reason: describeRefusal(refusal), code: refusal.reason, profile, engagement_id: refusal.engagementId },
  });
  await auditOnEngagement(admin, job, refusal);
}

async function auditOnEngagement(admin: SupabaseClient, job: { id: string; owner: string; target_url: string }, decision: Refusal): Promise<void> {
  if (decision.engagementId && (isEngagementRefusal(decision) || decision.reason === "engagement_profile_disallows")) {
    await logAuditEvent(admin, {
      actorId: job.owner,
      ownerId: job.owner,
      action: "engagement_scope.refused",
      resourceType: "engagement",
      resourceId: decision.engagementId,
      metadata: { host: authHostFromUrl(job.target_url), reason: decision.scopeRefusal ?? decision.reason, scan_job_id: job.id },
    });
  }
}
