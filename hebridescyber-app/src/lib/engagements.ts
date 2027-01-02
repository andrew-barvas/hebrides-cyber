// Engagement records (migration 070): the reads and writes behind /api/engagements*
// (docs/EXPLOITABILITY-ENGINE.md §7). Database only: nothing here sends traffic,
// starts a scan or enqueues a job. Which moves are allowed is decided by the pure
// checkTransition; this file gathers its facts and writes the result.
//
// Engagements are created and scoped by an admin, never self-serve. The owner's
// own part is linking their authorisation (checkAuthorizationLink) and stopping
// the engagement (abortEngagement).
import type { NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { respondInternalError } from "./apiError";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { consentCovers, consentTerms, consentWording, type ConsentTerms } from "./engagementConsent";
import type { TransitionFacts } from "./exploitability/scope/engagementState";
import { normaliseScopeHost } from "./exploitability/scope/scopeGuard";
import type { EngagementState } from "./exploitability/types";
import { isAuthorizationCurrent } from "./offensiveAuthorization";
import { isDomainVerifiedByOwner } from "./ownership";
import { readAllRows } from "./pagedRead";

export const ENGAGEMENT_COLUMNS =
  "id, owner, reference, state, scan_profile, window_start, window_end, contract_signed_at, contract_signed_by_name, contract_signed_by_role, created_at, closed_at, aborted_at, abort_reason, " +
  "customer_name, contract_document_ref, roe_document_ref, roe_document_sha256, roe_signed_at, roe_signed_by_name, roe_signed_by_role, expires_at, max_requests_per_second, " +
  "customer_paused_at, customer_pause_reason, team_paused_at, team_pause_reason";

export type EngagementRow = {
  id: string;
  owner: string;
  reference: string;
  state: EngagementState;
  scan_profile: "safe" | "exposure" | "offensive";
  window_start: string | null;
  window_end: string | null;
  contract_signed_at: string | null;
  contract_signed_by_name: string | null;
  contract_signed_by_role: string | null;
  created_at: string;
  closed_at: string | null;
  aborted_at: string | null;
  abort_reason: string | null;
  /** Migration 105: the rest of the record an authorised test needs. */
  customer_name: string | null;
  contract_document_ref: string | null;
  roe_document_ref: string | null;
  roe_document_sha256: string | null;
  roe_signed_at: string | null;
  roe_signed_by_name: string | null;
  roe_signed_by_role: string | null;
  expires_at: string | null;
  /** Migration 199. While either date is set, nothing may be tested (engagementPause.ts). */
  customer_paused_at: string | null;
  customer_pause_reason: string | null;
  team_paused_at: string | null;
  team_pause_reason: string | null;
  /** The most requests a second to each system (migration 194). Null: none agreed. */
  max_requests_per_second?: number | null;
};

export const CONTACT_KINDS = ["authoriser", "technical", "emergency"] as const;
export type ContactKind = (typeof CONTACT_KINDS)[number];
export type EngagementContact = { id: string; kind: ContactKind; name: string; role: string | null; email: string | null; phone: string | null };
export type TestingWindow = { id: string; starts_at: string; ends_at: string };

type DbError = { code?: string; message?: string };
/** `conflict`: it moved on, or its details changed, before the write. */
export type EngagementFailure = { status: "not_found" | "unavailable" | "conflict" } | { status: "error"; error: DbError };
export type EngagementResult<T> = { status: "ok"; data: T } | EngagementFailure;

export const failure = (error: DbError): EngagementFailure => (isMissingSchemaError(error) ? { status: "unavailable" } : { status: "error", error });

/** Answers for a load or write that didn't succeed. */
export function sendEngagementFailure(res: NextApiResponse, route: string, failed: EngagementFailure): void {
  if (failed.status === "error") respondInternalError(res, route, failed.error, { publicMessage: "Could not complete the engagement request" });
  else if (failed.status === "unavailable") res.status(503).json({ error: "Engagements aren't available yet." });
  else if (failed.status === "conflict") res.status(409).json({ error: "The engagement changed while this request was running. Reload and try again." });
  else res.status(404).json({ error: "Engagement not found." });
}

export async function loadEngagement(admin: SupabaseClient, id: string): Promise<EngagementResult<EngagementRow>> {
  const { data, error } = await admin.from("engagements").select(ENGAGEMENT_COLUMNS).eq("id", id).maybeSingle();
  if (error) return failure(error);
  if (!data) return { status: "not_found" };
  return { status: "ok", data: data as unknown as EngagementRow };
}

export async function accountExists(admin: SupabaseClient, id: string): Promise<EngagementResult<boolean>> {
  const { data, error } = await admin.from("users").select("id").eq("id", id).maybeSingle();
  if (error) return failure(error);
  return { status: "ok", data: Boolean(data) };
}

/**
 * Writes `changes` only if the engagement is still in the state the decision was
 * made from. A null result means someone else moved it first, so the caller
 * refuses rather than overwriting. With `version`, the same goes if its details,
 * scope, contacts or testing windows have changed since that version was read.
 */
export async function updateEngagement(admin: SupabaseClient, id: string, fromState: EngagementState, changes: Record<string, unknown>, version?: number): Promise<EngagementResult<EngagementRow | null>> {
  let q = admin.from("engagements").update(changes).eq("id", id).eq("state", fromState);
  if (version !== undefined) q = q.eq("details_version", version);
  const { data, error } = await q.select(ENGAGEMENT_COLUMNS).maybeSingle();
  if (error) return failure(error);
  return { status: "ok", data: (data ?? null) as unknown as EngagementRow | null };
}

type EditFunction = "change_engagement_scope" | "replace_engagement_contacts" | "replace_engagement_windows";

/**
 * Calls one of migration 176's edit functions. Each locks the engagement, checks
 * it can still change, writes everything, and records who changed it, in one
 * transaction, so an edit can't land on top of an approval or be half done.
 */
async function edit<T>(admin: SupabaseClient, fn: EditFunction, engagementId: string, actorId: string, args: Record<string, unknown>): Promise<EngagementResult<T>> {
  const { data, error } = await admin.rpc(fn, { p_engagement_id: engagementId, p_by: actorId, ...args });
  if (error) return rpcFailure(error);
  const outcome = (data as { outcome?: string } | null)?.outcome;
  if (outcome === "ok") return { status: "ok", data: data as T };
  if (outcome === "conflict" || outcome === "not_found") return { status: outcome };
  return { status: "error", error: { message: `${fn} gave no result` } };
}

/** A missing function means the migration hasn't been run. */
export const rpcFailure = (error: DbError): EngagementFailure => (error.code === "PGRST202" || error.code === "42883" ? { status: "unavailable" } : failure(error));

type ScopeRow = { host: string; included: boolean };
type LinkedAuthorization = { target_host: string; authorized_at: string; expires_at: string | null; revoked_at: string | null; agreed?: unknown };

/** The active scope list, included and excluded. */
export async function loadScope(admin: SupabaseClient, engagementId: string): Promise<EngagementResult<ScopeRow[]>> {
  const { data, error } = await admin.from("engagement_scope_hosts").select("host, included").eq("engagement_id", engagementId).is("removed_at", null).order("host", { ascending: true });
  return error ? failure(error) : { status: "ok", data: (data ?? []) as ScopeRow[] };
}

const excludedIn = (scope: readonly ScopeRow[]): string[] => scope.filter((s) => !s.included).map((s) => s.host);

/** The newest of a host's current authorisations: the one that counts. */
function currentFor(host: string, rows: readonly LinkedAuthorization[], now: Date): LinkedAuthorization | undefined {
  return rows.filter((a) => a.target_host === host && isAuthorizationCurrent(a, now)).sort((a, b) => b.authorized_at.localeCompare(a.authorized_at))[0];
}

/**
 * The facts for a move to `authorised`, fresh from the database. `engagement` has
 * the window being authorised. A failed read is a failure, never empty facts.
 */
export async function loadIncludedHostFacts(
  admin: SupabaseClient,
  engagement: Pick<EngagementRow, "id" | "owner" | "window_start" | "window_end" | "max_requests_per_second">,
  now: Date,
): Promise<EngagementResult<TransitionFacts["includedHosts"]>> {
  const scope = await loadScope(admin, engagement.id);
  if (scope.status !== "ok") return scope;
  const windows = await loadTestingWindows(admin, engagement.id);
  if (windows.status !== "ok") return windows;
  const terms = consentTerms(engagement, windows.data, excludedIn(scope.data));

  const auths = await admin.from("offensive_scan_authorizations").select("target_host, authorized_at, revoked_at, expires_at, agreed").eq("owner", engagement.owner).eq("engagement_id", engagement.id).is("revoked_at", null);
  if (auths.error) return failure(auths.error);
  const authRows = (auths.data ?? []) as LinkedAuthorization[];

  const hosts: TransitionFacts["includedHosts"][number][] = [];
  for (const { host, included } of scope.data) {
    if (!included) continue;
    const current = currentFor(host, authRows, now);
    hosts.push({
      host,
      domainVerified: await isDomainVerifiedByOwner(admin, engagement.owner, `https://${host}/`),
      authorizationLinkedAndCurrent: current !== undefined,
      authorizationExpiresAt: latestExpiry(authRows.filter((a) => a.target_host === host && isAuthorizationCurrent(a, now))),
      consentCoversTerms: consentCovers(current?.agreed, terms),
    });
  }
  return { status: "ok", data: hosts };
}

/** The latest expiry among current rows; null when one of them never expires or there are none. */
function latestExpiry(rows: readonly { expires_at: string | null }[]): string | null {
  if (rows.length === 0 || rows.some((r) => !r.expires_at)) return null;
  return rows.map((r) => r.expires_at as string).sort().at(-1) ?? null;
}

export type ScopeAdd = { host: string; included: boolean; trustGroup?: string };
export type ScopeHostRefusal = { host: string; reason: "invalid_host" | "domain_not_verified" | "not_listed" };
export type ScopeChanges = {
  added: { host: string; included: boolean }[];
  removed: string[];
  refused: ScopeHostRefusal[];
};

/**
 * Applies a scope edit, removals first so a host can be swapped in one request.
 * A refused host doesn't stop the rest, and the rest are saved together or not at
 * all. An included host needs a verified domain, while an exclusion doesn't, since
 * it only ever narrows.
 */
export async function applyScopeChanges(
  admin: SupabaseClient,
  engagement: Pick<EngagementRow, "id" | "owner">,
  actorId: string,
  changes: { add: readonly ScopeAdd[]; remove: readonly string[] },
): Promise<EngagementResult<ScopeChanges>> {
  const refused: ScopeHostRefusal[] = [];
  const remove = new Set<string>();
  const add: { host: string; included: boolean; trust_group: string | null; asset_id: string | null }[] = [];

  for (const raw of changes.remove) {
    const host = normaliseScopeHost(raw);
    if (host) remove.add(host);
    else refused.push({ host: raw, reason: "invalid_host" });
  }
  for (const entry of changes.add) {
    const host = normaliseScopeHost(entry.host);
    if (!host) {
      refused.push({ host: entry.host, reason: "invalid_host" });
      continue;
    }
    if (entry.included && !(await isDomainVerifiedByOwner(admin, engagement.owner, `https://${host}/`))) {
      refused.push({ host, reason: "domain_not_verified" });
      continue;
    }
    // Which register asset this is, for reference. The host stored beside it is the copy that gets signed.
    const { data: asset, error } = await admin.from("assets").select("id").eq("owner", engagement.owner).eq("kind", "web_host").eq("asset_key", host).maybeSingle();
    if (error) return failure(error);
    add.push({ host, included: entry.included, trust_group: entry.trustGroup ?? null, asset_id: (asset as { id: string } | null)?.id ?? null });
  }

  let removed: string[] = [];
  if (remove.size > 0 || add.length > 0) {
    const saved = await edit<{ removed: string[] }>(admin, "change_engagement_scope", engagement.id, actorId, { p_remove: [...remove], p_add: add });
    if (saved.status !== "ok") return saved;
    removed = saved.data.removed;
    for (const host of remove) if (!removed.includes(host)) refused.push({ host, reason: "not_listed" });
  }

  const audit = (action: string, metadata: Record<string, unknown>) =>
    logAuditEvent(admin, { actorId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  for (const host of removed) await audit("engagement_scope.host_removed", { host });
  for (const refusal of refused) await audit("engagement_scope.refused", refusal);
  for (const { host, included } of add) await audit("engagement_scope.host_added", { host, included });
  return { status: "ok", data: { added: add.map(({ host, included }) => ({ host, included })), removed, refused } };
}

export type AuthorizationLinkRefusal = "state_disallows" | "host_not_in_scope" | "window_not_set" | "terms_changed";

/** What the customer is told. */
export const AUTHORIZATION_LINK_REFUSED: Readonly<Record<AuthorizationLinkRefusal, string>> = {
  state_disallows: "This engagement can't take new authorisations in its current state.",
  host_not_in_scope: "That host isn't on this engagement's scope.",
  window_not_set: "The testing window hasn't been set yet, so there is nothing to authorise. We'll set it with you first.",
  terms_changed: "The terms of this test have changed since the page loaded. Reload the page, read them again and then authorise.",
};

/**
 * May the owner sign an authorisation for this host against this engagement?
 * Only the owner's own engagement, only before it is authorised, only for a host
 * on its included list, and only when `shown`, the wording they ticked, is the
 * wording for the terms as they are now. This also stops a new authorisation being
 * tied to an engagement that has already been stopped or finished. `scope` and
 * `agreed` are what to record.
 */
export async function checkAuthorizationLink(
  admin: SupabaseClient,
  owner: string,
  engagementId: string,
  host: string,
  shown: string | undefined,
): Promise<EngagementResult<{ ok: true; engagementExpiresAt: string | null; scope: string; agreed: ConsentTerms } | { ok: false; reason: AuthorizationLinkRefusal }>> {
  const refused = (reason: AuthorizationLinkRefusal) => ({ status: "ok" as const, data: { ok: false as const, reason } });
  const loaded = await loadEngagement(admin, engagementId);
  if (loaded.status !== "ok") return loaded;
  if (loaded.data.owner !== owner) return { status: "not_found" };
  if (!isEditableState(loaded.data.state)) return refused("state_disallows");

  const scope = await loadScope(admin, engagementId);
  if (scope.status !== "ok") return scope;
  if (!scope.data.some((s) => s.host === host && s.included)) return refused("host_not_in_scope");
  const windows = await loadTestingWindows(admin, engagementId);
  if (windows.status !== "ok") return windows;
  const agreed = consentTerms(loaded.data, windows.data, excludedIn(scope.data));
  if (!agreed) return refused("window_not_set");
  const wording = consentWording(host, loaded.data.reference, agreed);
  if (shown !== wording) return refused("terms_changed");
  return { status: "ok", data: { ok: true, engagementExpiresAt: loaded.data.expires_at, scope: wording, agreed } };
}

/**
 * The expiry for an authorisation signed against an engagement: never later than
 * the engagement's own expiry, and the engagement's expiry when the owner gave
 * none, so a linked authorisation can't outlive the engagement it was signed for.
 */
export function linkedAuthorizationExpiry(requested: string | null | undefined, engagementExpiresAt: string | null): string | null {
  if (!engagementExpiresAt) return requested ?? null;
  if (!requested) return engagementExpiresAt;
  return Date.parse(requested) < Date.parse(engagementExpiresAt) ? requested : engagementExpiresAt;
}

export type AbortOutcome = { outcome: "aborted" | "already_aborted"; from: EngagementState; revokedHosts: string[]; simulationsWithdrawn: number } | { outcome: "closed" } | { outcome: "not_found" };

/** Calls abort_engagement() (migration 104), which does the whole stop in one transaction. */
export async function abortEngagement(admin: SupabaseClient, id: string, reason: string | null): Promise<EngagementResult<AbortOutcome>> {
  const { data, error } = await admin.rpc("abort_engagement", { p_engagement_id: id, p_reason: reason });
  if (error) return rpcFailure(error);
  const row = data as { outcome: AbortOutcome["outcome"]; from?: EngagementState; revoked_hosts?: string[]; simulations_withdrawn?: number };
  if (row.outcome === "closed") return { status: "ok", data: { outcome: "closed" } };
  if (row.outcome === "not_found") return { status: "ok", data: { outcome: "not_found" } };
  return { status: "ok", data: { outcome: row.outcome, from: row.from as EngagementState, revokedHosts: row.revoked_hosts ?? [], simulationsWithdrawn: row.simulations_withdrawn ?? 0 } };
}

export type TakeOutOutcome =
  | { outcome: "taken_out"; authorisationsRevoked: number; simulationsWithdrawn: number; signInsErased: number }
  | { outcome: "already_out"; authorisationsRevoked: number; simulationsWithdrawn: number; signInsErased: number }
  | { outcome: "not_running"; state: EngagementState }
  | { outcome: "not_listed" }
  | { outcome: "not_found" };

/** Calls take_system_out() (migration 174), which rules one system out of a running test in one transaction. */
export async function takeSystemOut(admin: SupabaseClient, id: string, host: string, reason: string | null, by: string): Promise<EngagementResult<TakeOutOutcome>> {
  const { data, error } = await admin.rpc("take_system_out", { p_engagement_id: id, p_host: host, p_reason: reason, p_by: by });
  if (error) return error.code === "PGRST202" || error.code === "42883" ? { status: "unavailable" } : failure(error);
  const row = data as { outcome: TakeOutOutcome["outcome"]; state?: EngagementState; authorisations_revoked?: number; simulations_withdrawn?: number; sign_ins_erased?: number };
  if (row.outcome === "not_running") return { status: "ok", data: { outcome: row.outcome, state: row.state as EngagementState } };
  if (row.outcome === "not_listed" || row.outcome === "not_found") return { status: "ok", data: { outcome: row.outcome } };
  return { status: "ok", data: { outcome: row.outcome, authorisationsRevoked: row.authorisations_revoked ?? 0, simulationsWithdrawn: row.simulations_withdrawn ?? 0, signInsErased: row.sign_ins_erased ?? 0 } };
}

export type SpeedLimitOutcome = { outcome: "set" | "same" | "not_lower"; was: number | null } | { outcome: "over" | "not_found" };

/** Calls set_engagement_speed_limit() (migration 194), which decides who may move it which way. */
export async function setSpeedLimit(admin: SupabaseClient, id: string, by: string, perSecond: number | null): Promise<EngagementResult<SpeedLimitOutcome>> {
  const { data, error } = await admin.rpc("set_engagement_speed_limit", { p_engagement_id: id, p_by: by, p_per_second: perSecond });
  if (error) return rpcFailure(error);
  return { status: "ok", data: data as SpeedLimitOutcome };
}

/** The details still editable before an engagement is authorised. After that, what was checked stays on record. */
export function isEditableState(state: EngagementState): boolean {
  return state === "booked" || state === "scoped";
}

export async function loadContacts(admin: SupabaseClient, engagementId: string): Promise<EngagementResult<EngagementContact[]>> {
  const { data, error } = await admin.from("engagement_contacts").select("id, kind, name, role, email, phone").eq("engagement_id", engagementId).is("removed_at", null).order("added_at", { ascending: true });
  if (error) return failure(error);
  return { status: "ok", data: (data ?? []) as EngagementContact[] };
}

export async function loadTestingWindows(admin: SupabaseClient, engagementId: string): Promise<EngagementResult<TestingWindow[]>> {
  const { data, error } = await admin.from("engagement_testing_windows").select("id, starts_at, ends_at").eq("engagement_id", engagementId).is("removed_at", null).order("starts_at", { ascending: true });
  if (error) return failure(error);
  return { status: "ok", data: (data ?? []) as TestingWindow[] };
}

export type ContactInput = { kind: ContactKind; name: string; role?: string; email?: string; phone?: string };

/** Replaces the whole list. The old rows stay, marked removed. */
export async function replaceContacts(admin: SupabaseClient, engagement: Pick<EngagementRow, "id">, actorId: string, contacts: readonly ContactInput[]): Promise<EngagementResult<EngagementContact[]>> {
  const p_contacts = contacts.map((c) => ({ kind: c.kind, name: c.name, role: c.role ?? null, email: c.email ?? null, phone: c.phone ?? null }));
  const saved = await edit<{ rows: EngagementContact[] }>(admin, "replace_engagement_contacts", engagement.id, actorId, { p_contacts });
  return saved.status === "ok" ? { status: "ok", data: saved.data.rows } : saved;
}

/** As above. Also a conflict when a slot no longer fits the overall window. */
export async function replaceTestingWindows(admin: SupabaseClient, engagement: Pick<EngagementRow, "id">, actorId: string, windows: readonly { startsAt: string; endsAt: string }[]): Promise<EngagementResult<TestingWindow[]>> {
  const p_windows = windows.map((w) => ({ starts_at: w.startsAt, ends_at: w.endsAt }));
  const saved = await edit<{ rows: TestingWindow[] }>(admin, "replace_engagement_windows", engagement.id, actorId, { p_windows });
  return saved.status === "ok" ? { status: "ok", data: saved.data.rows } : saved;
}

/**
 * Starts a repeat with the last test's systems and contacts. Every system's
 * domain has to be proved again now, as for any engagement. `notAdded` null: the
 * list couldn't be copied.
 */
export async function copyFromPrevious(admin: SupabaseClient, engagement: Pick<EngagementRow, "id" | "owner">, previousId: string, actorId: string): Promise<{ notAdded: string[] | null; contactsCopied: boolean }> {
  const scope = await admin.from("engagement_scope_hosts").select("host, included, trust_group").eq("engagement_id", previousId).is("removed_at", null);
  const hosts = (scope.data ?? []) as Array<{ host: string; included: boolean; trust_group: string | null }>;
  let notAdded: string[] | null = null;
  if (!scope.error) {
    const applied = await applyScopeChanges(admin, engagement, actorId, { add: hosts.map((h) => ({ host: h.host, included: h.included, ...(h.trust_group ? { trustGroup: h.trust_group } : {}) })), remove: [] });
    if (applied.status === "ok") notAdded = applied.data.refused.map((r) => r.host);
  }
  const contacts = await loadContacts(admin, previousId);
  if (contacts.status !== "ok") return { notAdded, contactsCopied: false };
  if (contacts.data.length === 0) return { notAdded, contactsCopied: true };
  const saved = await replaceContacts(admin, engagement, actorId, contacts.data.map((c) => ({ kind: c.kind, name: c.name, role: c.role ?? undefined, email: c.email ?? undefined, phone: c.phone ?? undefined })));
  return { notAdded, contactsCopied: saved.status === "ok" };
}

export type WindowProblem = "window_not_set" | "outside_engagement_window" | "end_before_start";

/** Every testing window must sit inside the engagement's overall window. Null when they all do. */
export function checkTestingWindows(engagement: Pick<EngagementRow, "window_start" | "window_end">, windows: readonly { startsAt: string; endsAt: string }[]): { problem: WindowProblem; index?: number } | null {
  if (windows.length === 0) return null;
  const outerStart = engagement.window_start ? Date.parse(engagement.window_start) : NaN;
  const outerEnd = engagement.window_end ? Date.parse(engagement.window_end) : NaN;
  if (Number.isNaN(outerStart) || Number.isNaN(outerEnd)) return { problem: "window_not_set" };
  for (const [index, w] of windows.entries()) {
    const start = Date.parse(w.startsAt);
    const end = Date.parse(w.endsAt);
    if (!(end > start)) return { problem: "end_before_start", index };
    if (start < outerStart || end > outerEnd) return { problem: "outside_engagement_window", index };
  }
  return null;
}

export type EngagementSummary = Pick<EngagementRow, "id" | "reference" | "customer_name" | "state" | "window_start" | "window_end" | "expires_at" | "created_at" | "aborted_at" | "closed_at">;

/** The owner's engagements, newest first. Only the fields a list needs. */
export async function listOwnerEngagements(admin: SupabaseClient, owner: string): Promise<EngagementResult<EngagementSummary[]>> {
  const { data, error } = await admin
    .from("engagements")
    .select("id, reference, customer_name, state, window_start, window_end, expires_at, created_at, aborted_at, closed_at")
    .eq("owner", owner)
    .order("created_at", { ascending: false })
    .limit(100);
  if (error) return failure(error);
  return { status: "ok", data: (data ?? []) as EngagementSummary[] };
}

export type AdminEngagementSummary = EngagementSummary & Pick<EngagementRow, "owner" | "scan_profile">;

export const ADMIN_LIST_LIMIT = 200;

/**
 * Every account's engagements for the admin console, newest first, or one account's
 * when `owner` is given. At most ADMIN_LIST_LIMIT; `truncated` says older ones were
 * left out (one extra row is read to tell), so the console never implies a list is whole.
 */
export async function listAllEngagements(admin: SupabaseClient, owner: string | null): Promise<EngagementResult<{ engagements: AdminEngagementSummary[]; truncated: boolean }>> {
  let query = admin.from("engagements").select("id, owner, reference, customer_name, state, scan_profile, window_start, window_end, expires_at, created_at, aborted_at, closed_at");
  if (owner) query = query.eq("owner", owner);
  const { data, error } = await query.order("created_at", { ascending: false }).limit(ADMIN_LIST_LIMIT + 1);
  if (error) return failure(error);
  const rows = (data ?? []) as AdminEngagementSummary[];
  return { status: "ok", data: { engagements: rows.slice(0, ADMIN_LIST_LIMIT), truncated: rows.length > ADMIN_LIST_LIMIT } };
}

export type ScopeHostView = {
  host: string;
  included: boolean;
  /** The owner's monitored target URLs for this host: an authorisation is signed against one of them. */
  targetUrls: string[];
  /** The current authorisation signed for this engagement, if any. `coversTerms`: it allows everything the engagement does now. */
  authorization: { authorized_at: string; expires_at: string | null; coversTerms: boolean } | null;
  /** What the owner agrees to by authorising an included host, sent back when they do. Null for an excluded one, or with no window yet. */
  consentWording: string | null;
  /** Set when it was tested until then, and taken out part-way (migration 174). */
  takenOut: { at: string; reason: string | null } | null;
};

export type EngagementView = {
  engagement: EngagementRow;
  scope: ScopeHostView[];
  contacts: EngagementContact[];
  testingWindows: TestingWindow[];
};

/**
 * Everything the engagement status page shows, in one read. Any failed read is a
 * failure: a status page that silently drops the authorisations would tell the
 * customer nothing is authorised when something is.
 */
export async function loadEngagementView(admin: SupabaseClient, engagement: EngagementRow, now: Date = new Date()): Promise<EngagementResult<EngagementView>> {
  const scope = await admin.from("engagement_scope_hosts").select("host, included, taken_out_at, taken_out_reason").eq("engagement_id", engagement.id).is("removed_at", null).order("host", { ascending: true });
  if (scope.error) return failure(scope.error);
  const scopeRows = (scope.data ?? []) as (ScopeRow & { taken_out_at?: string | null; taken_out_reason?: string | null })[];
  const linked = (columns: string) => admin.from("offensive_scan_authorizations").select(columns).eq("owner", engagement.owner).eq("engagement_id", engagement.id).is("revoked_at", null);
  let auths = await linked("target_host, authorized_at, expires_at, revoked_at, agreed");
  // Before migration 176 this page, with its stop button, must still open.
  if (auths.error && isMissingSchemaError(auths.error)) auths = await linked("target_host, authorized_at, expires_at, revoked_at");
  if (auths.error) return failure(auths.error);
  const targets = await readAllRows<{ id: string; target_url: string }>(() => admin.from("monitored_targets").select("id, target_url").eq("owner", engagement.owner));
  if (!targets.ok) return failure(targets.error);
  const contacts = await loadContacts(admin, engagement.id);
  if (contacts.status !== "ok") return contacts;
  const windows = await loadTestingWindows(admin, engagement.id);
  if (windows.status !== "ok") return windows;

  const authRows = (auths.data ?? []) as unknown as LinkedAuthorization[];
  const terms = consentTerms(engagement, windows.data, excludedIn(scopeRows));
  const targetUrls = targets.rows.map((t) => t.target_url);
  const hostOf = (url: string) => normaliseScopeHost(safeHostname(url) ?? "");
  const view: ScopeHostView[] = scopeRows.map(({ host, included, taken_out_at, taken_out_reason }) => {
    const current = currentFor(host, authRows, now);
    return {
      host,
      included,
      targetUrls: included ? targetUrls.filter((u) => hostOf(u) === host) : [],
      authorization: current ? { authorized_at: current.authorized_at, expires_at: current.expires_at, coversTerms: consentCovers(current.agreed, terms) } : null,
      consentWording: included && terms ? consentWording(host, engagement.reference, terms) : null,
      takenOut: taken_out_at ? { at: taken_out_at, reason: taken_out_reason ?? null } : null,
    };
  });
  return { status: "ok", data: { engagement, scope: view, contacts: contacts.data, testingWindows: windows.data } };
}

function safeHostname(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}
