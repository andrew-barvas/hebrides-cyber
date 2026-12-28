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
import type { TransitionFacts } from "./exploitability/scope/engagementState";
import { normaliseScopeHost } from "./exploitability/scope/scopeGuard";
import type { EngagementState } from "./exploitability/types";
import { isAuthorizationCurrent } from "./offensiveAuthorization";
import { isDomainVerifiedByOwner } from "./ownership";
import { readAllRows } from "./pagedRead";

export const ENGAGEMENT_COLUMNS =
  "id, owner, reference, state, scan_profile, window_start, window_end, contract_signed_at, contract_signed_by_name, contract_signed_by_role, created_at, closed_at, aborted_at, abort_reason, " +
  "customer_name, contract_document_ref, roe_document_ref, roe_document_sha256, roe_signed_at, roe_signed_by_name, roe_signed_by_role, expires_at";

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
};

export const CONTACT_KINDS = ["authoriser", "technical", "emergency"] as const;
export type ContactKind = (typeof CONTACT_KINDS)[number];
export type EngagementContact = { id: string; kind: ContactKind; name: string; role: string | null; email: string | null; phone: string | null };
export type TestingWindow = { id: string; starts_at: string; ends_at: string };

type DbError = { code?: string; message?: string };
export type EngagementFailure = { status: "not_found" | "unavailable" } | { status: "error"; error: DbError };
export type EngagementResult<T> = { status: "ok"; data: T } | EngagementFailure;

export const failure = (error: DbError): EngagementFailure => (isMissingSchemaError(error) ? { status: "unavailable" } : { status: "error", error });

/** Answers for a load or write that didn't succeed. */
export function sendEngagementFailure(res: NextApiResponse, route: string, failed: EngagementFailure): void {
  if (failed.status === "error") respondInternalError(res, route, failed.error, { publicMessage: "Could not complete the engagement request" });
  else if (failed.status === "unavailable") res.status(503).json({ error: "Engagements aren't available yet." });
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
 * refuses rather than overwriting. With `changedBy`, the same goes if anyone else
 * has changed its details since.
 */
export async function updateEngagement(admin: SupabaseClient, id: string, fromState: EngagementState, changes: Record<string, unknown>, changedBy?: string | null): Promise<EngagementResult<EngagementRow | null>> {
  let q = admin.from("engagements").update(changes).eq("id", id).eq("state", fromState);
  if (changedBy !== undefined) q = changedBy === null ? q.is("details_changed_by", null) : q.eq("details_changed_by", changedBy);
  const { data, error } = await q.select(ENGAGEMENT_COLUMNS).maybeSingle();
  if (error) return failure(error);
  return { status: "ok", data: (data ?? null) as unknown as EngagementRow | null };
}

/**
 * Records who is about to change the scope, contacts or testing windows, before
 * they do, so a change is never without a name when a second person has to
 * approve it. False when the engagement has moved past where those can change.
 */
export async function markDetailsChanged(admin: SupabaseClient, engagement: Pick<EngagementRow, "id" | "state">, adminId: string): Promise<EngagementResult<boolean>> {
  const updated = await updateEngagement(admin, engagement.id, engagement.state, { details_changed_by: adminId });
  return updated.status === "ok" ? { status: "ok", data: updated.data !== null } : updated;
}

/** The facts for a move to `authorised`, fresh from the database. A failed read is a failure, never empty facts. */
export async function loadIncludedHostFacts(admin: SupabaseClient, engagement: Pick<EngagementRow, "id" | "owner">, now: Date): Promise<EngagementResult<TransitionFacts["includedHosts"]>> {
  const scope = await admin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagement.id).eq("included", true).is("removed_at", null);
  if (scope.error) return failure(scope.error);

  const auths = await admin.from("offensive_scan_authorizations").select("target_host, revoked_at, expires_at").eq("owner", engagement.owner).eq("engagement_id", engagement.id).is("revoked_at", null);
  if (auths.error) return failure(auths.error);
  const authRows = (auths.data ?? []) as { target_host: string; revoked_at: string | null; expires_at: string | null }[];

  const hosts: TransitionFacts["includedHosts"][number][] = [];
  for (const { host } of (scope.data ?? []) as { host: string }[]) {
    hosts.push({
      host,
      domainVerified: await isDomainVerifiedByOwner(admin, engagement.owner, `https://${host}/`),
      authorizationLinkedAndCurrent: authRows.some((a) => a.target_host === host && isAuthorizationCurrent(a, now)),
      authorizationExpiresAt: latestExpiry(authRows.filter((a) => a.target_host === host && isAuthorizationCurrent(a, now))),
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
 * Each host stands alone: a refused one doesn't stop the rest. An included host
 * needs a verified domain, while an exclusion doesn't, since it only ever narrows.
 * Every change is audited as it happens, so a failure partway leaves a true record.
 */
export async function applyScopeChanges(
  admin: SupabaseClient,
  engagement: Pick<EngagementRow, "id" | "owner">,
  actorId: string,
  changes: { add: readonly ScopeAdd[]; remove: readonly string[] },
): Promise<EngagementResult<ScopeChanges>> {
  const result: ScopeChanges = { added: [], removed: [], refused: [] };
  const audit = (action: string, metadata: Record<string, unknown>) =>
    logAuditEvent(admin, { actorId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  const refuse = async (host: string, reason: ScopeHostRefusal["reason"]) => {
    result.refused.push({ host, reason });
    await audit("engagement_scope.refused", { host, reason });
  };
  const softRemove = (host: string) =>
    admin.from("engagement_scope_hosts").update({ removed_at: new Date().toISOString() }).eq("engagement_id", engagement.id).eq("host", host).is("removed_at", null).select("host");

  for (const raw of changes.remove) {
    const host = normaliseScopeHost(raw);
    if (!host) {
      await refuse(raw, "invalid_host");
      continue;
    }
    const { data, error } = await softRemove(host);
    if (error) return failure(error);
    if (!data?.length) {
      await refuse(host, "not_listed");
      continue;
    }
    result.removed.push(host);
    await audit("engagement_scope.host_removed", { host });
  }

  for (const entry of changes.add) {
    const host = normaliseScopeHost(entry.host);
    if (!host) {
      await refuse(entry.host, "invalid_host");
      continue;
    }
    if (entry.included && !(await isDomainVerifiedByOwner(admin, engagement.owner, `https://${host}/`))) {
      await refuse(host, "domain_not_verified");
      continue;
    }
    // Which register asset this is, for reference. The host stored beside it is the copy that gets signed.
    // Read before the old row goes, so a failed read leaves the scope as it was.
    const { data: asset, error: assetError } = await admin.from("assets").select("id").eq("owner", engagement.owner).eq("kind", "web_host").eq("asset_key", host).maybeSingle();
    if (assetError) return failure(assetError);
    // One active row per host: changing a host's in/out flag replaces its row, so the history stays.
    const { error: replaceError } = await softRemove(host);
    if (replaceError) return failure(replaceError);
    const { error } = await admin.from("engagement_scope_hosts").insert({
      engagement_id: engagement.id,
      owner: engagement.owner,
      host,
      included: entry.included,
      trust_group: entry.trustGroup ?? null,
      added_by: actorId,
      asset_id: (asset as { id: string } | null)?.id ?? null,
    });
    if (error) return failure(error);
    result.added.push({ host, included: entry.included });
    await audit("engagement_scope.host_added", { host, included: entry.included });
  }
  return { status: "ok", data: result };
}

export type AuthorizationLinkRefusal = "state_disallows" | "host_not_in_scope";

/**
 * May the owner sign an authorisation for this host against this engagement?
 * Only the owner's own engagement, only before it is authorised, and only for a
 * host on its included list. This is what stops a new authorisation being tied
 * to an engagement that has already been stopped or finished.
 */
export async function checkAuthorizationLink(
  admin: SupabaseClient,
  owner: string,
  engagementId: string,
  host: string,
): Promise<EngagementResult<{ ok: true; engagementExpiresAt: string | null } | { ok: false; reason: AuthorizationLinkRefusal }>> {
  const loaded = await loadEngagement(admin, engagementId);
  if (loaded.status !== "ok") return loaded;
  if (loaded.data.owner !== owner) return { status: "not_found" };
  if (loaded.data.state !== "booked" && loaded.data.state !== "scoped") return { status: "ok", data: { ok: false, reason: "state_disallows" } };

  const { data, error } = await admin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagementId).eq("host", host).eq("included", true).is("removed_at", null).maybeSingle();
  if (error) return failure(error);
  return { status: "ok", data: data ? { ok: true, engagementExpiresAt: loaded.data.expires_at } : { ok: false, reason: "host_not_in_scope" } };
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
  if (error) return error.code === "PGRST202" || error.code === "42883" ? { status: "unavailable" } : failure(error);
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

/** Calls take_system_out() (migration 176), which rules one system out of a running test in one transaction. */
export async function takeSystemOut(admin: SupabaseClient, id: string, host: string, reason: string | null, by: string): Promise<EngagementResult<TakeOutOutcome>> {
  const { data, error } = await admin.rpc("take_system_out", { p_engagement_id: id, p_host: host, p_reason: reason, p_by: by });
  if (error) return error.code === "PGRST202" || error.code === "42883" ? { status: "unavailable" } : failure(error);
  const row = data as { outcome: TakeOutOutcome["outcome"]; state?: EngagementState; authorisations_revoked?: number; simulations_withdrawn?: number; sign_ins_erased?: number };
  if (row.outcome === "not_running") return { status: "ok", data: { outcome: row.outcome, state: row.state as EngagementState } };
  if (row.outcome === "not_listed" || row.outcome === "not_found") return { status: "ok", data: { outcome: row.outcome } };
  return { status: "ok", data: { outcome: row.outcome, authorisationsRevoked: row.authorisations_revoked ?? 0, simulationsWithdrawn: row.simulations_withdrawn ?? 0, signInsErased: row.sign_ins_erased ?? 0 } };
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

/**
 * Replaces an engagement's active rows in `table` with `rows`. The new rows go in
 * first and only then are the old ones marked removed, so a failure partway never
 * leaves the engagement with none. History stays: nothing is deleted.
 */
async function replaceActiveRows<T extends { id: string }>(
  admin: SupabaseClient,
  table: "engagement_contacts" | "engagement_testing_windows",
  engagement: Pick<EngagementRow, "id" | "owner">,
  actorId: string,
  rows: readonly Record<string, unknown>[],
  columns: string,
): Promise<EngagementResult<T[]>> {
  let inserted: T[] = [];
  if (rows.length > 0) {
    const { data, error } = await admin
      .from(table)
      .insert(rows.map((r) => ({ ...r, engagement_id: engagement.id, owner: engagement.owner, added_by: actorId })))
      .select(columns);
    if (error) return failure(error);
    inserted = (data ?? []) as unknown as T[];
  }
  let removal = admin.from(table).update({ removed_at: new Date().toISOString() }).eq("engagement_id", engagement.id).is("removed_at", null);
  if (inserted.length > 0) removal = removal.not("id", "in", `(${inserted.map((r) => r.id).join(",")})`);
  const { error } = await removal;
  if (error) return failure(error);
  return { status: "ok", data: inserted };
}

export type ContactInput = { kind: ContactKind; name: string; role?: string; email?: string; phone?: string };

export function replaceContacts(admin: SupabaseClient, engagement: Pick<EngagementRow, "id" | "owner">, actorId: string, contacts: readonly ContactInput[]): Promise<EngagementResult<EngagementContact[]>> {
  const rows = contacts.map((c) => ({ kind: c.kind, name: c.name, role: c.role ?? null, email: c.email ?? null, phone: c.phone ?? null }));
  return replaceActiveRows<EngagementContact>(admin, "engagement_contacts", engagement, actorId, rows, "id, kind, name, role, email, phone");
}

export function replaceTestingWindows(admin: SupabaseClient, engagement: Pick<EngagementRow, "id" | "owner">, actorId: string, windows: readonly { startsAt: string; endsAt: string }[]): Promise<EngagementResult<TestingWindow[]>> {
  const rows = windows.map((w) => ({ starts_at: w.startsAt, ends_at: w.endsAt }));
  return replaceActiveRows<TestingWindow>(admin, "engagement_testing_windows", engagement, actorId, rows, "id, starts_at, ends_at");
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
  /** The current authorisation signed for this engagement, if any. */
  authorization: { authorized_at: string; expires_at: string | null } | null;
  /** Set when it was tested until then, and taken out part-way (migration 176). */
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
  const auths = await admin.from("offensive_scan_authorizations").select("target_host, authorized_at, expires_at, revoked_at").eq("owner", engagement.owner).eq("engagement_id", engagement.id).is("revoked_at", null);
  if (auths.error) return failure(auths.error);
  const targets = await readAllRows<{ id: string; target_url: string }>(() => admin.from("monitored_targets").select("id, target_url").eq("owner", engagement.owner));
  if (!targets.ok) return failure(targets.error);
  const contacts = await loadContacts(admin, engagement.id);
  if (contacts.status !== "ok") return contacts;
  const windows = await loadTestingWindows(admin, engagement.id);
  if (windows.status !== "ok") return windows;

  const authRows = (auths.data ?? []) as { target_host: string; authorized_at: string; expires_at: string | null; revoked_at: string | null }[];
  const targetUrls = targets.rows.map((t) => t.target_url);
  const hostOf = (url: string) => normaliseScopeHost(safeHostname(url) ?? "");
  const view: ScopeHostView[] = ((scope.data ?? []) as { host: string; included: boolean; taken_out_at?: string | null; taken_out_reason?: string | null }[]).map(({ host, included, taken_out_at, taken_out_reason }) => {
    const current = authRows.filter((a) => a.target_host === host && isAuthorizationCurrent(a, now)).sort((a, b) => b.authorized_at.localeCompare(a.authorized_at))[0];
    return {
      host,
      included,
      targetUrls: included ? targetUrls.filter((u) => hostOf(u) === host) : [],
      authorization: current ? { authorized_at: current.authorized_at, expires_at: current.expires_at } : null,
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
