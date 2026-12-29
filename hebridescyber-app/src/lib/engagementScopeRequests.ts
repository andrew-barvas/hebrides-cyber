// Adding a system to a test that is already authorised, or putting back one that
// was taken out (migration 177). It is asked for, the customer signs the wording
// for it, and someone who did neither approves it. Only approving changes the
// scope: until then the request lives in its own table, so the checks before a
// test refuse the system like any other that isn't listed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { consentCovers, consentTerms, consentWording, type ConsentTerms } from "./engagementConsent";
import { failure, linkedAuthorizationExpiry, loadTestingWindows, rpcFailure, type EngagementResult, type EngagementRow } from "./engagements";
import { loadScopeChoices, type ScopeChoice } from "./engagementScopeChoices";
import { authorisationEndsBeforeWindow, authorisationExpiryFor, canTakeOut } from "./engagementStatus";
import { isDomainVerifiedByOwner } from "./ownership";

export type ScopeRequestStatus = "asked" | "signed" | "approved" | "refused" | "withdrawn" | "lapsed";
export type ScopeVersionKind = "authorised" | "added" | "put_back" | "taken_out";

type RequestRow = {
  id: string;
  host: string;
  put_back: boolean;
  reason: string;
  status: ScopeRequestStatus;
  asked_by: string;
  asked_at: string;
  wording: string | null;
  agreed: unknown;
  signed_by: string | null;
  signed_at: string | null;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string | null;
};
const REQUEST_COLUMNS = "id, host, put_back, reason, status, asked_by, asked_at, wording, agreed, signed_by, signed_at, decided_by, decided_at, decision_note";
type VersionRow = { version: number; kind: ScopeVersionKind; host: string | null; in_scope: string[]; excluded: string[]; taken_out: string[]; asked_by: string | null; approved_by: string | null; created_at: string };

export type ScopeRequestView = {
  id: string;
  host: string;
  putBack: boolean;
  reason: string;
  status: ScopeRequestStatus;
  askedByCustomer: boolean;
  askedAt: string;
  /** To sign while it is only asked for; what was signed after that. Null when there is nothing to agree to. */
  wording: string | null;
  signedAt: string | null;
  decidedAt: string | null;
  note: string | null;
  /** Our own staff, for an admin only. */
  asker: string | null;
  approver: string | null;
  /** For the admin looking: true when they neither asked nor signed. */
  canApprove: boolean;
};
export type ScopeVersionView = { version: number; kind: ScopeVersionKind; host: string | null; inScope: string[]; excluded: string[]; takenOut: string[]; at: string; askedByCustomer: boolean; asker: string | null; approver: string | null };
export type ScopeRequestsView = { canAsk: boolean; choices: ScopeChoice[]; requests: ScopeRequestView[]; versions: ScopeVersionView[] };

const isOpen = (s: ScopeRequestStatus) => s === "asked" || s === "signed";

/** Is the test running, with some of its window left? */
function canAdd(e: EngagementRow, now: Date): boolean {
  return canTakeOut(e.state) && Date.parse(e.window_end ?? "") > now.getTime() && !(e.expires_at && Date.parse(e.expires_at) <= now.getTime());
}

/**
 * The terms for a system joining now: the test's own window, times and what was
 * ruled out from the start. One only taken out part-way isn't named, because it
 * may be put back under a signature of its own.
 */
async function termsNow(admin: SupabaseClient, e: EngagementRow): Promise<EngagementResult<{ terms: ConsentTerms | null; scope: ScopeRow[] }>> {
  const { data, error } = await admin.from("engagement_scope_hosts").select("host, included, taken_out_at").eq("engagement_id", e.id).is("removed_at", null);
  if (error) return failure(error);
  const windows = await loadTestingWindows(admin, e.id);
  if (windows.status !== "ok") return windows;
  const scope = (data ?? []) as ScopeRow[];
  return { status: "ok", data: { terms: consentTerms(e, windows.data, scope.filter((s) => !s.included && !s.taken_out_at).map((s) => s.host)), scope } };
}
type ScopeRow = { host: string; included: boolean; taken_out_at: string | null };

export async function loadScopeRequests(admin: SupabaseClient, e: EngagementRow, viewer: { id: string; isOwner: boolean }, now = new Date()): Promise<EngagementResult<ScopeRequestsView>> {
  const [requests, versions, current] = await Promise.all([
    admin.from("engagement_scope_requests").select(REQUEST_COLUMNS).eq("engagement_id", e.id).order("asked_at", { ascending: false }).limit(200),
    admin.from("engagement_scope_versions").select("version, kind, host, in_scope, excluded, taken_out, asked_by, approved_by, created_at").eq("engagement_id", e.id).order("version", { ascending: true }).limit(1000),
    termsNow(admin, e),
  ]);
  const failed = requests.error ?? versions.error;
  if (failed) return failure(failed);
  if (current.status !== "ok") return current;
  const { terms, scope } = current.data;
  const rows = (requests.data ?? []) as unknown as RequestRow[];
  const kept = (versions.data ?? []) as VersionRow[];
  const canAsk = canAdd(e, now);

  let choices: ScopeChoice[] = [];
  if (canAsk) {
    const all = await loadScopeChoices(admin, e.owner, now);
    if (all.status !== "ok") return all;
    const taken = new Set([...scope.filter((s) => s.included || !s.taken_out_at).map((s) => s.host), ...rows.filter((r) => isOpen(r.status)).map((r) => r.host)]);
    choices = all.data.filter((c) => !taken.has(c.host));
  }

  const names = viewer.isOwner ? null : await staffNames(admin, [...rows.flatMap((r) => [r.asked_by, r.decided_by]), ...kept.flatMap((v) => [v.asked_by, v.approved_by])]);
  if (names && names.status !== "ok") return names;
  const who = (id: string | null) => (id && names ? (id === e.owner ? "the customer" : (names.data.get(id) ?? "an unknown account")) : null);
  return {
    status: "ok",
    data: {
      canAsk,
      choices,
      requests: rows.map((r) => {
        const status = isOpen(r.status) && !canAsk ? "lapsed" : r.status;
        return {
          id: r.id,
          host: r.host,
          putBack: r.put_back,
          reason: r.reason,
          status,
          askedByCustomer: r.asked_by === e.owner,
          askedAt: r.asked_at,
          wording: status === "asked" ? (terms ? consentWording(r.host, e.reference, terms) : null) : r.wording,
          signedAt: r.signed_at,
          decidedAt: r.decided_at,
          note: r.decision_note,
          asker: who(r.asked_by),
          approver: r.status === "approved" ? who(r.decided_by) : null,
          canApprove: !viewer.isOwner && status === "signed" && viewer.id !== r.asked_by && viewer.id !== r.signed_by,
        };
      }),
      versions: kept.map((v) => ({ version: v.version, kind: v.kind, host: v.host, inScope: v.in_scope, excluded: v.excluded, takenOut: v.taken_out, at: v.created_at, askedByCustomer: v.asked_by === e.owner, asker: who(v.asked_by), approver: who(v.approved_by) })),
    },
  };
}

async function staffNames(admin: SupabaseClient, ids: Array<string | null>): Promise<EngagementResult<Map<string, string>>> {
  const wanted = [...new Set(ids.filter((i): i is string => i !== null))];
  if (wanted.length === 0) return { status: "ok", data: new Map() };
  const { data, error } = await admin.from("users").select("id, email").in("id", wanted);
  if (error) return failure(error);
  return { status: "ok", data: new Map(((data ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email ?? u.id])) };
}

export type ScopeRequestRefusal =
  | "not_running"
  | "ended"
  | "already_in"
  | "ruled_out"
  | "already_asked"
  | "too_many"
  | "not_open"
  | "not_owner"
  | "not_signed"
  | "same_person"
  | "signature_expired"
  | "in_another_test"
  | "not_proved"
  | "terms_changed"
  | "too_early";

export const SCOPE_REQUEST_REFUSED: Readonly<Record<ScopeRequestRefusal, string>> = {
  not_running: "A system can only be added while the test is authorised or running.",
  ended: "This test's window has ended, so nothing more can be added to it.",
  already_in: "That system is already in the test.",
  ruled_out: "That system was ruled out before the test was authorised, and the permissions already signed say it must not be tested. Testing it needs a new test.",
  already_asked: "That system has already been asked for. See the request below.",
  too_many: "Too many systems have been asked for on this test. Please talk to us instead.",
  not_open: "That request has already been dealt with. Reload the page to see what happened.",
  not_owner: "Only the customer can sign this.",
  not_signed: "The customer hasn't signed this yet.",
  same_person: "You asked for this or signed it, so someone else has to approve it.",
  signature_expired: "The customer's permission has run out. Refuse this one and ask again.",
  in_another_test: "This system is part of another test that is still open. End that one, or take the system out of it, first.",
  not_proved: "There is no current proof that the customer controls this system, or it is marked as not to be tested. Sort that out under Assets first.",
  terms_changed: "The terms have changed since this was shown. Reload the page, read them again and then sign.",
  too_early: "A permission lasts at most 30 days, and one signed today would run out before the testing window ends. Sign it within 30 days of that.",
};

export type ScopeRequestOutcome<T = object> = EngagementResult<({ ok: true } & T) | { ok: false; reason: ScopeRequestRefusal }>;
const refused = (reason: ScopeRequestRefusal) => ({ status: "ok" as const, data: { ok: false as const, reason } });

/** Calls one of migration 177's functions, each of which does its step in one transaction. */
async function step(admin: SupabaseClient, fn: "ask_scope_add" | "sign_scope_add" | "approve_scope_add" | "end_scope_add", args: Record<string, unknown>, done: string): Promise<ScopeRequestOutcome<Record<string, unknown>>> {
  const { data, error } = await admin.rpc(fn, args);
  if (error) return rpcFailure(error);
  const row = data as { outcome: string } & Record<string, unknown>;
  if (row.outcome === done) return { status: "ok", data: { ok: true, ...row } };
  if (row.outcome === "not_found") return { status: "not_found" };
  if (Object.hasOwn(SCOPE_REQUEST_REFUSED, row.outcome)) return refused(row.outcome as ScopeRequestRefusal);
  return { status: "error", error: { message: `${fn} gave no result` } };
}

/** Proved by the customer now, and not marked as someone else's or to be left alone. No shortcut for admins. */
const mayBeTested = (admin: SupabaseClient, owner: string, host: string) => isDomainVerifiedByOwner(admin, owner, `https://${host}/`).catch(() => false);

export async function askForSystem(admin: SupabaseClient, e: EngagementRow, ask: { host: string; reason: string; by: string }): Promise<ScopeRequestOutcome> {
  if (!(await mayBeTested(admin, e.owner, ask.host))) return refused("not_proved");
  const { data, error } = await admin.from("assets").select("id").eq("owner", e.owner).eq("kind", "web_host").eq("asset_key", ask.host).maybeSingle();
  if (error) return failure(error);
  return step(admin, "ask_scope_add", { p_engagement_id: e.id, p_host: ask.host, p_reason: ask.reason, p_by: ask.by, p_asset_id: (data as { id: string } | null)?.id ?? null }, "asked");
}

export async function loadScopeRequest(admin: SupabaseClient, engagementId: string, requestId: string): Promise<EngagementResult<RequestRow>> {
  const { data, error } = await admin.from("engagement_scope_requests").select(REQUEST_COLUMNS).eq("engagement_id", engagementId).eq("id", requestId).maybeSingle();
  if (error) return failure(error);
  return data ? { status: "ok", data: data as unknown as RequestRow } : { status: "not_found" };
}

/** `shown` is the wording they ticked. What is stored is ours, and only if the two are the same. */
export async function signForSystem(admin: SupabaseClient, e: EngagementRow, request: RequestRow, by: string, shown: string, now = new Date()): Promise<ScopeRequestOutcome> {
  if (request.status !== "asked") return refused("not_open");
  if (!canAdd(e, now)) return refused(canTakeOut(e.state) ? "ended" : "not_running");
  if (!(await mayBeTested(admin, e.owner, request.host))) return refused("not_proved");
  if (authorisationEndsBeforeWindow(e, now)) return refused("too_early");
  const current = await termsNow(admin, e);
  if (current.status !== "ok") return current;
  const { terms } = current.data;
  const wording = terms && consentWording(request.host, e.reference, terms);
  if (!wording || shown !== wording) return refused("terms_changed");
  const expires = linkedAuthorizationExpiry(authorisationExpiryFor(e.expires_at, now), e.expires_at);
  return step(admin, "sign_scope_add", { p_engagement_id: e.id, p_request_id: request.id, p_by: by, p_wording: wording, p_agreed: terms, p_expires_at: expires }, "signed");
}

export async function approveSystem(admin: SupabaseClient, e: EngagementRow, request: RequestRow, by: string): Promise<ScopeRequestOutcome<{ kind?: ScopeVersionKind; version?: number }>> {
  if (!(await mayBeTested(admin, e.owner, request.host))) return refused("not_proved");
  if (request.status === "signed") {
    const current = await termsNow(admin, e);
    if (current.status !== "ok") return current;
    if (!consentCovers(request.agreed, current.data.terms)) return refused("terms_changed");
  }
  return step(admin, "approve_scope_add", { p_engagement_id: e.id, p_request_id: request.id, p_by: by }, "approved");
}

export function endScopeRequest(admin: SupabaseClient, e: EngagementRow, requestId: string, by: string, how: { status: "refused" | "withdrawn"; note: string | null }): Promise<ScopeRequestOutcome> {
  return step(admin, "end_scope_add", { p_engagement_id: e.id, p_request_id: requestId, p_by: by, p_status: how.status, p_note: how.note }, "ended");
}
