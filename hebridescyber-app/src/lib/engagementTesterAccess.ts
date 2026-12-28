// Assigning testers to an engagement (migration 172): who they are, until when, and
// whether they may open its passwords. What an assignment allows is in
// engagementStaff.ts. Used by the admin route only.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { endedAt } from "./engagementHandling";
import type { Loaded } from "./engagementProgress";
import type { EngagementRow } from "./engagements";
import { customerEmails, resolveLookoutCustomer } from "./lookoutCustomer";
import { hasTwoStep } from "./teamTwoStep";

export const MAX_ASSIGNMENT_DAYS = 365;
const DAY_MS = 86_400_000;

export type TesterEntry = { id: string; email: string | null; may_open_secrets: boolean; assigned_at: string; ends_at: string; removed_at: string | null };
type Row = Omit<TesterEntry, "email"> & { tester_id: string | null };

/** Everyone who has been assigned, newest first. Empty before the migration. */
export async function listTesters(admin: SupabaseClient, engagementId: string): Promise<Loaded<TesterEntry[]>> {
  const { data, error } = await admin.from("engagement_tester_access").select("id, tester_id, may_open_secrets, assigned_at, ends_at, removed_at").eq("engagement_id", engagementId).order("assigned_at", { ascending: false });
  if (error) return isMissingSchemaError(error) ? { ok: true, data: [] } : { ok: false, error };
  const rows = (data ?? []) as Row[];
  const emails = await customerEmails(admin, rows.flatMap((r) => (r.tester_id ? [r.tester_id] : [])));
  return { ok: true, data: rows.map(({ tester_id, ...r }) => ({ ...r, email: tester_id ? (emails.get(tester_id) ?? tester_id) : null })) };
}

export type Assigned = { ok: true; id: string; testerId: string; changed: boolean } | { ok: false; status: number; error: string };
const refuse = (status: number, error: string): Assigned => ({ ok: false, status, error });

/** Assigns an account, or changes the date and password permission of one already assigned. */
export async function assignTester(admin: SupabaseClient, engagement: EngagementRow, a: { email: string; endsAt: string; mayOpenSecrets: boolean; adminId: string }, now = new Date()): Promise<Assigned> {
  if (endedAt(engagement, now)) return refuse(409, "This engagement has ended, so nobody can be assigned to it.");
  const ends = Date.parse(a.endsAt);
  if (ends <= now.getTime()) return refuse(400, "Choose an end date in the future.");
  if (ends > now.getTime() + MAX_ASSIGNMENT_DAYS * DAY_MS) return refuse(400, "Choose an end date within a year.");

  const found = await resolveLookoutCustomer(admin, a.email);
  if (!found.ok) return refuse(found.status, found.status === 404 ? `${found.error} The tester has to sign up first.` : found.error);
  const testerId = found.customer.id;
  if (testerId === engagement.owner) return refuse(409, "That is the customer's own account.");

  const teams = await admin.from("teams").select("id").eq("owner_id", engagement.owner);
  if (teams.error) return refuse(500, teams.error.message);
  const teamIds = ((teams.data ?? []) as Array<{ id: string }>).map((t) => t.id);
  if (teamIds.length > 0) {
    const member = await admin.from("team_members").select("user_id").in("team_id", teamIds).eq("user_id", testerId).limit(1);
    if (member.error) return refuse(500, member.error.message);
    if (member.data?.length) return refuse(409, "That person is on the customer's own team, so they can't be the tester.");
  }

  const account = await admin.from("users").select("is_admin").eq("id", testerId).maybeSingle();
  if (account.error) return refuse(500, account.error.message);
  if ((account.data as { is_admin: boolean | null } | null)?.is_admin) return refuse(409, "That person is an admin, so they can open every engagement already.");
  try {
    if (!(await hasTwoStep(admin, testerId))) return refuse(409, "That person hasn't set up two-step sign-in. Ask them to do it under Account, Security, then assign them.");
  } catch (err) {
    return refuse(500, (err as Error).message);
  }

  const terms = { may_open_secrets: a.mayOpenSecrets, ends_at: new Date(ends).toISOString() };
  const failed = (error: { code?: string; message: string }) => (isMissingSchemaError(error) ? refuse(503, "Testers can't be assigned yet (database migration 172 pending).") : error.code === "23505" ? refuse(409, "That person has just been assigned. Reload to see it.") : refuse(500, error.message));
  const changed = await admin.from("engagement_tester_access").update(terms).eq("engagement_id", engagement.id).eq("tester_id", testerId).is("removed_at", null).select("id").maybeSingle();
  if (changed.error) return failed(changed.error);
  if (changed.data) return { ok: true, id: (changed.data as { id: string }).id, testerId, changed: true };
  const added = await admin.from("engagement_tester_access").insert({ engagement_id: engagement.id, owner: engagement.owner, tester_id: testerId, assigned_by: a.adminId, assigned_at: now.toISOString(), removed_at: null, ...terms }).select("id").single();
  if (added.error) return failed(added.error);
  return { ok: true, id: (added.data as { id: string }).id, testerId, changed: false };
}

/** Takes one off. Their next request is refused. Null when that assignment isn't live. */
export async function removeTester(admin: SupabaseClient, engagementId: string, id: string, now = new Date()): Promise<Loaded<{ testerId: string | null } | null>> {
  const { data, error } = await admin.from("engagement_tester_access").update({ removed_at: now.toISOString() }).eq("id", id).eq("engagement_id", engagementId).is("removed_at", null).select("tester_id").maybeSingle();
  if (error) return { ok: false, error };
  return { ok: true, data: data ? { testerId: (data as { tester_id: string | null }).tester_id } : null };
}
