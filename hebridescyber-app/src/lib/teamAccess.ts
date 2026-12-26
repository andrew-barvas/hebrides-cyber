// Q4 #18 "Team Accounts" (docs/24-FEATURE-EXPANSION-SPEC.md). Lets a team
// member with the 'admin' or 'developer' role take a cost-bearing action
// (replay a scan, retest a finding, create a ticket) on the team owner's
// account without impersonating them. A route calling this still attributes
// the resulting write to the OWNER (new scan/job rows get owner: scan.owner,
// tickets use the owner's own ticket_integrations row, etc.) —
// callerCanActFor only answers "is this caller allowed to act here", never
// "whose account does the write belong to".
//
// 'auditor' and the original 'member' role are deliberately excluded — both
// stay read-only, per 007_teams.sql's original "this does NOT touch how
// scans are created" design. Only two roles ever get a `true` here.
//
// A team that asks for two-step sign-in turns away members without it
// (teamTwoStep.ts): to every function here they aren't on the team.
import type { SupabaseClient } from "@supabase/supabase-js";
import { turnsAway, type TwoStepTeam } from "./teamTwoStep";

const ACTING_ROLES = new Set(["admin", "developer"]);

export async function callerCanActFor(
  supabaseAdmin: SupabaseClient,
  callerId: string,
  targetOwnerId: string
): Promise<boolean> {
  if (callerId === targetOwnerId) return true;

  const { data: team } = await supabaseAdmin.from("teams").select("id, two_step_required_from").eq("owner_id", targetOwnerId).maybeSingle();
  if (!team) return false;

  const { data: membership } = await supabaseAdmin
    .from("team_members")
    .select("role")
    .eq("team_id", team.id)
    .eq("user_id", callerId)
    .maybeSingle();

  if (!membership || !ACTING_ROLES.has(membership.role as string)) return false;
  try {
    return !(await turnsAway(supabaseAdmin, team as TwoStepTeam, callerId));
  } catch {
    return false;
  }
}

/**
 * The caller's role on an account: "owner" for their own, their team role on
 * one they're a member of, or null for neither. Throws when it can't be read,
 * so a lookup that failed never passes for "not a member" or the reverse.
 */
export async function accountRole(supabaseAdmin: SupabaseClient, callerId: string, ownerId: string): Promise<string | null> {
  if (callerId === ownerId) return "owner";
  const { data: team, error } = await supabaseAdmin.from("teams").select("id, two_step_required_from").eq("owner_id", ownerId).maybeSingle();
  if (error) throw new Error(`Could not read the team: ${error.message}`);
  if (!team) return null;
  const { data: membership, error: memberError } = await supabaseAdmin
    .from("team_members")
    .select("role")
    .eq("team_id", (team as { id: string }).id)
    .eq("user_id", callerId)
    .maybeSingle();
  if (memberError) throw new Error(`Could not read the team: ${memberError.message}`);
  if (!membership || (await turnsAway(supabaseAdmin, team as TwoStepTeam, callerId))) return null;
  return (membership as { role: string }).role;
}

/** Roles that may act on the account's behalf, the owner included. */
export const roleCanAct = (role: string | null): boolean => role === "owner" || (role !== null && ACTING_ROLES.has(role));

export type ViewableAccount = { ownerId: string; email: string | null; role: string };

/**
 * The other accounts whose findings this caller may READ: every team they
 * belong to, in any role (007_teams.sql shares scans read-only with all of
 * them). Writing — triage, assignment — stays with the owner and the acting
 * roles above.
 */
export async function listViewableAccounts(supabaseAdmin: SupabaseClient, callerId: string): Promise<ViewableAccount[]> {
  const read = await readViewableAccounts(supabaseAdmin, callerId);
  return read.ok ? read.accounts : [];
}

/**
 * listViewableAccounts() for a page that must tell "on no teams" from
 * "couldn't read the teams". A missing email is only a missing label.
 */
export async function readViewableAccounts(supabaseAdmin: SupabaseClient, callerId: string): Promise<{ ok: true; accounts: ViewableAccount[] } | { ok: false; error: string }> {
  const { data: memberships, error } = await supabaseAdmin.from("team_members").select("team_id, role").eq("user_id", callerId);
  if (error) return { ok: false, error: error.message };
  if (!memberships?.length) return { ok: true, accounts: [] };
  const roleByTeam = new Map((memberships as Array<{ team_id: string; role: string }>).map((m) => [m.team_id, m.role]));
  const { data: teams, error: teamsError } = await supabaseAdmin.from("teams").select("id, owner_id, two_step_required_from").in("id", [...roleByTeam.keys()]);
  if (teamsError) return { ok: false, error: teamsError.message };
  const joined = ((teams ?? []) as Array<{ id: string; owner_id: string } & TwoStepTeam>).filter((t) => t.owner_id !== callerId);
  let owned: typeof joined;
  try {
    const away = await Promise.all(joined.map((t) => turnsAway(supabaseAdmin, t, callerId)));
    owned = joined.filter((_, i) => !away[i]);
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
  if (owned.length === 0) return { ok: true, accounts: [] };
  const { data: users } = await supabaseAdmin.from("users").select("id, email").in("id", owned.map((t) => t.owner_id));
  const emailOf = new Map(((users ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email ?? null]));
  const accounts = owned
    .map((t) => ({ ownerId: t.owner_id, email: emailOf.get(t.owner_id) ?? null, role: roleByTeam.get(t.id) ?? "member" }))
    .sort((a, b) => (a.email ?? "").localeCompare(b.email ?? ""));
  return { ok: true, accounts };
}

/** May this caller read `ownerId`'s findings? Their own, or any team they're on. */
export async function callerCanView(supabaseAdmin: SupabaseClient, callerId: string, ownerId: string): Promise<boolean> {
  if (callerId === ownerId) return true;
  const accounts = await listViewableAccounts(supabaseAdmin, callerId);
  return accounts.some((a) => a.ownerId === ownerId);
}
