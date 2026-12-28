// A team can ask everyone on it to use two-step sign-in, from a date the owner
// sets (teams.two_step_required_from, migration 146). From then on a member
// without a verified second factor reaches none of the team's data. The
// database applies the same rule to what a browser reads directly. A member who
// has a factor must already have used it: see sessionAssurance.ts.
import type { SupabaseClient } from "@supabase/supabase-js";

export type TwoStepTeam = { two_step_required_from?: string | null };

const asksNow = (team: TwoStepTeam): boolean => Boolean(team.two_step_required_from) && Date.parse(team.two_step_required_from!) <= Date.now();

/** Whether this person has a verified second factor. Throws when it can't be read. */
export async function hasTwoStep(supabaseAdmin: SupabaseClient, userId: string): Promise<boolean> {
  const { data, error } = await supabaseAdmin.rpc("has_two_step", { p_user: userId });
  if (error) throw new Error(`Could not check two-step sign-in: ${error.message}`);
  return data === true;
}

/** Whether this team's rule shuts this member out now. Looks nothing up unless a team asks. */
export async function turnsAway(supabaseAdmin: SupabaseClient, team: TwoStepTeam, userId: string): Promise<boolean> {
  return asksNow(team) && !(await hasTwoStep(supabaseAdmin, userId));
}

/** The members who haven't set it up. Throws when it can't be read. */
export async function membersWithoutTwoStep(supabaseAdmin: SupabaseClient, teamId: string): Promise<Set<string>> {
  const { data, error } = await supabaseAdmin.rpc("team_members_without_two_step", { p_team: teamId });
  if (error) throw new Error(`Could not check the team's two-step sign-in: ${error.message}`);
  return new Set((data ?? []) as string[]);
}

/** The members the rule shuts out now, for mail that carries the team's data. */
export async function membersTurnedAway(supabaseAdmin: SupabaseClient, team: TwoStepTeam & { id: string }): Promise<Set<string>> {
  return asksNow(team) ? membersWithoutTwoStep(supabaseAdmin, team.id) : new Set();
}
