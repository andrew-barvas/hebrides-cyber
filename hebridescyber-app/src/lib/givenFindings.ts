// The penetration-test findings somebody on a team has been given to fix, where
// the account's owner agreed they may see how (migration 216, docs/WORK-LIST.md).
//
// They see what it is, what it means and how to fix it. They don't see our
// evidence, the screenshots, the report or anything else in the test.
//
// Every read asks again whether they are still on the team, still the person it
// is given to and still agreed to, so taking any of those away ends it at once.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { FindingSeverity } from "./findingsView";
import { UNFINISHED, type FixState } from "./fixState";
import { readAllRows } from "./pagedRead";
import { readViewableAccounts, roleCanAct } from "./teamAccess";
import { currentTestState, loadTestFindings, type TestFinding } from "./workList";

export type GivenFinding = {
  id: string;
  severity: FindingSeverity;
  title: string;
  host: string;
  meaning: string;
  fix: string;
  state: FixState;
  dueOn: string | null;
  /** Whose account it is on. */
  account: string;
  /** Read-only team roles can't say how far they are. */
  canUpdate: boolean;
};
export type Given = { owner: string; finding: TestFinding; shown: GivenFinding };

type Row = { id: string; owner: string; engagement_id: string; host: string; check_id: string };
const keyOf = (engagementId: string, host: string, checkId: string) => `${engagementId} ${host} ${checkId}`;

/** What this person has been given and may see, unfinished only. Throws when it can't tell. */
export async function loadGiven(sb: SupabaseClient, person: string, now: Date = new Date()): Promise<Given[]> {
  const work = await readAllRows<Row>(() => sb.from("engagement_finding_work").select("id, owner, engagement_id, host, check_id").eq("assignee", person).eq("details_shared_with", person));
  if (!work.ok) {
    if (isMissingSchemaError(work.error)) return [];
    throw new Error(work.error.message);
  }
  if (work.rows.length === 0) return [];
  const teams = await readViewableAccounts(sb, person);
  if (!teams.ok) throw new Error(teams.error);

  const given: Given[] = [];
  for (const account of teams.accounts) {
    const mine = new Set(work.rows.filter((r) => r.owner === account.ownerId).map((r) => keyOf(r.engagement_id, r.host, r.check_id)));
    if (mine.size === 0) continue;
    for (const f of await loadTestFindings(sb, account.ownerId, now)) {
      if (!mine.has(keyOf(f.engagementId, f.host, f.check_id))) continue;
      const { state, dueOn } = currentTestState(f, true);
      if (!UNFINISHED.has(state)) continue;
      given.push({
        owner: account.ownerId,
        finding: f,
        shown: { id: f.id, severity: f.severity, title: f.title, host: f.host, meaning: f.business_impact, fix: f.remediation, state, dueOn, account: account.email ?? "a team you're on", canUpdate: roleCanAct(account.role) },
      });
    }
  }
  return given;
}
