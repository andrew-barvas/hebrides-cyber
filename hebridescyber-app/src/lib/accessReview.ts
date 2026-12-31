// A team's owner goes through who has access and confirms it (migration 196).
// The server side is /api/team/access-review; this is who is on the list, and
// the email when the next review is due, sent by src/scripts/send-due-reminders.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { escapeHtml, sendEmail } from "./email";
import { recordNotice } from "./notices";
import { readAllRows } from "./pagedRead";
import { forPublicLog } from "./publicLog";
import { membersWithoutTwoStep } from "./teamTwoStep";

export type Person = { user_id: string; email: string; role: string; joined_at: string; two_step: boolean; last_active: string | null };

/** Everyone on the team but its owner. Throws when any part can't be read. */
export async function teamPeople(db: SupabaseClient, teamId: string): Promise<Person[]> {
  const members = await db.from("team_members").select("user_id, role, joined_at").eq("team_id", teamId).order("joined_at", { ascending: true });
  if (members.error) throw new Error(members.error.message);
  const rows = (members.data ?? []) as Array<{ user_id: string; role: string; joined_at: string }>;
  if (rows.length === 0) return [];
  const [users, active, without] = await Promise.all([
    db.from("users").select("id, email").in("id", rows.map((r) => r.user_id)),
    db.rpc("team_members_last_active", { p_team: teamId }),
    membersWithoutTwoStep(db, teamId),
  ]);
  if (users.error) throw new Error(users.error.message);
  if (active.error) throw new Error(active.error.message);
  const email = new Map(((users.data ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email]));
  const seen = new Map(((active.data ?? []) as Array<{ user_id: string; last_active: string | null }>).map((a) => [a.user_id, a.last_active]));
  return rows.map((r) => ({ ...r, email: email.get(r.user_id) ?? "(unknown)", two_step: !without.has(r.user_id), last_active: seen.get(r.user_id) ?? null }));
}

/** One person as the activity log keeps them: still readable once they've left. */
export function personLine(p: Person): string {
  const last = p.last_active ? `last here ${new Date(p.last_active).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" })}` : "not signed in yet";
  return `${p.email}: ${p.role}, two-factor ${p.two_step ? "on" : "off"}, ${last}`;
}

const TITLE = "Time to review who has access to your account";
type DueTeam = { id: string; owner_id: string; access_review_due_on: string };
export type ReviewReminderResult = { due: number; sent: number; errors: string[] };

/** Its errors name no customer: the job's log is public. */
export async function sendAccessReviewReminders(db: SupabaseClient, { now = new Date(), siteUrl = "https://www.hebridescyber.co.uk" }: { now?: Date; siteUrl?: string } = {}): Promise<ReviewReminderResult> {
  const out: ReviewReminderResult = { due: 0, sent: 0, errors: [] };
  const today = now.toISOString().slice(0, 10);
  const read = await readAllRows<DueTeam>(() => db.from("teams").select("id, owner_id, access_review_due_on").lte("access_review_due_on", today).is("access_review_reminded_at", null));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return out; // before migration 196
    throw new Error(`Could not read the teams: ${read.error.message}`);
  }
  for (const team of read.rows) {
    try {
      await tell(team);
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;

  async function tell(team: DueTeam) {
    const members = await db.from("team_members").select("user_id").eq("team_id", team.id).limit(1);
    if (members.error) throw new Error(`could not read a team's members: ${members.error.message}`);
    if (!members.data?.length) return; // nobody to review yet
    const user = await db.from("users").select("email").eq("id", team.owner_id).maybeSingle();
    if (user.error) throw new Error(`could not read a team's owner: ${user.error.message}`);
    const to = (user.data as { email: string | null } | null)?.email;
    if (!to) return;

    // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
    const at = now.toISOString();
    const claim = await db.from("teams").update({ access_review_reminded_at: at }).eq("id", team.id).eq("access_review_due_on", team.access_review_due_on).is("access_review_reminded_at", null).select("id");
    if (claim.error) throw new Error(`could not mark a team as reminded: ${claim.error.message}`);
    if (!claim.data?.length) return;
    out.due++;
    let sent = false;
    try {
      sent = (await sendEmail({ to, subject: TITLE, html: emailHtml(siteUrl) })).ok;
    } finally {
      if (!sent) {
        const undo = await db.from("teams").update({ access_review_reminded_at: null }).eq("id", team.id).eq("access_review_reminded_at", at).select("id");
        if (undo.error) out.errors.push(`a reminder that wasn't sent is marked as sent: ${forPublicLog(undo.error.message)}`);
      }
    }
    if (!sent) throw new Error("an email about an access review wasn't accepted");
    out.sent++;
    await recordNotice(db, { owner: team.owner_id, kind: "access-review", title: TITLE, path: "/account" });
  }
}

const emailHtml = (siteUrl: string) => `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${TITLE}</h2>
      <p>You asked us to remind you to check who is on your team. For each person you'll see their role, whether they use two-factor sign-in and when they were last here.</p>
      <p>Remove anyone who no longer needs access, then confirm the rest. We keep a dated record in your activity log, which you can show an auditor.</p>
      <p><a href="${escapeHtml(siteUrl)}/account">Review your team</a></p>
    </div>`;
