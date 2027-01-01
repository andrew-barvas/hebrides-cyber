// POST /api/team/invites/accept { token, action? } — the signed-in invitee
// answers a pending invitation (migration 074). action is "accept" (default),
// "decline", or "view" to see what it's for first, which changes nothing. Only
// works for the address it was sent to, before it expires, once. Accepting is
// the only way onto a team, so the owner's plan and the member limit are
// checked again here, as inviting does (members.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { invitable, readInviteDomains } from "@/lib/inviteDomains";
import { planGate } from "@/lib/planAccess";
import { hasTwoStep, type TwoStepTeam } from "@/lib/teamTwoStep";
import { MAX_TEAM_MEMBERS, acceptProblem, hashInviteToken, isInviteToken, type InviteRow } from "@/lib/teamInvites";

const bodySchema = z.object({ token: z.string(), action: z.enum(["view", "accept", "decline"]).default("accept") });

/** Says so when the team asks for two-factor sign-in and this person doesn't have it. Only a notice, so a failed check says it anyway. */
async function twoStep(team: TwoStepTeam, userId: string): Promise<{ needsTwoStep?: true }> {
  if (!team.two_step_required_from) return {};
  const ready = await hasTwoStep(supabaseAdmin, userId).catch(() => false);
  return ready ? {} : { needsTwoStep: true };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Sign in to accept this invitation." });
  if (caller.via !== "session") return res.status(403).json({ error: "Invitations are accepted from a logged-in session." });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  let invite: InviteRow | null = null;
  if (isInviteToken(body.token)) {
    const { data, error } = await supabaseAdmin
      .from("team_invites")
      .select("id, team_id, email, role, expires_at, accepted_at, invited_by")
      .eq("token_hash", hashInviteToken(body.token))
      .maybeSingle();
    if (error) return respondInternalError(res, "team/invites/accept", error);
    invite = (data as InviteRow | null) ?? null;
  }
  const { data: me, error: meError } = await supabaseAdmin.from("users").select("email").eq("id", caller.ownerId).maybeSingle();
  if (meError) return respondInternalError(res, "team/invites/accept", meError);
  const problem = acceptProblem(invite, (me as { email?: string } | null)?.email, new Date());
  if (problem || !invite) return res.status(invite ? 403 : 404).json({ error: problem });

  const { data: team, error: teamError } = await supabaseAdmin.from("teams").select("id, name, owner_id, two_step_required_from").eq("id", invite.team_id).maybeSingle();
  if (teamError) return respondInternalError(res, "team/invites/accept", teamError);
  if (!team) return res.status(404).json({ error: "That team no longer exists." });
  const { name: teamName, owner_id: ownerId } = team as { name: string; owner_id: string };

  if (body.action !== "decline") {
    // The team may have chosen its domains after this invitation was sent.
    let domains: string[];
    try {
      domains = await readInviteDomains(supabaseAdmin, invite.team_id);
    } catch (err) {
      return respondInternalError(res, "team/invites/accept", err as Error);
    }
    if (!invitable(invite.email, domains)) return res.status(403).json({ error: "This team only takes people with certain email addresses, and yours isn't one. Ask the person who invited you." });
  }
  if (body.action === "view") return res.status(200).json({ teamName, role: invite.role, ...(await twoStep(team as TwoStepTeam, caller.ownerId)) });
  if (body.action === "decline") {
    const { error } = await supabaseAdmin.from("team_invites").delete().eq("id", invite.id).is("accepted_at", null);
    if (error) return respondInternalError(res, "team/invites/accept", error);
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId, action: "team.invite_declined", resourceType: "team", resourceId: invite.team_id, metadata: { role: invite.role } });
    return res.status(200).json({ declined: true, teamName });
  }

  // Only the owner makes an admin (members.ts). This covers invites sent before that was checked.
  if (invite.role === "admin" && invite.invited_by !== ownerId) return res.status(403).json({ error: "Only the team owner can invite an admin. Ask them for a new invitation." });

  const gate = await planGate(supabaseAdmin, ownerId, "agency");
  if (gate === "error") return res.status(500).json({ error: "Could not check the team's plan. Try again." });
  if (gate === "denied") return res.status(403).json({ error: "This team can't take new members at the moment. Ask the person who invited you." });

  const { data: members, error: countError } = await supabaseAdmin.from("team_members").select("user_id").eq("team_id", invite.team_id);
  if (countError) return respondInternalError(res, "team/invites/accept", countError);
  if ((members?.length ?? 0) >= MAX_TEAM_MEMBERS) return res.status(409).json({ error: "This team is full. Ask the person who invited you to make room, then try again." });

  // Used up before joining, and only by whoever gets there first: marked
  // afterwards, a failed write left a link that still worked once the person
  // had been removed from the team.
  const { data: claimed, error: claimError } = await supabaseAdmin
    .from("team_invites")
    .update({ accepted_at: new Date().toISOString() })
    .eq("id", invite.id)
    .is("accepted_at", null)
    .select("id")
    .maybeSingle();
  if (claimError) return respondInternalError(res, "team/invites/accept", claimError);
  if (!claimed) return res.status(403).json({ error: "This invitation has already been used." });

  const { error: joinError } = await supabaseAdmin
    .from("team_members")
    .upsert({ team_id: invite.team_id, user_id: caller.ownerId, role: invite.role }, { onConflict: "team_id,user_id", ignoreDuplicates: true });
  if (joinError) {
    // Give the link back so they can try again. If that fails too, they need a new one.
    await supabaseAdmin.from("team_invites").update({ accepted_at: null }).eq("id", invite.id);
    return respondInternalError(res, "team/invites/accept", joinError);
  }
  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId, action: "team.invite_accepted", resourceType: "team", resourceId: invite.team_id, metadata: { role: invite.role } });
  return res.status(200).json({ joined: true, teamName, role: invite.role, ...(await twoStep(team as TwoStepTeam, caller.ownerId)) });
}
