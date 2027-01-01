// Team member management — POST (invite), PATCH (change role), DELETE
// (remove, or leave). Session-only — see src/pages/api/team.ts for why.
//
// Permission model (kept deliberately simple):
//   - owner: full control over their team (invite, change role, remove anyone)
//   - admin: can invite and remove non-admin role users, cannot touch other admins or make new ones
//   - developer: can act on the owner's behalf for scans (see src/lib/teamAccess.ts),
//     but this file grants no extra invite/remove power over a plain member
//   - auditor: read-only, same standing as member for team management itself
//   - member: read-only, can only remove themselves (leave)
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { planGate } from "@/lib/planAccess";
import { logAuditEvent } from "@/lib/audit";
import { invitable, readInviteDomains } from "@/lib/inviteDomains";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { turnsAway } from "@/lib/teamTwoStep";
import { MAX_TEAM_MEMBERS, inviteUrl, newInviteToken } from "@/lib/teamInvites";

type TeamRole = "admin" | "developer" | "auditor" | "member";
type TeamRow = { id: string; owner_id: string; two_step_required_from?: string | null };
type MemberRow = { team_id: string; user_id: string; role: TeamRole };

const NEEDS_TWO_STEP = "This team asks for two-factor sign-in. Set it up on your account page first.";
const TEAM_ROLES = ["admin", "developer", "auditor", "member"] as const;

const inviteSchema = z.object({
  team_id: z.string().min(1),
  email: z.string().email(),
  role: z.enum(TEAM_ROLES).optional(),
});
const setRoleSchema = z.object({
  team_id: z.string().min(1),
  user_id: z.string().min(1),
  role: z.enum(TEAM_ROLES),
});
const removeSchema = z.object({ team_id: z.string().min(1), user_id: z.string().min(1) });

// Both throw on a failed read, which the handler answers with a 500: it is
// neither "no such team" nor "not on the team".
async function getTeam(teamId: string): Promise<TeamRow | null> {
  const { data, error } = await supabaseAdmin.from("teams").select("id, owner_id, two_step_required_from").eq("id", teamId).maybeSingle();
  if (error) throw new Error(error.message);
  return data;
}

async function getMembership(teamId: string, userId: string): Promise<MemberRow | null> {
  const { data, error } = await supabaseAdmin
    .from("team_members")
    .select("team_id, user_id, role")
    .eq("team_id", teamId)
    .eq("user_id", userId)
    .maybeSingle();
  if (error) throw new Error(error.message);
  return data;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Team members can only be managed from a logged-in session, not with an API key." });
  }

  try {
    if (req.method === "POST") return await invite(req, res, caller.ownerId);
    if (req.method === "PATCH") return await setRole(req, res, caller.ownerId);
    if (req.method === "DELETE") return await remove(req, res, caller.ownerId);
  } catch (err) {
    return respondInternalError(res, "team/members", err as Error);
  }
  return res.status(405).json({ error: "Method not allowed" });
}

/** The address goes in the log, so it still says who once they're gone. A failed read only leaves it out. */
async function emailOf(userId: string): Promise<string | null> {
  const { data, error } = await supabaseAdmin.from("users").select("email").eq("id", userId).maybeSingle();
  if (error) console.error("[team/members] could not read an address for the audit log:", error.message);
  return (data as { email: string | null } | null)?.email ?? null;
}

async function invite(req: NextApiRequest, res: NextApiResponse, callerId: string) {
  const body = parseBody(inviteSchema, req.body, res);
  if (!body) return;
  const { team_id: teamId, email, role } = body;
  const memberRole = role ?? "member";

  const team = await getTeam(teamId);
  if (!team) return res.status(404).json({ error: "Team not found" });

  const isOwner = team.owner_id === callerId;
  const membership = isOwner ? null : await getMembership(teamId, callerId);
  if (!isOwner && membership?.role !== "admin") {
    return res.status(403).json({ error: "Only the team owner or an admin can invite members" });
  }
  if (!isOwner && (await turnsAway(supabaseAdmin, team, callerId))) return res.status(403).json({ error: NEEDS_TWO_STEP });
  // As with changing a role: only the owner makes an admin.
  if (!isOwner && memberRole === "admin") return res.status(403).json({ error: "Only the team owner can invite an admin" });

  // E-02 (docs/ENHANCEMENTS.md): team collaboration is advertised as an
  // Agency feature (team.ts already gates creation the same way). Checked
  // against the team OWNER's current plan, not the caller's — the caller
  // inviting may be an admin-role member, not the owner, and it's the
  // owner's subscription that determines whether the team can keep growing.
  // Only gates new growth (inviting); role changes/removal on an existing
  // team stay available even if the owner has since downgraded.
  const gate = await planGate(supabaseAdmin, team.owner_id, "agency");
  if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
  if (gate === "denied") {
    return res.status(403).json({ error: "Team collaboration is an Agency-plan feature." });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const domains = await readInviteDomains(supabaseAdmin, teamId);
  if (!invitable(normalizedEmail, domains)) return res.status(400).json({ error: `This team only takes people with an email address at ${domains.join(" or ")}.` });
  const { data: invitee, error: inviteeError } = await supabaseAdmin
    .from("users")
    .select("id, email")
    // ilike for case, escaped: "_" is a wildcard and common in addresses.
    .ilike("email", normalizedEmail.replace(/[\\%_]/g, (c) => `\\${c}`))
    .maybeSingle();

  if (inviteeError) return respondInternalError(res, "team/members", inviteeError);

  if (invitee?.id === team.owner_id) {
    return res.status(400).json({ error: "That's you — the team owner is already on the team." });
  }
  if (invitee && (await getMembership(teamId, invitee.id))) {
    return res.status(400).json({ error: `${normalizedEmail} is already on this team.` });
  }

  const { data: existingCount, error: countError } = await supabaseAdmin.from("team_members").select("user_id").eq("team_id", teamId);
  if (countError) return respondInternalError(res, "team/members", countError);
  if ((existingCount?.length ?? 0) >= MAX_TEAM_MEMBERS) {
    return res.status(400).json({ error: `Team member limit reached (${MAX_TEAM_MEMBERS}).` });
  }

  // Everyone gets a pending invite with a one-time link (migration 074) and
  // joins only by accepting it (invites/accept.ts). From here on the answer
  // must not depend on `invitee`: it would tell the inviter who has an account.
  // Email isn't sent from here, so the inviter shares the link; a new invite
  // to the same address replaces any earlier pending one.
  const { token, hash } = newInviteToken();
  await supabaseAdmin.from("team_invites").delete().eq("team_id", teamId).eq("email", normalizedEmail).is("accepted_at", null);
  const { data: created, error: inviteError } = await supabaseAdmin
    .from("team_invites")
    .insert({ team_id: teamId, email: normalizedEmail, role: memberRole, token_hash: hash, invited_by: callerId })
    .select("id, expires_at")
    .single();
  if (inviteError || !created) return respondInternalError(res, "team/members", inviteError ?? new Error("invite not created"));
  await logAuditEvent(supabaseAdmin, {
    actorId: callerId,
    ownerId: team.owner_id,
    action: "team.invite_created",
    resourceType: "team",
    resourceId: teamId,
    metadata: { email: normalizedEmail, role: memberRole },
  });
  return res.status(201).json({
    invited: "pending",
    email: normalizedEmail,
    role: memberRole,
    inviteUrl: inviteUrl(token),
    expiresAt: (created as { expires_at: string }).expires_at,
  });
}

async function setRole(req: NextApiRequest, res: NextApiResponse, callerId: string) {
  const body = parseBody(setRoleSchema, req.body, res);
  if (!body) return;
  const { team_id: teamId, user_id: userId, role } = body;

  const team = await getTeam(teamId);
  if (!team) return res.status(404).json({ error: "Team not found" });
  if (team.owner_id !== callerId) {
    return res.status(403).json({ error: "Only the team owner can change a member's role" });
  }

  const before = await getMembership(teamId, userId);
  const { data: changed, error } = await supabaseAdmin
    .from("team_members")
    .update({ role })
    .eq("team_id", teamId)
    .eq("user_id", userId)
    .select("user_id");

  if (error) return respondInternalError(res, "team/members", error);
  if (!changed?.length) return res.status(404).json({ error: "That user is not on this team" });

  await logAuditEvent(supabaseAdmin, {
    actorId: callerId,
    ownerId: team.owner_id,
    action: "team_member.role_changed",
    resourceType: "team",
    resourceId: teamId,
    metadata: { target_user_id: userId, email: await emailOf(userId), from: before?.role ?? null, new_role: role },
  });

  return res.status(200).json({ ok: true });
}

async function remove(req: NextApiRequest, res: NextApiResponse, callerId: string) {
  const body = parseBody(removeSchema, req.body, res);
  if (!body) return;
  const { team_id: teamId, user_id: userId } = body;

  const team = await getTeam(teamId);
  if (!team) return res.status(404).json({ error: "Team not found" });

  const isOwner = team.owner_id === callerId;
  const isSelf = userId === callerId;
  const callerMembership = isOwner ? null : await getMembership(teamId, callerId);
  const targetMembership = await getMembership(teamId, userId);

  if (!targetMembership) return res.status(404).json({ error: "That user is not on this team" });

  const allowed =
    isOwner || // owner can remove anyone
    isSelf || // anyone can remove themselves (leave)
    (callerMembership?.role === "admin" && targetMembership.role !== "admin"); // admin can remove any non-admin role, not other admins

  if (!allowed) {
    return res.status(403).json({ error: "You don't have permission to remove this member" });
  }
  // Leaving is always open to them.
  if (!isOwner && !isSelf && (await turnsAway(supabaseAdmin, team, callerId))) return res.status(403).json({ error: NEEDS_TWO_STEP });

  const { error } = await supabaseAdmin.from("team_members").delete().eq("team_id", teamId).eq("user_id", userId);
  if (error) return respondInternalError(res, "team/members", error);

  await logAuditEvent(supabaseAdmin, {
    actorId: callerId,
    ownerId: team.owner_id,
    action: isSelf ? "team_member.left" : "team_member.removed",
    resourceType: "team",
    resourceId: teamId,
    metadata: isSelf ? null : { removed_user_id: userId, email: await emailOf(userId) },
  });

  return res.status(200).json({ ok: true });
}
