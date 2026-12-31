// Team management — GET (your team, however you relate to it), POST (create
// a team), PATCH (require two-factor sign-in of everyone on it, or stop).
// Session-only, mirroring keys.ts/webhooks.ts: creating a team that shares
// your dashboard with someone else is an account-level write, not something an
// API key should be able to do.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { sendPlainEmail } from "@/lib/plainEmail";
import { checkRateLimit } from "@/lib/rateLimit";
import { hasTwoStep, membersWithoutTwoStep } from "@/lib/teamTwoStep";
import { recordNotice } from "@/lib/notices";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const MAX_TEAM_NAME_LENGTH = 60;

const createTeamSchema = z.object({
  name: z.string().min(1, "name is required").max(MAX_TEAM_NAME_LENGTH, `name must be ${MAX_TEAM_NAME_LENGTH} characters or fewer`),
});

/** Days until it applies, or null to stop asking. */
const twoStepSchema = z.object({ two_step_days: z.union([z.literal(0), z.literal(7), z.literal(14), z.literal(30), z.null()]) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Teams can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "GET") return getTeamInfo(res, caller.ownerId);
  if (req.method === "POST") return createTeam(req, res, caller.ownerId);
  if (req.method === "PATCH") return askForTwoStep(req, res, caller.ownerId);
  return res.status(405).json({ error: "Method not allowed" });
}

async function getTeamInfo(res: NextApiResponse, userId: string) {
  // "You have no team" and "nobody is on it" are only said when they were read.
  const unread = (error: { message: string }) => respondInternalError(res, "team", error, { publicMessage: "Could not load your team. Try again." });
  const { data: owned, error: ownedError } = await supabaseAdmin
    .from("teams")
    .select("id, name, created_at, two_step_required_from")
    .eq("owner_id", userId)
    .maybeSingle();

  if (ownedError) return unread(ownedError);

  let members: Array<{ user_id: string; email: string; role: string; joined_at: string; two_step: boolean }> = [];
  if (owned) {
    const { data: memberRows, error: memberError } = await supabaseAdmin
      .from("team_members")
      .select("user_id, role, joined_at")
      .eq("team_id", owned.id)
      .order("joined_at", { ascending: true });

    if (memberError) return unread(memberError);
    const userIds = (memberRows ?? []).map((m) => m.user_id);
    const { data: profiles } = userIds.length
      ? await supabaseAdmin.from("users").select("id, email").in("id", userIds)
      : { data: [] as Array<{ id: string; email: string }> };
    const emailById = new Map((profiles ?? []).map((p) => [p.id, p.email]));
    let without = new Set<string>();
    try {
      if (userIds.length) without = await membersWithoutTwoStep(supabaseAdmin, owned.id);
    } catch (err) {
      return unread(err as Error);
    }

    members = (memberRows ?? []).map((m) => ({
      user_id: m.user_id,
      email: emailById.get(m.user_id) ?? "(unknown)",
      role: m.role,
      joined_at: m.joined_at,
      two_step: !without.has(m.user_id),
    }));
  }

  // Teams this user belongs to as a member of someone else's team.
  const { data: membershipRows, error: membershipError } = await supabaseAdmin
    .from("team_members")
    .select("team_id, role, joined_at, teams(name, owner_id, two_step_required_from)")
    .eq("user_id", userId);

  if (membershipError) return unread(membershipError);
  const ownerIds = (membershipRows ?? [])
    .map((m) => (m.teams as unknown as { owner_id: string } | null)?.owner_id)
    .filter((id): id is string => Boolean(id));
  const { data: ownerProfiles } = ownerIds.length
    ? await supabaseAdmin.from("users").select("id, email").in("id", ownerIds)
    : { data: [] as Array<{ id: string; email: string }> };
  const ownerEmailById = new Map((ownerProfiles ?? []).map((p) => [p.id, p.email]));

  type JoinedTeam = { name: string; owner_id: string; two_step_required_from: string | null };
  let ready = true;
  try {
    if ((membershipRows ?? []).some((m) => (m.teams as unknown as JoinedTeam | null)?.two_step_required_from)) ready = await hasTwoStep(supabaseAdmin, userId);
  } catch (err) {
    return unread(err as Error);
  }

  const memberships = (membershipRows ?? []).map((m) => {
    const team = m.teams as unknown as JoinedTeam | null;
    return {
      team_id: m.team_id,
      team_name: team?.name ?? "(unknown team)",
      owner_email: team ? ownerEmailById.get(team.owner_id) ?? "(unknown)" : "(unknown)",
      role: m.role,
      joined_at: m.joined_at,
      two_step_required_from: team?.two_step_required_from ?? null,
      two_step_ready: ready,
    };
  });

  return res.status(200).json({
    owned_team: owned ? { id: owned.id, name: owned.name, created_at: owned.created_at, two_step_required_from: owned.two_step_required_from ?? null, members } : null,
    memberships,
  });
}

async function createTeam(req: NextApiRequest, res: NextApiResponse, userId: string) {
  // E-02 (docs/ENHANCEMENTS.md): team collaboration is advertised as Agency
  // only (docs/USER-GUIDE.md §3.7) but was enforced nowhere. Only gates
  // creation, not team.ts's GET — a downgraded owner/member should still be
  // able to see who they're teamed with.
  const gate = await planGate(supabaseAdmin, userId, "agency");
  if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
  if (gate === "denied") {
    return res.status(403).json({ error: "Team collaboration is an Agency-plan feature." });
  }

  const parsed = parseBody(createTeamSchema, req.body, res);
  if (!parsed) return;
  const teamName = parsed.name.trim();
  if (!teamName) return res.status(400).json({ error: "name is required" });

  const { data: existing, error: existingError } = await supabaseAdmin.from("teams").select("id").eq("owner_id", userId).maybeSingle();
  if (existingError) return respondInternalError(res, "team", existingError);
  if (existing) return res.status(400).json({ error: "You already have a team. Each account can own one team." });

  const { data, error } = await supabaseAdmin
    .from("teams")
    .insert({ name: teamName, owner_id: userId })
    .select("id, name, created_at")
    .single();

  if (error) return respondInternalError(res, "team", error);
  return res.status(201).json({ ...data, members: [] });
}

/**
 * The owner sets a date from which members need two-step sign-in. The owner
 * must use it themself first, so nobody asks for something they haven't tried.
 */
async function askForTwoStep(req: NextApiRequest, res: NextApiResponse, userId: string) {
  const body = parseBody(twoStepSchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(userId, "team-two-step", { max: 10, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later." });
  }
  const { data: team, error: teamError } = await supabaseAdmin.from("teams").select("id, name").eq("owner_id", userId).maybeSingle();
  if (teamError) return respondInternalError(res, "team", teamError);
  if (!team) return res.status(404).json({ error: "You don't have a team yet." });

  const from = body.two_step_days === null ? null : new Date(Date.now() + body.two_step_days * 86_400_000).toISOString();
  let without = new Set<string>();
  if (from) {
    try {
      if (!(await hasTwoStep(supabaseAdmin, userId))) return res.status(409).json({ error: "Turn on two-factor sign-in for your own account first." });
      without = await membersWithoutTwoStep(supabaseAdmin, team.id);
    } catch (err) {
      return respondInternalError(res, "team", err as Error);
    }
  }
  const { error } = await supabaseAdmin.from("teams").update({ two_step_required_from: from }).eq("id", team.id);
  if (error) return respondInternalError(res, "team", error);
  await logAuditEvent(supabaseAdmin, {
    actorId: userId,
    ownerId: userId,
    action: from ? "team.two_step_required" : "team.two_step_not_required",
    resourceType: "team",
    resourceId: team.id,
    metadata: from ? { from } : null,
  });
  return res.status(200).json({ two_step_required_from: from, told: from ? await tell(team.name, from, body.two_step_days === 0, [...without]) : 0, waiting: without.size });
}

/** How many of them were emailed. The rule is already set, and their account page shows it too. */
async function tell(teamName: string, from: string, now: boolean, userIds: string[]): Promise<number> {
  if (userIds.length === 0) return 0;
  const { data, error } = await supabaseAdmin.from("users").select("id, email").in("id", userIds);
  if (error) {
    console.error("[team] could not read who to tell about two-step sign-in:", error.message);
    return 0;
  }
  // The email turns addresses into links, and a team's name is the owner's own text.
  const name = teamName.replace(/https?:\/\//gi, "");
  const when = now ? "now" : `from ${new Date(from).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" })}`;
  const text = [
    `The owner of ${name} on Hebrides Cyber asks everyone on the team to use two-factor sign-in ${when}.`,
    `Your account doesn't have it yet. Until you set it up, you won't be able to see the team's scans and reports${now ? "" : " after that date"}. Your own account isn't affected.`,
    `It takes a couple of minutes with an authenticator app. Sign in and open your account page: ${SITE_URL}/account`,
  ].join("\n\n");
  // Each about the person's own account: the rule may already hide the team's.
  await Promise.all(userIds.map((id) => recordNotice(supabaseAdmin, { owner: id, kind: "two-factor", title: `Set up two-factor sign-in for ${name}`, path: "/account" })));
  const sent = await Promise.all(((data ?? []) as Array<{ email: string | null }>).map((u) => (u.email ? sendPlainEmail(u.email, `Set up two-factor sign-in for ${name}`, text) : false)));
  return sent.filter(Boolean).length;
}
