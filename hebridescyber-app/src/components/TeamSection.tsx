"use client";

import { useCallback, useEffect, useState } from "react";
import TeamAccessReview from "@/components/TeamAccessReview";
import TeamInviteDomains from "@/components/TeamInviteDomains";
import TeamTwoStep from "@/components/TeamTwoStep";

type TeamRole = "admin" | "developer" | "auditor" | "member";
type Member = { user_id: string; email: string; role: TeamRole; joined_at: string; two_step?: boolean };
type OwnedTeam = { id: string; name: string; created_at: string; two_step_required_from?: string | null; members: Member[] };
type Membership = { team_id: string; team_name: string; owner_email: string; role: TeamRole; joined_at: string; two_step_required_from?: string | null; two_step_ready?: boolean };

// Q4 #18 (docs/24-FEATURE-EXPANSION-SPEC.md) — shown next to the role select
// so "developer" and "auditor" aren't cryptic labels; the API routes
// (src/lib/teamAccess.ts) are what actually enforce this, not this UI.
const ROLE_LABELS: Record<TeamRole, string> = {
  member: "Member (view only)",
  auditor: "Auditor (view only, plus exec/compliance views)",
  developer: "Developer (can replay scans, retest findings, create tickets; on Agency, work with your clients)",
  admin: "Admin (all a developer can do, and invite or remove members)",
};

export default function TeamSection({ token, currentUserId }: { token: string; currentUserId: string }) {
  const [ownedTeam, setOwnedTeam] = useState<OwnedTeam | null>(null);
  const [memberships, setMemberships] = useState<Membership[]>([]);
  /** When the team was read, to tell whether its two-factor date has passed. */
  const [readAt, setReadAt] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [teamName, setTeamName] = useState("");
  const [creating, setCreating] = useState(false);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<TeamRole>("member");
  const [inviting, setInviting] = useState(false);
  /** The one-time link to send the person just invited (migration 074). */
  const [inviteLink, setInviteLink] = useState<{ email: string; url: string } | null>(null);
  const [pendingInvites, setPendingInvites] = useState<Array<{ id: string; email: string; role: string; expires_at: string }>>([]);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/team", { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not load team");
      setReadAt(Date.now());
      setOwnedTeam(body.owned_team);
      setMemberships(body.memberships ?? []);
      if (body.owned_team?.id) {
        // Best-effort: an admin-less member can't list invites, and that's fine.
        const inv = await fetch(`/api/team/invites?team_id=${encodeURIComponent(body.owned_team.id)}`, { headers: { Authorization: `Bearer ${token}` } });
        if (inv.ok) setPendingInvites(((await inv.json()) as { invites?: typeof pendingInvites }).invites ?? []);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    load();
  }, [load]);

  async function createTeam(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError(null);
    try {
      const res = await fetch("/api/team", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name: teamName }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not create team");
      setTeamName("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCreating(false);
    }
  }

  async function invite(e: React.FormEvent) {
    e.preventDefault();
    if (!ownedTeam) return;
    setInviting(true);
    setError(null);
    try {
      const res = await fetch("/api/team/members", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ team_id: ownedTeam.id, email: inviteEmail, role: inviteRole }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not create the invitation");
      setInviteLink(body.invited === "pending" && body.inviteUrl ? { email: body.email, url: body.inviteUrl } : null);
      setInviteEmail("");
      setInviteRole("member");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setInviting(false);
    }
  }

  async function cancelInvite(id: string) {
    if (!ownedTeam) return;
    setError(null);
    const res = await fetch("/api/team/invites", {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ team_id: ownedTeam.id, id }),
    });
    if (!res.ok) setError(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "Could not cancel the invitation");
    await load();
  }

  async function changeRole(userId: string, role: TeamRole) {
    if (!ownedTeam) return;
    setError(null);
    try {
      const res = await fetch("/api/team/members", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ team_id: ownedTeam.id, user_id: userId, role }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not change role");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function removeMember(teamId: string, userId: string) {
    setError(null);
    try {
      const res = await fetch("/api/team/members", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ team_id: teamId, user_id: userId }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not remove member");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 className="mb-4 font-mono text-xs text-cybermuted uppercase tracking-wide">// team</h2>

      <p className="mb-4 text-xs text-cybertext/50 leading-relaxed">
        Share your scans, reports, and monitored targets with colleagues,
        read-only — they see the same security posture you do, without your
        login. Billing, API keys, and webhooks stay private to you.
      </p>

      {error && <p className="mb-3 text-xs text-red-400" role="alert">{error}</p>}

      {loading ? (
        <p className="font-mono text-xs text-cybermuted">// loading…</p>
      ) : (
        <>
          {!ownedTeam && (
            <form onSubmit={createTeam} className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                maxLength={60}
                value={teamName}
                onChange={(e) => setTeamName(e.target.value)}
                placeholder="Team name (e.g. Acme Security)"
                className="min-w-0 w-full sm:min-w-[200px] flex-1 rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors"
              />
              <button
                type="submit"
                disabled={creating || !teamName.trim()}
                className="rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg shadow-glowsm hover:opacity-90 disabled:opacity-40 transition-opacity"
              >
                {creating ? "Creating…" : "Create team"}
              </button>
            </form>
          )}

          {ownedTeam && (
            <div>
              <p className="mb-3 text-sm font-medium text-cybertext/80">{ownedTeam.name}</p>

              <form onSubmit={invite} className="mb-4 flex flex-wrap gap-2">
                <input
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  aria-label="Email to invite"
                  aria-describedby="invite-sees"
                  placeholder="colleague@example.com"
                  className="min-w-0 w-full sm:min-w-[200px] flex-1 rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors"
                />
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as TeamRole)}
                  className="w-full sm:w-auto rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext focus:border-neon focus:outline-hidden transition-colors"
                >
                  {(["member", "auditor", "developer", "admin"] as const).map((role) => (
                    <option key={role} value={role}>{ROLE_LABELS[role]}</option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={inviting || !inviteEmail.trim()}
                  className="rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg shadow-glowsm hover:opacity-90 disabled:opacity-40 transition-opacity"
                >
                  {inviting ? "Inviting…" : "Invite"}
                </button>
              </form>
              <p id="invite-sees" className="-mt-2 mb-4 text-xs text-cybermuted">
                Everyone you invite can see every site on this account. To share results with one client, send them a report instead.
              </p>
              {inviteLink && (
                <div className="mb-4 rounded-md border border-neon/30 bg-neon/10 p-3 text-sm">
                  <p className="text-cybertext">
                    Send {inviteLink.email} this one-time link. They join only if they accept. It works for that address only and expires in 14 days.
                  </p>
                  <label htmlFor="invite-link" className="sr-only">Invitation link</label>
                  <input id="invite-link" readOnly value={inviteLink.url} onFocus={(e) => e.currentTarget.select()} className="mt-2 w-full rounded-md border border-cyberborder bg-cyberbg px-2 py-1 font-mono text-xs text-cybertext" />
                </div>
              )}
              {pendingInvites.length > 0 && (
                <div className="mb-4">
                  <h4 className="text-sm font-semibold text-cybertext">Pending invitations</h4>
                  <ul className="mt-1 space-y-1 text-sm">
                    {pendingInvites.map((i) => (
                      <li key={i.id} className="flex flex-wrap items-center gap-2">
                        <span className="break-all text-cybertext">{i.email}</span>
                        <span className="text-xs text-cybermuted">{i.role}, expires {new Date(i.expires_at).toLocaleDateString("en-GB")}</span>
                        <button type="button" onClick={() => cancelInvite(i.id)} className="text-xs font-semibold text-danger hover:underline">
                          Cancel
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="mb-4 -mt-2 text-xs text-cybermuted">
                You get a one-time link to send them. Nobody joins until they accept it.
              </p>

              {ownedTeam.members.length === 0 ? (
                <p className="text-xs text-cybermuted">No members yet — it&apos;s just you.</p>
              ) : (
                <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
                  {ownedTeam.members.map((m) => (
                    <li key={m.user_id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                      <div>
                        <p className="text-sm text-cybertext/80 break-all">{m.email}</p>
                        {m.two_step === false && <p className="text-xs text-cybermuted">No two-factor sign-in</p>}
                      </div>
                      <div className="flex shrink-0 items-center gap-3">
                        <select
                          value={m.role}
                          onChange={(e) => changeRole(m.user_id, e.target.value as TeamRole)}
                          className="rounded-sm border border-cyberborder bg-cyberbg px-2 py-1 text-xs text-cybertext/70 focus:border-neon focus:outline-hidden transition-colors"
                        >
                          <option value="member">Member</option>
                          <option value="auditor">Auditor</option>
                          <option value="developer">Developer</option>
                          <option value="admin">Admin</option>
                        </select>
                        <button
                          onClick={() => removeMember(ownedTeam.id, m.user_id)}
                          className="text-xs text-cybermuted hover:text-red-400 transition-colors"
                        >
                          Remove
                        </button>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              <TeamInviteDomains token={token} emails={ownedTeam.members.map((m) => m.email)} />
              <TeamTwoStep token={token} readAt={readAt} from={ownedTeam.two_step_required_from ?? null} waiting={ownedTeam.members.filter((m) => m.two_step === false).length} onChange={load} />
              <TeamAccessReview token={token} team={ownedTeam.members.map((m) => `${m.user_id}:${m.role}:${m.two_step}`).join()} />
            </div>
          )}

          {memberships.length > 0 && (
            <div className={ownedTeam ? "mt-5 pt-5 border-t border-cyberborder" : ""}>
              <p className="mb-2 text-xs font-semibold text-cybertext/50 uppercase tracking-wide">
                Teams you&apos;ve joined
              </p>
              <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
                {memberships.map((m) => (
                  <li key={m.team_id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                    <div>
                      <p className="text-sm text-cybertext/80">{m.team_name}</p>
                      <p className="text-xs text-cybermuted">
                        owned by {m.owner_email} · {m.role}
                      </p>
                      {m.two_step_required_from && !m.two_step_ready && (
                        <p className="mt-1 text-xs text-warning">
                          {Date.parse(m.two_step_required_from) <= readAt
                            ? "This team requires two-factor sign-in. Set it up below to see its scans and reports."
                            : `This team requires two-factor sign-in from ${new Date(m.two_step_required_from).toLocaleDateString("en-GB")}. Set it up below before then.`}
                        </p>
                      )}
                    </div>
                    <button
                      onClick={() => removeMember(m.team_id, currentUserId)}
                      className="text-xs text-cybermuted hover:text-red-400 transition-colors"
                    >
                      Leave
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </section>
  );
}
