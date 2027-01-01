import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import TeamSection from "./TeamSection";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe("TeamSection", () => {
  const fetchMock = vi.fn();
  beforeEach(() => vi.stubGlobal("fetch", fetchMock));
  afterEach(() => vi.unstubAllGlobals());

  it("gives a link to send, without saying whether the person has an account", async () => {
    fetchMock.mockReset().mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") return json({ invited: "pending", email: "sam@example.com", role: "member", inviteUrl: "https://www.hebridescyber.co.uk/join/abc" }, 201);
      if (url.startsWith("/api/team/invites")) return json({ invites: [] });
      if (url === "/api/team/access-review" || url === "/api/team/invite-domains") return json({ error: "not here" }, 503);
      return json({ owned_team: { id: "t1", name: "Harbour", created_at: "2026-11-01", members: [] }, memberships: [] });
    });
    render(<TeamSection token="tok" currentUserId="u1" />);
    expect(await screen.findByLabelText("Email to invite")).toHaveAccessibleDescription(/can see every site on this account/);
    fireEvent.change(await screen.findByLabelText("Email to invite"), { target: { value: "sam@example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Invite" }));
    expect(await screen.findByLabelText("Invitation link")).toHaveValue("https://www.hebridescyber.co.uk/join/abc");
    expect(screen.getByText(/Send sam@example.com this one-time link/)).toHaveTextContent("They join only if they accept");
    expect(screen.queryByText(/have an account yet/)).toBeNull();
  });

  it("lets the owner require two-factor sign-in, and shows who still needs it", async () => {
    let from: string | null = null;
    fetchMock.mockReset().mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "PATCH") {
        from = JSON.parse(String(init.body)).two_step_days === null ? null : "2999-01-01T00:00:00Z";
        return json({ two_step_required_from: from, told: 1, waiting: from ? 1 : 0 });
      }
      if (url.startsWith("/api/team/invites")) return json({ invites: [] });
      if (url === "/api/team/access-review" || url === "/api/team/invite-domains") return json({ error: "not here" }, 503);
      const members = [{ user_id: "m1", email: "sam@example.com", role: "member", joined_at: "j", two_step: false }, { user_id: "m2", email: "jo@example.com", role: "member", joined_at: "j", two_step: true }];
      return json({ owned_team: { id: "t1", name: "Harbour", created_at: "2026-11-01", two_step_required_from: from, members }, memberships: [] });
    });
    render(<TeamSection token="tok" currentUserId="u1" />);
    expect(await screen.findAllByText("No two-factor sign-in")).toHaveLength(1);
    fireEvent.change(screen.getByLabelText("Needed"), { target: { value: "30" } });
    fireEvent.click(screen.getByRole("button", { name: "Require it" }));
    expect(await screen.findByText(/Required from 1 January 2999/)).toHaveTextContent("1 still to set it up.");
    expect(screen.getByRole("status")).toHaveTextContent("We emailed 1 of the 1");
    fireEvent.click(screen.getByRole("button", { name: "Stop requiring it" }));
    expect(await screen.findByRole("button", { name: "Require it" })).toBeTruthy();
    expect(fetchMock.mock.calls.filter((c) => c[1]?.method === "PATCH").map((c) => JSON.parse(c[1].body))).toEqual([{ two_step_days: 30 }, { two_step_days: null }]);
  });

  it("says why the owner can't yet, and tells a member what's needed of them", async () => {
    fetchMock.mockReset().mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "PATCH") return json({ error: "Turn on two-factor sign-in for your own account first." }, 409);
      if (url.startsWith("/api/team/invites")) return json({ invites: [] });
      if (url === "/api/team/access-review" || url === "/api/team/invite-domains") return json({ error: "not here" }, 503);
      const joined = { team_id: "t2", team_name: "Pier", owner_email: "o@example.com", role: "member", joined_at: "j", two_step_required_from: "2026-01-01T00:00:00Z", two_step_ready: false };
      return json({ owned_team: { id: "t1", name: "Harbour", created_at: "2026-11-01", members: [] }, memberships: [joined, { ...joined, team_id: "t3", two_step_required_from: "2999-01-01T00:00:00Z" }, { ...joined, team_id: "t4", two_step_ready: true }] });
    });
    render(<TeamSection token="tok" currentUserId="u1" />);
    expect(await screen.findByText(/Set it up below to see its scans/)).toBeTruthy();
    expect(screen.getAllByText(/This team requires two-factor/)).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Require it" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("your own account first");
  });
});
