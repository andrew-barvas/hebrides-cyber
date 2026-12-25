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
      return json({ owned_team: { id: "t1", name: "Harbour", created_at: "2026-11-01", members: [] }, memberships: [] });
    });
    render(<TeamSection token="tok" currentUserId="u1" />);
    fireEvent.change(await screen.findByLabelText("Email to invite"), { target: { value: "sam@example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Invite" }));
    expect(await screen.findByLabelText("Invitation link")).toHaveValue("https://www.hebridescyber.co.uk/join/abc");
    expect(screen.getByText(/Send sam@example.com this one-time link/)).toHaveTextContent("They join only if they accept");
    expect(screen.queryByText(/have an account yet/)).toBeNull();
  });
});
