import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";

const { getSessionMock } = vi.hoisted(() => ({ getSessionMock: vi.fn() }));
vi.mock("@/lib/auth", () => ({ getSession: getSessionMock }));
vi.mock("next/navigation", () => ({ useParams: () => ({ token: "tok-1" }) }));

import JoinTeamPage from "./page";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe("the team invitation page", () => {
  const fetchMock = vi.fn();
  const sent = () => fetchMock.mock.calls.map(([, init]) => JSON.parse(init.body));

  beforeEach(() => {
    fetchMock.mockReset().mockResolvedValueOnce(json({ teamName: "Harbour Digital", role: "auditor" }));
    getSessionMock.mockReset().mockResolvedValue({ access_token: "session" });
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("asks before joining, then joins on Accept", async () => {
    render(<JoinTeamPage />);
    const button = await screen.findByRole("button", { name: "Accept" });
    expect(screen.getByText("Harbour Digital")).toBeInTheDocument();
    expect(sent()).toEqual([{ token: "tok-1", action: "view" }]);
    fetchMock.mockResolvedValueOnce(json({ joined: true, teamName: "Harbour Digital", role: "auditor" }));
    fireEvent.click(button);
    expect(await screen.findByText(/You've joined/)).toBeInTheDocument();
    expect(sent()[1]).toEqual({ token: "tok-1", action: "accept" });
  });

  it("sends someone who still needs two-factor sign-in to set it up", async () => {
    fetchMock.mockReset().mockResolvedValueOnce(json({ teamName: "Harbour Digital", role: "member", needsTwoStep: true }));
    render(<JoinTeamPage />);
    const button = await screen.findByRole("button", { name: "Accept" });
    expect(screen.getByText(/requires two-factor sign-in/)).toHaveTextContent("after you accept");
    fetchMock.mockResolvedValueOnce(json({ joined: true, teamName: "Harbour Digital", role: "member", needsTwoStep: true }));
    fireEvent.click(button);
    expect(await screen.findByRole("link", { name: "Open your account page" })).toHaveAttribute("href", "/account");
  });

  it("declines without joining", async () => {
    render(<JoinTeamPage />);
    fetchMock.mockResolvedValueOnce(json({ declined: true, teamName: "Harbour Digital" }));
    fireEvent.click(await screen.findByRole("button", { name: "Decline" }));
    expect(await screen.findByText(/You've declined/)).toBeInTheDocument();
    expect(sent()[1]).toEqual({ token: "tok-1", action: "decline" });
  });

  it("says why an invitation can't be used", async () => {
    fetchMock.mockReset().mockResolvedValueOnce(json({ error: "This invitation has expired. Ask for a new one." }, 403));
    render(<JoinTeamPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("expired");
    expect(screen.queryByRole("button", { name: "Accept" })).toBeNull();
  });

  it("offers sign-in and sign-up to someone signed out, both coming back here", async () => {
    getSessionMock.mockResolvedValue(null);
    render(<JoinTeamPage />);
    expect(await screen.findByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/login?redirect=%2Fjoin%2Ftok-1");
    expect(screen.getByRole("link", { name: "Create an account" })).toHaveAttribute("href", "/signup?redirect=%2Fjoin%2Ftok-1");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
