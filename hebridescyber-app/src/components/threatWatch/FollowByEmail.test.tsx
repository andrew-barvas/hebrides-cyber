import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NO_VULN_FILTER } from "@/lib/threatWatch/vulnFilter";
import FollowByEmail from "./FollowByEmail";
import FollowLink from "./FollowLink";

const TOKEN = "11111111-2222-4333-8444-555555555555";
const CISCO = { ...NO_VULN_FILTER, vendor: "Cisco" };
let answer: () => Response;
const calls = () => vi.mocked(fetch).mock.calls.map(([url, init]) => [url, JSON.parse(String(init?.body))]);
beforeEach(() => {
  answer = () => new Response(JSON.stringify({ ok: true }), { status: 202 });
  vi.stubGlobal("fetch", vi.fn(async () => answer()));
});
afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("following without an account", () => {
  it("names the maker, asks for an address and says to check for the link", async () => {
    render(<FollowByEmail filter={CISCO} />);
    await userEvent.click(screen.getByRole("button", { name: "Follow Cisco" }));
    await userEvent.type(screen.getByLabelText("Email me new threats for Cisco"), "ann@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Send the link" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Check your email for a link to start the emails about Cisco.");
    expect(calls()).toEqual([["/api/threat-follows", { email: "ann@example.test", query: "?vendor=Cisco" }]]);
  });

  it("offers a narrower view as it is, and nothing until there is something to follow", () => {
    const { rerender } = render(<FollowByEmail filter={{ ...CISCO, status: "exploited" }} />);
    expect(screen.getByRole("button", { name: "Follow these by email" })).toBeInTheDocument();
    rerender(<FollowByEmail filter={{ ...CISCO, days: "7", sort: "name" }} />);
    expect(screen.getByRole("button", { name: "Follow Cisco" })).toBeInTheDocument();
    rerender(<FollowByEmail filter={{ ...NO_VULN_FILTER, days: "7" }} />);
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says why it was refused, and keeps the address", async () => {
    answer = () => new Response(JSON.stringify({ error: "email: Enter a valid email address." }), { status: 400 });
    render(<FollowByEmail filter={CISCO} />);
    await userEvent.click(screen.getByRole("button", { name: "Follow Cisco" }));
    await userEvent.type(screen.getByLabelText(/Email me/), "ann@example.test{Enter}");
    expect(await screen.findByRole("alert")).toHaveTextContent(/^Enter a valid email address\.$/);
    expect(screen.getByLabelText(/Email me/)).toHaveValue("ann@example.test");
  });
});

describe("the page the links open", () => {
  const open = (hash: string) => {
    window.history.replaceState(null, "", `/threats/follow${hash}`);
    render(<FollowLink />);
  };

  it("does nothing until the button is pressed", async () => {
    answer = () => new Response(JSON.stringify({ following: "Cisco" }));
    open(`#confirm=${TOKEN}`);
    const button = await screen.findByRole("button", { name: "Start the emails" });
    expect(fetch).not.toHaveBeenCalled();
    await userEvent.click(button);
    expect(await screen.findByRole("status")).toHaveTextContent("We'll email you when something new is listed for Cisco.");
    expect(calls()).toEqual([["/api/threat-follows/confirm", { token: TOKEN }]]);
  });

  it("stops one, or all of them", async () => {
    open(`#stop=${TOKEN}`);
    await userEvent.click(await screen.findByRole("button", { name: "Stop all of them" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Stopped.");
    expect(calls()).toEqual([["/api/threat-follows/stop", { token: TOKEN, all: true }]]);
  });

  it("says when a link is broken or has expired", async () => {
    answer = () => new Response(JSON.stringify({ error: "This link has expired or was stopped." }), { status: 404 });
    open("#confirm=half");
    expect(await screen.findByText(/That link isn't complete/)).toBeInTheDocument();
    window.location.hash = `#confirm=${TOKEN}`;
    await userEvent.click(await screen.findByRole("button", { name: "Start the emails" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("expired");
  });
});
