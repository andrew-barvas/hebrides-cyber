import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NO_VULN_FILTER } from "@/lib/threatWatch/vulnFilter";

const session = vi.hoisted(() => ({ token: "tok" as string | null }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { auth: { getSession: async () => ({ data: { session: session.token ? { access_token: session.token } : null } }) } } }));
import SavedSearches from "./SavedSearches";

const EXCHANGE = { ...NO_VULN_FILTER, q: "exchange" };
let saved: Array<{ id: string; query: string; send_to: string }>;
let channels: { pro: boolean; slack: boolean; teams: boolean; webhooks: boolean };
let refuse: string | null;
beforeEach(() => {
  session.token = "tok";
  saved = [];
  channels = { pro: true, slack: true, teams: false, webhooks: false };
  refuse = null;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
    if (refuse) return reply(500, { error: refuse });
    if (init?.method === "POST") {
      saved = [...saved, { id: "s1", query: JSON.parse(String(init.body)).query, send_to: "email" }];
      return reply(201, { search: saved[saved.length - 1], onlyClose: saved[saved.length - 1].query.includes("exchnage") });
    }
    if (init?.method === "DELETE") {
      saved = saved.filter((s) => !url.endsWith(s.id));
      return reply(200, { ok: true });
    }
    if (init?.method === "PATCH") {
      saved = saved.map((s) => ({ ...s, send_to: JSON.parse(String(init.body)).send_to }));
      return reply(200, { search: saved[0] });
    }
    return reply(200, { searches: saved, channels });
  }));
});
afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("saved threat searches", () => {
  it("asks a visitor to sign in, and brings them back to the same search", async () => {
    session.token = null;
    render(<SavedSearches filter={EXCHANGE} />);
    expect(await screen.findByRole("link", { name: "Have an account? Sign in to save this search" })).toHaveAttribute("href", "/login?redirect=%2Fthreats%3Fq%3Dexchange");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("tells a visitor how to follow, with no link until they search, unless an email sent them", async () => {
    session.token = null;
    const { unmount } = render(<SavedSearches filter={NO_VULN_FILTER} />);
    expect(await screen.findByText(/^To get new ones by email, search for a product/)).toBeInTheDocument();
    expect(screen.queryByRole("link")).toBeNull();
    unmount();
    window.history.replaceState(null, "", "/threats#saved-searches");
    render(<SavedSearches filter={NO_VULN_FILTER} />);
    expect(await screen.findByRole("link", { name: "Sign in to change your saved searches" })).toHaveAttribute("href", "/login?redirect=%2Fthreats%23saved-searches");
  });

  it("saves this search, lists it in words, and stops it", async () => {
    render(<SavedSearches filter={EXCHANGE} />);
    await userEvent.click(await screen.findByRole("button", { name: "Email me new ones" }));
    expect(await screen.findByRole("link", { name: '"exchange"' })).toHaveAttribute("href", "/threats?q=exchange");
    expect(screen.getByRole("status")).toHaveTextContent("Saved. We'll email you when something new matches, once a day at most.");
    expect(screen.queryByRole("button", { name: "Email me new ones" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: 'Stop updates for "exchange"' }));
    await waitFor(() => expect(screen.queryByRole("link", { name: '"exchange"' })).toBeNull());
  });

  it("warns about a spelling that only nearly matches", async () => {
    render(<SavedSearches filter={{ ...NO_VULN_FILTER, q: "exchnage" }} />);
    await userEvent.click(await screen.findByRole("button", { name: "Email me new ones" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("nothing matches that spelling exactly"));
  });

  it("doesn't offer to save what narrows nothing", async () => {
    saved = [{ id: "s1", query: "?q=exchange", send_to: "email" }];
    render(<SavedSearches filter={{ ...NO_VULN_FILTER, days: "7" }} />);
    await screen.findByRole("link", { name: '"exchange"' });
    expect(screen.queryByRole("button", { name: "Email me new ones" })).toBeNull();
  });

  it("sends one to a channel you've connected, and offers no other", async () => {
    saved = [{ id: "s1", query: "?q=exchange", send_to: "email" }];
    render(<SavedSearches filter={NO_VULN_FILTER} />);
    const where = await screen.findByRole("combobox", { name: 'Send "exchange" to' });
    expect(screen.getByRole("option", { name: "Teams (not connected)" })).toBeDisabled();
    expect(screen.getByRole("link", { name: "Connect a channel" })).toHaveAttribute("href", "/dashboard/integrations");
    await userEvent.selectOptions(where, "slack");
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent('New threats for "exchange" now go to Slack, after each update of the list.'));
    expect(where).toHaveValue("slack");
  });

  it("says when a channel has gone and we email instead", async () => {
    saved = [{ id: "s1", query: "?q=exchange", send_to: "teams" }];
    render(<SavedSearches filter={NO_VULN_FILTER} />);
    expect(await screen.findByText("Teams isn't connected, so we email you instead.")).toBeInTheDocument();
  });

  it("offers only email below Pro, and says what Pro adds", async () => {
    channels = { pro: false, slack: false, teams: false, webhooks: false };
    saved = [{ id: "s1", query: "?q=exchange", send_to: "email" }];
    render(<SavedSearches filter={NO_VULN_FILTER} />);
    expect(await screen.findByRole("link", { name: "Pro plan" })).toHaveAttribute("href", "/pricing");
    expect(screen.queryByRole("combobox")).toBeNull();
  });

  it("says when they couldn't be loaded", async () => {
    refuse = "Could not load or save your searches. Try again.";
    render(<SavedSearches filter={EXCHANGE} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(refuse);
  });
});
