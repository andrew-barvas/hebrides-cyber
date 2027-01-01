import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TestTickets } from "./TestTickets";

const jira = { provider: "jira", destination: "project SEC", autoCloseEnabled: false };
const row = (state: string, over = {}) => ({ id: state, title: `Finding ${state}`, host: "app.example", severity: "high", state, key: "SEC-1", url: "https://team.atlassian.net/browse/SEC-1", failedAt: null, ...over });
let view: Record<string, unknown>;
let sent: Array<{ url: string; method: string; body: unknown }>;
let answer: { status: number; json: unknown } | null;

beforeEach(() => {
  view = { on: false, tracker: jira, toMake: 3, tickets: [], canChange: true };
  sent = [];
  answer = null;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    if (init.method) sent.push({ url, method: init.method, body: JSON.parse(String(init.body)) });
    const r = init.method && answer ? answer : { status: 200, json: view };
    return new Response(JSON.stringify(r.json), { status: r.status });
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const show = () => render(<TestTickets engagementId="e1" accessToken="t" />);

describe("TestTickets", () => {
  it("says who can read a ticket and how many it makes, before it makes any", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Turn on tickets" }));
    expect(screen.getByText(/Anyone who can see that tracker can read/)).toBeInTheDocument();
    expect(sent).toEqual([]);
    view = { ...view, on: true, toMake: 0 };
    fireEvent.click(screen.getByRole("button", { name: "Make 3 tickets and turn on" }));
    await screen.findByRole("button", { name: "Turn off tickets" });
    expect(sent).toEqual([{ url: "/api/engagements/e1/tickets", method: "PUT", body: { on: true, making: 3 } }]);
  });

  it("shows the new number when it changed in the meantime", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Turn on tickets" }));
    answer = { status: 409, json: { error: "The number of findings has changed. Check it and choose again.", toMake: 4 } };
    view = { ...view, toMake: 4 };
    fireEvent.click(screen.getByRole("button", { name: "Make 3 tickets and turn on" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("number of findings has changed");
    expect(await screen.findByRole("button", { name: "Make 4 tickets and turn on" })).toBeInTheDocument();
  });

  it("points at Integrations when no tracker is connected", async () => {
    view.tracker = null;
    show();
    expect(await screen.findByRole("link", { name: "Integrations" })).toHaveAttribute("href", "/dashboard/integrations");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says where each ticket has got to, and never calls a closed one fixed", async () => {
    view = { ...view, on: true, tickets: [row("ready"), row("open"), row("fixed"), row("elsewhere"), row("waiting", { key: null, url: null, failedAt: "2026-12-31T10:00:00Z" })] };
    show();
    expect(await screen.findByText("Ticket closed: ready for retest")).toBeInTheDocument();
    expect(screen.getByText(/doesn't count as fixed until we test it again/)).toBeInTheDocument();
    expect(screen.getByText("Ticket open")).toBeInTheDocument();
    expect(screen.getByText("Fixed: a retest confirmed it")).toBeInTheDocument();
    expect(screen.getByText(/isn't in the tracker you have connected now/)).toBeInTheDocument();
    expect(screen.getByText(/didn't take it last time/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "SEC-1" })[0]).toHaveAttribute("href", "https://team.atlassian.net/browse/SEC-1");
  });

  it("lets them make one again after they've looked for it", async () => {
    view = { ...view, on: true, tickets: [row("unsure", { key: null, url: null })] };
    show();
    fireEvent.click(await screen.findByRole("button", { name: "It isn't there: make it again" }));
    await waitFor(() => expect(sent).toEqual([{ url: "/api/work/ticket", method: "POST", body: { id: "unsure" } }]));
  });

  it("gives an admin the facts and no buttons", async () => {
    view = { ...view, on: true, canChange: false, tickets: [row("unsure", { key: null, url: null })] };
    show();
    await screen.findByText("Finding unsure");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says so when it couldn't be loaded", async () => {
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 500 }));
    show();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});
