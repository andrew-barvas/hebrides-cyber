import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import ChainMapSection from "./ChainMapSection";
import type { ChainSet, ExploitChain } from "@/lib/exploitability/types";

const EID = "e1000000-0000-4000-8000-000000000001";
const fetchMock = vi.fn();
const reply = (status: number, json: unknown) => Promise.resolve(new Response(JSON.stringify(json), { status, headers: { "Content-Type": "application/json" } }));

const step = (checkId: string, title: string, gains: string[], host = "shop.example.com") => ({ checkId, host, title, gains, attackRefs: [], band: "likely", score: 70, narrative: "n" });
const FILE = step("exposure.exposed-file:env", "Settings file is public", ["mat.credential-material"]);
const ADMIN = step("webapp.magento-default-admin-path", "Admin page at its default address", ["impact.account-takeover"]);
const chain = (over: Partial<ExploitChain> = {}): ExploitChain =>
  ({ id: "chain-1", steps: [FILE, ADMIN], reaches: "impact.account-takeover", feasibility: 70, confidence: "high", brokenAt: null, truncatedAtScopeBoundary: false, ...over }) as ExploitChain;
const map = (over: Partial<ChainSet> = {}): ChainSet => ({
  chains: [chain()],
  chokepoints: [{ reaches: "impact.account-takeover", findings: [{ host: "shop.example.com", checkId: "exposure.exposed-file:env" }], chainsBroken: 1 }],
  truncated: false,
  modelVersion: "exp-v1",
  coverage: { checked: [{ host: "shop.example.com", assessedAt: "2026-12-20T09:00:00Z" }], withoutFindings: [], refused: [] },
  ...over,
});
const latest = (chainSet: ChainSet) => ({ engagementId: EID, latest: { id: "c1", chainSet, createdAt: "2026-12-21T09:00:00Z" } });
const show = (state: "in_window" | "closed" | "booked" = "in_window") => render(<ChainMapSection engagementId={EID} accessToken="tok" state={state} />);

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ChainMapSection", () => {
  it("leads with what to fix, then draws each path from the internet to its outcome", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map())));
    show();
    const fixes = within(await screen.findByRole("list", { name: "Fix these first" }));
    expect(fixes.getByText("Settings file is public")).toBeInTheDocument();
    expect(fixes.getByText(/closes the only open path to account takeover/)).toBeInTheDocument();
    const path = within(screen.getByRole("list", { name: "Path 1: account takeover" })).getAllByRole("listitem").map((li) => li.textContent);
    expect(path).toHaveLength(4);
    expect(path[0]).toContain("The public internet");
    expect(path[1]).toContain("Settings file is public");
    expect(path[1]).toContain("Could give credential material");
    expect(path[2]).toContain("Admin page at its default address");
    expect(path[3]).toContain("Account takeover");
  });

  it("says which condition closes a path, and doesn't count it as open", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map({ chains: [chain({ brokenAt: { step: 1, condition: "auth.none-observed" } })], chokepoints: [] }))));
    show();
    expect(await screen.findByText(/Closed at step 2/)).toHaveTextContent("No sign-in in front of it");
    expect(screen.getByText(/No open paths/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Fix these first" })).toBeNull();
  });

  it("says when a path would leave the agreed scope", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map({ chains: [chain({ truncatedAtScopeBoundary: true })], chokepoints: [] }))));
    show();
    expect(await screen.findByText(/needs something we didn't find in scope/)).toBeInTheDocument();
  });

  it("never lets an empty map read as safe: it names what it couldn't cover", async () => {
    const coverage = { checked: [], withoutFindings: ["new.example.com"], refused: [{ host: "old.example.com", reason: "domain_not_verified" as const }] };
    fetchMock.mockImplementation(() => reply(200, latest(map({ chains: [], chokepoints: [], coverage }))));
    show();
    expect(await screen.findByText(/doesn't prove there isn't one/)).toBeInTheDocument();
    expect(screen.getByText(/new\.example\.com/)).toBeInTheDocument();
    expect(screen.getByText(/old\.example\.com/)).toHaveTextContent("its ownership isn't verified");
  });

  it("reads a map stored before coverage was recorded", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map({ coverage: undefined, truncated: true }))));
    show();
    expect(await screen.findByText(/This map is incomplete/)).toBeInTheDocument();
  });

  it("works a map out on request, then shows it", async () => {
    fetchMock.mockImplementation((_u: string, init?: RequestInit) => (init?.method === "POST" ? reply(201, { id: "c2", chainSet: map(), refused: [] }) : reply(200, { engagementId: EID, latest: null })));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Map the attack paths" }));
    expect(await screen.findByRole("list", { name: "Path 1: account takeover" })).toBeInTheDocument();
    const post = fetchMock.mock.calls.find((c) => (c[1] as RequestInit).method === "POST")!;
    expect(post[0]).toBe("/api/exploitability/chains");
    expect(JSON.parse(String((post[1] as RequestInit).body))).toEqual({ engagementId: EID });
  });

  it("keeps the old map and says so when an update fails", async () => {
    fetchMock.mockImplementation((_u: string, init?: RequestInit) => (init?.method === "POST" ? reply(429, { error: "x" }) : reply(200, latest(map()))));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Update the map" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many updates in the last hour");
    expect(screen.getByRole("list", { name: "Path 1: account takeover" })).toBeInTheDocument();
  });

  it("stays readable once the engagement is closed, without offering an update", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map())));
    show("closed");
    expect(await screen.findByRole("list", { name: "Path 1: account takeover" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Update the map" })).toBeNull();
  });

  it("shows nothing before the scope is agreed, or without the plan for it", async () => {
    fetchMock.mockImplementation(() => reply(200, { engagementId: EID, latest: null }));
    const early = show("booked");
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(early.container).toBeEmptyDOMElement();
    fetchMock.mockReset().mockImplementation(() => reply(403, { error: "Tier A" }));
    const noPlan = show();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(noPlan.container).toBeEmptyDOMElement();
  });

  it("says plainly when it couldn't be loaded", async () => {
    fetchMock.mockImplementation(() => reply(500, { error: "x" }));
    show();
    expect(await screen.findByText("The attack path map couldn't be loaded. Refresh to try again.")).toBeInTheDocument();
  });

  it("shows ten paths at first, and the rest on request", async () => {
    fetchMock.mockImplementation(() => reply(200, latest(map({ chains: Array.from({ length: 13 }, (_, i) => chain({ id: `chain-${i}` })) }))));
    show();
    expect(await screen.findAllByRole("list", { name: /^Path / })).toHaveLength(10);
    fireEvent.click(screen.getByRole("button", { name: "Show 3 more" }));
    expect(screen.getAllByRole("list", { name: /^Path / })).toHaveLength(13);
  });
});
