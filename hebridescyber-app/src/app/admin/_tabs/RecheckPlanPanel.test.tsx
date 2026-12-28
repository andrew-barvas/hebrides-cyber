import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import RecheckPlanPanel from "./RecheckPlanPanel";

const EID = "e1000000-0000-4000-8000-000000000001";
const fetchMock = vi.fn();
const reply = (status: number, json: unknown) => Promise.resolve(new Response(JSON.stringify(json), { status, headers: { "Content-Type": "application/json" } }));

const gates = (failed: string[] = []) => ["authorization_current", "window_open"].map((id) => ({ id, pass: !failed.includes(id), reason: failed.includes(id) ? `${id} is missing.` : "fine" }));
const item = (over: Record<string, unknown>) => ({
  checkId: "exposure.exposed-file:/x", host: "a.test", title: "Public settings file", assessment: { score: 70, band: "likely", confidence: "medium", nonIntrusive: false, modelVersion: "m" }, gates: gates(),
  applicableValidator: "info_disclosure_recheck", wouldSettle: ["data.sensitive-in-response"], budget: { maxRequests: 1 }, destructiveRisk: "none", outcomeClasses: [], blockedBy: null, recommendation: "validate", ...over,
});
const sim = (items: unknown[], over: Record<string, unknown> = {}) => ({
  id: "s1", status: "planned", createdAt: "2026-12-10T12:00:00Z", statusChangedAt: null, refused: [],
  plan: { engagementId: EID, generatedAt: "2026-12-10T12:00:00Z", items, totals: { validate: 1, noValidationNeeded: 0, cannotValidate: 0, blocked: 0, maxRequests: 1 }, omitted: 0, modelVersion: "m" }, ...over,
});
const show = (state: "in_window" | "closed" = "in_window") => render(<RecheckPlanPanel engagementId={EID} state={state} token="tok" />);

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("RecheckPlanPanel", () => {
  it("groups findings by what to do, with what a re-check would settle and send", async () => {
    fetchMock.mockImplementation(() => reply(200, { simulation: sim([item({}), item({ checkId: "tls.weak-protocol", title: "Old TLS", recommendation: "cannot_validate", blockedBy: "no_validator", budget: { maxRequests: 0 }, wouldSettle: [] })]) }));
    show();
    expect(await screen.findByRole("heading", { name: "Worth re-checking (1)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "No safe re-check exists (1)" })).toBeInTheDocument();
    expect(screen.getByText(/Would settle: sensitive data already returned/i)).toBeInTheDocument();
    expect(screen.getByText(/at most 1 request in total/)).toBeInTheDocument();
  });

  it("lists every check in the way of a blocked finding, not just the first", async () => {
    fetchMock.mockImplementation(() => reply(200, { simulation: sim([item({ recommendation: "blocked", blockedBy: "authorization_current", gates: gates(["authorization_current", "window_open"]) })]) }));
    show();
    expect(await screen.findByText("authorization_current is missing.")).toBeInTheDocument();
    expect(screen.getByText("window_open is missing.")).toBeInTheDocument();
  });

  it("makes a plan, and says what it couldn't cover", async () => {
    fetchMock.mockImplementation((_u: string, init?: RequestInit) =>
      init?.method === "POST" ? reply(201, { simulation: sim([], { refused: [{ host: "b.test", reason: "domain_not_verified" }] }), withoutFindings: ["c.test"], incomplete: true }) : reply(200, { simulation: null }),
    );
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Plan re-checks" }));
    expect(await screen.findByText(/Nothing to plan for c\.test/)).toBeInTheDocument();
    expect(screen.getByText(/b\.test was left out/)).toBeInTheDocument();
    expect(screen.getByText(/more findings than one plan can read/)).toBeInTheDocument();
  });

  it("records the review, and reloads", async () => {
    let status = "planned";
    fetchMock.mockImplementation((_u: string, init?: RequestInit) => {
      if (init?.method === "PATCH") {
        status = "accepted";
        return reply(200, { status });
      }
      return reply(200, { simulation: sim([item({})], { status }) });
    });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Mark as reviewed" }));
    expect(await screen.findByText(/Reviewed/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Mark as reviewed" })).toBeNull());
    const patch = fetchMock.mock.calls.find((c) => (c[1] as RequestInit)?.method === "PATCH")!;
    expect(patch[0]).toBe("/api/admin/exploit-simulations/s1");
    expect(JSON.parse(String((patch[1] as RequestInit).body))).toEqual({ status: "accepted" });
  });

  it("offers no new plan once testing has ended, and shows a failure in words", async () => {
    fetchMock.mockImplementation(() => reply(200, { simulation: null }));
    show("closed");
    expect(await screen.findByRole("button", { name: "Plan re-checks" })).toBeDisabled();
    fetchMock.mockImplementation(() => reply(500, { error: "down" }));
    show();
    expect(await screen.findByText(/Couldn't load the re-check plan: down/)).toBeInTheDocument();
  });
});
