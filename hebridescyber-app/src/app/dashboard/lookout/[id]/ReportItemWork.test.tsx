import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { countItemWork } from "@/lib/lookoutItemCounts";
import type { ItemWork, ItemWorkList } from "@/lib/lookoutItemWork";
import { ReportItemWork, ReportWorkSummary, useReportWork } from "./ReportItemWork";

const PAT = "aaaaaaaa-0000-4000-8000-000000000002";
const item = (over: Partial<ItemWork> = {}): ItemWork => ({
  itemId: "i1", kind: "finding", state: "open", host: "shop.example.com", checkId: "tls.expired", status: "open", since: null, stillDetected: false,
  exposure: null, assignee: null, dueAt: null, overdue: false, ticket: null, ticketScanId: "scan-1", ...over,
});
const threat = (over: Partial<ItemWork> = {}) => item({ kind: "threat", status: null, ticketScanId: null, exposure: { id: "e1", status: "open", href: "/dashboard/threats/acme-vpn" }, ...over });
const list = (...items: ItemWork[]): ItemWorkList => ({ items, people: [{ id: PAT, email: "pat@example.com", role: "developer" }], couldNotCheck: [] });

let answer: ItemWorkList | null;
let refuse: string | null;
let calls: Array<{ method: string; url: string; body: unknown }>;
beforeEach(() => {
  refuse = null;
  calls = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const reply = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });
    if (method === "GET" && url.endsWith("/work")) return answer ? reply(200, answer) : reply(500, { error: "down" });
    if (method === "GET") return reply(200, { available: true, canAct: true, items: [] });
    calls.push({ method, url, body: JSON.parse(String(init.body)) });
    return refuse ? reply(409, { error: refuse }) : reply(200, { item: { status: "accepted_risk" } });
  });
});
afterEach(() => vi.unstubAllGlobals());

function Report() {
  const work = useReportWork("r1", "tok");
  const items = work.data && work.data !== "error" ? work.data.items : [];
  return (
    <>
      <ReportWorkSummary work={work} counts={countItemWork(items)} />
      {items.map((i) => (
        <ReportItemWork key={i.itemId} title="Certificate expired" item={i} work={work} token="tok" />
      ))}
    </>
  );
}
async function show(...items: ItemWork[]) {
  answer = list(...items);
  render(<Report />);
  await screen.findByText(/Where these stand today/);
}

describe("acting on a Lookout report's item", () => {
  it("assigns a finding, and shows the new state", async () => {
    await show(item());
    answer = list(item({ state: "assigned", assignee: { id: PAT, email: "pat@example.com" } }));
    fireEvent.change(screen.getByLabelText(/Who is fixing it/), { target: { value: PAT } });
    await screen.findByText("Assigned.");
    expect(calls).toEqual([{ method: "PUT", url: "/api/findings/assign", body: { items: [{ targetHost: "shop.example.com", checkId: "tls.expired" }], assigneeId: PAT, titles: ["Certificate expired"] } }]);
    expect(screen.getByLabelText(/Who is fixing it/)).toHaveValue(PAT);
  });

  it("raises a ticket from the scan that saw it, then links it", async () => {
    await show(item());
    answer = list(item({ ticket: { key: "OPS-4", url: "https://tracker.example/OPS-4" } }));
    fireEvent.click(screen.getByRole("button", { name: /Create ticket/ }));
    expect(await screen.findByRole("link", { name: /Ticket OPS-4/ })).toHaveAttribute("href", "https://tracker.example/OPS-4");
    expect(calls).toEqual([{ method: "POST", url: "/api/scans/scan-1/create-ticket", body: { checkId: "tls.expired" } }]);
    expect(screen.queryByRole("button", { name: /Create ticket/ })).toBeNull();
  });

  it("passes on why a change was refused", async () => {
    await show(item());
    refuse = "Connect a ticket tracker first.";
    fireEvent.click(screen.getByRole("button", { name: /Create ticket/ }));
    expect(await screen.findByText("Connect a ticket tracker first.")).toBeInTheDocument();
  });

  it("accepts a risk only with a reason", async () => {
    await show(item());
    fireEvent.click(screen.getByRole("button", { name: /Accept the risk/ }));
    expect(screen.getByText(/It isn't a fix/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Move" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Being replaced in March" } });
    answer = list(item({ state: "risk_accepted", status: "accepted_risk" }));
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    await waitFor(() => expect(calls[0]).toMatchObject({ method: "PUT", url: "/api/findings/status", body: { status: "accepted_risk", reason: "Being replaced in March" } }));
    // Decided: nobody is asked to fix it, but it can be reopened or talked about.
    await waitFor(() => expect(screen.queryByLabelText(/Who is fixing it/)).toBeNull());
    expect(screen.getByText(/1 with the risk accepted/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Status and comments/ })).toBeInTheDocument();
  });

  it("opens the comments", async () => {
    await show(item());
    fireEvent.click(screen.getByRole("button", { name: /Status and comments/ }));
    expect(await screen.findByLabelText("Add a comment")).toBeInTheDocument();
  });

  it("works a threat in Threat Watch, and sends risk decisions to its own page", async () => {
    await show(threat());
    fireEvent.change(screen.getByLabelText(/Where it stands/), { target: { value: "in_progress" } });
    await screen.findByText("Updated.");
    fireEvent.change(screen.getByLabelText(/Who is fixing it/), { target: { value: PAT } });
    await screen.findByText("Assigned.");
    fireEvent.click(screen.getByRole("button", { name: /Create ticket/ }));
    await screen.findByText("Ticket created.");
    expect(calls).toEqual([
      { method: "PATCH", url: "/api/threats/exposures/e1", body: { status: "in_progress" } },
      { method: "PATCH", url: "/api/threats/exposures/e1", body: { assignee: PAT } },
      { method: "POST", url: "/api/threats/exposures/e1/ticket", body: {} },
    ]);
    expect(screen.queryByRole("button", { name: /Accept the risk/ })).toBeNull();
    expect(screen.getByRole("link", { name: /ask to accept the risk/ })).toHaveAttribute("href", "/dashboard/threats/acme-vpn");
  });

  it("doesn't offer a patched threat a step its tracker refuses", async () => {
    await show(threat({ state: "fixed_unchecked", exposure: { id: "e1", status: "patched_unverified", href: "/x" } }));
    expect(screen.queryByRole("option", { name: "Not started" })).toBeNull();
  });

  it("shows a confirmed fix with nothing left to press, and says what it can't follow", async () => {
    await show(item({ kind: "closed", state: "confirmed_fixed", status: null, since: "2026-12-10T08:00:00Z" }), item({ itemId: "i2", kind: "unknown", state: null, status: null }), item({ itemId: "i3", kind: "renamed", state: null, status: null }));
    expect(screen.getByText("Confirmed fixed")).toBeInTheDocument();
    expect(screen.getByText(/10 Dec 2026/)).toBeInTheDocument();
    expect(screen.queryAllByRole("button")).toHaveLength(0);
    expect(screen.getByText(/We don't hold a live record/)).toBeInTheDocument();
    expect(screen.getByText(/under another check's name/)).toBeInTheDocument();
    expect(screen.getByText(/1 confirmed fixed, 2 we can't follow here/)).toBeInTheDocument();
  });

  it("names what is missing when the team or tickets couldn't be read", async () => {
    answer = { ...list(item()), people: [], couldNotCheck: ["people", "tickets"] };
    render(<Report />);
    expect(await screen.findByText(/We couldn't read your team or your tickets just now/)).toBeInTheDocument();
  });

  it("says so when today's state can't be read", async () => {
    answer = null;
    await act(async () => void render(<Report />));
    expect(await screen.findByText("We couldn't read where these stand now")).toBeInTheDocument();
    expect(screen.getByText(/The report below is complete/)).toBeInTheDocument();
  });
});
