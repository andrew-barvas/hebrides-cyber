import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import WorkList from "./WorkList";

const SAM = { id: "sam", email: "sam@example.test", role: "developer" };
const base = { severity: "high", host: "app.example", reason: "High severity", state: "open", assignee: null, dueAt: null, overdue: false, ticket: null, score: 1 };
const TEST = { ...base, key: "test-t1", product: "test", id: "t1", checkId: null, title: "Broken access control", href: "/dashboard/engagements/g1", dueAt: "2026-12-20", overdue: true };
const SCAN = { ...base, key: "scan-1", product: "scan", id: null, checkId: "tls.old", title: "Old TLS", host: "shop.example", href: "/dashboard/scans/s1", ticket: { key: "SEC-1", url: "https://j.test/SEC-1" } };
const THREAT = { ...base, key: "threat-e1", product: "threat", id: "e1", checkId: null, title: "Big one", href: "/dashboard/threats/big-one" };
const body = (over = {}) => ({ items: [TEST, SCAN, THREAT], counts: { total: 3, scan: 1, threat: 1, test: 1, todo: 3, waiting: 0 }, matching: 3, page: 1, pages: 1, people: [{ id: "me", email: "me@example.test", role: "owner" }, SAM], me: "me", complete: true, couldNotCheck: [], ...over });

const calls: Array<{ url: string; method: string; body: unknown }> = [];
let list: unknown;
let write: { ok: boolean; status: number; body: unknown };
beforeEach(() => {
  calls.length = 0;
  list = body();
  write = { ok: true, status: 200, body: {} };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (method !== "GET") return { ok: write.ok, status: write.status, json: async () => write.body };
    return list ? { ok: true, status: 200, json: async () => list } : { ok: false, status: 500, json: async () => ({}) };
  });
});
afterEach(() => vi.unstubAllGlobals());

const writes = () => calls.filter((c) => c.method !== "GET");
const open = async () => {
  render(<WorkList token="tok" />);
  await screen.findByRole("link", { name: "Broken access control" });
  const rows = screen.getAllByRole("listitem");
  return { test: within(rows[0]), scan: within(rows[1]), threat: within(rows[2]) };
};

describe("software parts and lookalike domains", () => {
  const PART = { ...base, key: "software-p", product: "software", id: "part-1", checkId: null, title: "left-pad 1.0.0", href: "/dashboard/threats/software" };
  const LOOKALIKE = { ...base, key: "lookalike-l", product: "lookalike", id: "exmple.test", checkId: null, title: "exmple.test looks like yours", href: "/dashboard/assets#lookalikes" };
  it("can be given out, dated and ticketed, and a lookalike's standing is changed on its own page", async () => {
    list = body({ items: [PART, LOOKALIKE] });
    render(<WorkList token="tok" />);
    await screen.findByRole("link", { name: "left-pad 1.0.0" });
    const [part, lookalike] = screen.getAllByRole("listitem").map((r) => within(r));
    expect(part.getByText("Software part")).toBeInTheDocument();
    expect(lookalike.getByText("Lookalike domain")).toBeInTheDocument();
    const press = async (act: () => void) => {
      const n = writes().length;
      act();
      await waitFor(() => expect(writes()).toHaveLength(n + 1));
      await waitFor(() => expect(part.getByLabelText(/Who is fixing it/)).toBeEnabled());
      return writes()[n];
    };
    expect(await press(() => fireEvent.change(part.getByLabelText(/Where it stands/), { target: { value: "fixed" } }))).toMatchObject({ url: "/api/work/other", method: "PATCH", body: { kind: "software", subject: "part-1", status: "fixed" } });
    expect(await press(() => fireEvent.change(lookalike.getByLabelText(/Who is fixing it/), { target: { value: "sam" } }))).toMatchObject({ url: "/api/work/other", body: { kind: "lookalike", subject: "exmple.test", assignee: "sam" } });
    expect(await press(() => fireEvent.change(lookalike.getByLabelText(/Due date/), { target: { value: "2027-02-01" } }))).toMatchObject({ body: { kind: "lookalike", subject: "exmple.test", dueOn: "2027-02-01" } });
    expect(await press(() => fireEvent.click(part.getByRole("button", { name: "Create ticket" })))).toMatchObject({ url: "/api/work/other-ticket", method: "POST", body: { kind: "software", subject: "part-1" } });
    expect(lookalike.queryByLabelText(/Where it stands/)).toBeNull();
    expect(lookalike.getByRole("link", { name: /Update it/ })).toHaveAttribute("href", "/dashboard/assets#lookalikes");
  });
});

describe("letting a colleague see how to fix a test finding", () => {
  const SHARE = /see what this means and how to fix it/;
  it("is offered once it is theirs to fix, and sends the choice", async () => {
    list = body({ items: [{ ...TEST, assignee: SAM, shared: false }, { ...SCAN, assignee: SAM }, THREAT] });
    const r = await open();
    expect(r.scan.queryByLabelText(SHARE)).toBeNull();
    const box = r.test.getByLabelText(SHARE);
    expect(box).not.toBeChecked();
    fireEvent.click(box);
    await waitFor(() => expect(writes()).toMatchObject([{ url: "/api/work/test-finding", method: "PATCH", body: { id: "t1", share: true } }]));
  });
  it("isn't offered for nobody, or for yourself", async () => {
    list = body({ items: [TEST, { ...TEST, key: "test-t2", id: "t2", title: "Mine", assignee: { id: "me", email: "me@example.test" } }] });
    render(<WorkList token="tok" />);
    await screen.findByRole("link", { name: "Mine" });
    expect(screen.queryByLabelText(SHARE)).toBeNull();
  });
});

describe("WorkList", () => {
  it("shows all three kinds with where they came from, their date and ticket", async () => {
    const r = await open();
    expect(r.test.getByText("Penetration test")).toBeInTheDocument();
    expect(r.test.getByText("Overdue")).toBeInTheDocument();
    expect(r.scan.getByRole("link", { name: /SEC-1/ })).toHaveAttribute("href", "https://j.test/SEC-1");
    expect(r.threat.getByText("Threat")).toBeInTheDocument();
    expect(r.test.getByLabelText(/Due date/)).toHaveValue("2026-12-20");
    expect(r.scan.queryByLabelText(/Due date/)).toBeNull();
  });

  it("gives each kind to a person through its own route", async () => {
    const r = await open();
    for (const row of [r.test, r.scan, r.threat]) {
      const n = writes().length;
      fireEvent.change(row.getByLabelText(/Who is fixing/), { target: { value: "sam" } });
      await waitFor(() => expect(writes()).toHaveLength(n + 1));
      await waitFor(() => expect(row.getByLabelText(/Who is fixing/)).toBeEnabled());
    }
    expect(writes()).toEqual([
      { url: "/api/work/test-finding", method: "PATCH", body: { id: "t1", assignee: "sam" } },
      { url: "/api/findings/assign", method: "PUT", body: { items: [{ targetHost: "shop.example", checkId: "tls.old" }], assigneeId: "sam", titles: ["Old TLS"] } },
      { url: "/api/threats/exposures/e1", method: "PATCH", body: { assignee: "sam" } },
    ]);
  });

  it("marks each as fixed in its own product's words and steps, never as confirmed", async () => {
    const r = await open();
    for (const [row, sent] of [[r.test, 1], [r.scan, 1], [r.threat, 1]] as const) {
      const n = writes().length;
      fireEvent.change(row.getByLabelText(/Where it stands/), { target: { value: "fixed" } });
      await waitFor(() => expect(writes()).toHaveLength(n + sent));
      await waitFor(() => expect(row.getByLabelText(/Where it stands/)).toBeEnabled());
    }
    expect(writes().map((w) => w.body)).toEqual([{ id: "t1", status: "fixed" }, { targetHost: "shop.example", checkId: "tls.old", status: "awaiting_validation" }, { status: "patched_unverified" }]);
    expect(screen.queryByRole("option", { name: /Confirmed/ })).toBeNull();
  });

  it("says how to get a test finding marked as fixed checked, and only that one", async () => {
    list = body({ items: [{ ...TEST, state: "fixed_unchecked" }, { ...SCAN, state: "fixed_unchecked" }] });
    render(<WorkList token="tok" />);
    expect(await screen.findByRole("link", { name: "ask for one on the test's page" })).toHaveAttribute("href", "/dashboard/engagements/g1#retests");
    expect(screen.getAllByText(/Only a retest can confirm this/)).toHaveLength(1);
  });

  it("takes the middle step where a product's own rules need one", async () => {
    list = body({ items: [{ ...THREAT, state: "fixed_unchecked" }, { ...SCAN, state: "in_progress", fixFailed: true }] });
    render(<WorkList token="tok" />);
    await screen.findByRole("link", { name: "Big one" });
    const [threat, scan] = screen.getAllByRole("listitem").map((li) => within(li));
    expect(scan.getByText(/still found it/)).toBeInTheDocument();
    fireEvent.change(threat.getByLabelText(/Where it stands/), { target: { value: "open" } });
    await waitFor(() => expect(writes()).toHaveLength(2));
    await waitFor(() => expect(scan.getByLabelText(/Where it stands/)).toBeEnabled());
    fireEvent.change(scan.getByLabelText(/Where it stands/), { target: { value: "fixed" } });
    await waitFor(() => expect(writes()).toHaveLength(4));
    expect(writes().map((w) => (w.body as { status: string }).status)).toEqual(["in_progress", "open", "in_progress", "awaiting_validation"]);
  });

  it("sets a date and opens a ticket, then reloads the list", async () => {
    const r = await open();
    fireEvent.change(r.test.getByLabelText(/Due date/), { target: { value: "2027-01-05" } });
    await waitFor(() => expect(writes()).toHaveLength(1));
    await waitFor(() => expect(r.threat.getByRole("button", { name: /Create ticket/ })).toBeEnabled());
    fireEvent.click(r.threat.getByRole("button", { name: /Create ticket/ }));
    await waitFor(() => expect(writes()).toHaveLength(2));
    expect(writes().map((w) => [w.url, w.body])).toEqual([["/api/work/test-finding", { id: "t1", dueOn: "2027-01-05" }], ["/api/threats/exposures/e1/ticket", undefined]]);
    await waitFor(() => expect(calls.filter((c) => c.method === "GET").length).toBeGreaterThanOrEqual(3));
  });

  it("opens a scan finding's ticket on the scan that saw it", async () => {
    const full = body();
    list = { ...full, items: full.items.map((i) => (i.key === "scan-1" ? { ...i, ticket: null, ticketScanId: "saw-it" } : i)) };
    const r = await open();
    fireEvent.click(r.scan.getByRole("button", { name: /Create ticket/ }));
    await waitFor(() => expect(writes().map((w) => [w.url, w.body])).toEqual([["/api/scans/saw-it/create-ticket", { checkId: "tls.old" }]]));
  });

  it("shows why a change was refused", async () => {
    const r = await open();
    write = { ok: false, status: 409, body: { error: "No tracker is connected." } };
    fireEvent.click(r.test.getByRole("button", { name: /Create ticket/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No tracker is connected.");
  });

  it("filters by asking again", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Waiting for a check (0)" }));
    await waitFor(() => expect(calls.at(-1)!.url).toContain("view=waiting"));
    fireEvent.change(await screen.findByLabelText("Kind"), { target: { value: "test" } });
    await waitFor(() => expect(calls.at(-1)!.url).toContain("product=test"));
    fireEvent.change(screen.getByLabelText("Person"), { target: { value: "me" } });
    await waitFor(() => expect(calls.at(-1)!.url).toContain("assignee=me"));
  });

  it("never lets a part it couldn't read look like nothing to do", async () => {
    list = body({ items: [], matching: 0, complete: false, couldNotCheck: ["threat", "test"] });
    const { unmount } = render(<WorkList token="tok" />);
    expect(await screen.findByText(/couldn't read threats, penetration-test findings/)).toBeInTheDocument();
    expect(screen.queryByText("Nothing to do here.")).toBeNull();
    unmount();
    list = body({ items: [], matching: 0 });
    const second = render(<WorkList token="tok" />);
    expect(await screen.findByText("Nothing to do here.")).toBeInTheDocument();
    second.unmount();
    list = null;
    render(<WorkList token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load your work list");
  });
});
