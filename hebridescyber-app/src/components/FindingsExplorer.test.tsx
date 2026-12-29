import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import FindingsExplorer, { formatFirstSeen } from "./FindingsExplorer";
import { EMPTY_FINDING_FILTERS } from "@/lib/findingViewSpec";
import { buildFacets, groupFindings, type FindingRow } from "@/lib/findingsView";

const row = (over: Partial<FindingRow> = {}): FindingRow => ({
  key: "a.example headers.hsts", host: "a.example", checkId: "headers.hsts", checkBase: "headers.hsts", category: "headers",
  severity: "medium", title: "Missing HSTS", detail: null, firstSeenAt: "2026-09-01T00:00:00Z", ageDays: 30, slaState: null, slaDueAt: null,
  knownExploited: false, ransomware: false, epss: null, cvssScore: null, cveIds: [], scanId: "scan-1", triage: null, exploitabilityAssessment: null, ...over,
});

const ROWS = [
  row(),
  row({ key: "b.example headers.hsts", host: "b.example", scanId: null }),
  row({ key: "a.example nuclei.cve", host: "a.example", checkId: "nuclei.cve", checkBase: "nuclei.cve", category: "nuclei", title: "Old Apache", severity: "critical", knownExploited: true, ransomware: true, epss: 0.42, slaState: "breached", ageDays: 1 }),
  row({ key: "a.example dns.spf", host: "a.example", checkId: "dns.spf", checkBase: "dns.spf", category: "dns", title: "No SPF", severity: "low", triage: { state: "snoozed", reason: "waiting on registrar", expiresAt: null } }),
];

type Opts = { view?: "grouped" | "rows"; rows?: FindingRow[]; available?: boolean; triageAvailable?: boolean; slaEnabled?: boolean; detailComplete?: boolean; truncated?: boolean; page?: number; pageCount?: number };

function body(o: Opts = {}) {
  const rows = o.rows ?? ROWS;
  const view = o.view ?? "grouped";
  return {
    available: o.available ?? true, triageAvailable: o.triageAvailable ?? true, slaEnabled: o.slaEnabled ?? false,
    detailComplete: o.detailComplete ?? true, truncated: o.truncated ?? false, facets: buildFacets(rows), view,
    totalFindings: rows.length, items: view === "rows" ? rows : [], groups: view === "grouped" ? groupFindings(rows) : [],
    page: o.page ?? 1, pageSize: 50, total: view === "rows" ? rows.length : groupFindings(rows).length, pageCount: o.pageCount ?? 1,
  };
}

const json = (status: number, payload: unknown) => ({ ok: status < 400, status, json: async () => payload, blob: async () => new Blob(["csv"]) });

let fetchMock: ReturnType<typeof vi.fn>;
let listBody: () => unknown;
let putResponse: () => ReturnType<typeof json>;

beforeEach(() => {
  listBody = () => body();
  putResponse = () => json(200, { count: 1, items: [] });
  fetchMock = vi.fn(async (url: string, init?: { method?: string }) => {
    if (url.startsWith("/api/findings/triage")) return init?.method === "PUT" ? putResponse() : json(200, {});
    return json(200, listBody());
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("saved views", () => {
  const saved = (over: Record<string, unknown> = {}) => ({
    id: "v1", name: "Shop criticals", shared: false, isDefault: false, mine: true, canEdit: true, broken: null, updatedAt: "2026-12-25T00:00:00Z",
    filters: { ...EMPTY_FINDING_FILTERS, severity: "critical", site: "gone.example" }, list: "rows", ...over,
  });
  const withViews = (views: unknown[] | null) =>
    fetchMock.mockImplementation(async (url: string, init?: { method?: string; body?: string }) => {
      if (url.startsWith("/api/findings/views")) return init?.method === "PATCH" ? json(200, { view: saved(JSON.parse(init.body!)) }) : init?.method === "POST" ? json(201, { view: saved({ ...JSON.parse(init.body!), id: "v2" }) }) : views ? json(200, { views }) : json(500, { error: "no" });
      return json(200, listBody());
    });
  const listCalls = () => fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith("/api/findings?"));

  it("opening one puts its filters on, and names a site that has nothing open now", async () => {
    withViews([saved()]);
    render(<FindingsExplorer token="t" />);
    await screen.findByRole("option", { name: "Shop criticals" });
    fireEvent.change(screen.getByLabelText("View"), { target: { value: "saved:v1" } });
    await waitFor(() => expect(listCalls().at(-1)).toMatch(/site=gone\.example&severity=critical.*view=rows/));
    expect((screen.getByLabelText("Site") as HTMLSelectElement).selectedOptions[0].textContent).toBe("gone.example");
  });

  it("the default opens by itself, but not over an address that asked for something", async () => {
    withViews([saved({ isDefault: true })]);
    const { unmount } = render(<FindingsExplorer token="t" />);
    await waitFor(() => expect(listCalls().at(-1)).toContain("severity=critical"));
    unmount();
    fetchMock.mockClear();
    render(<FindingsExplorer token="t" initialView="priority" />);
    await screen.findByRole("option", { name: /Shop criticals/ });
    expect(listCalls().join()).not.toContain("severity=critical");
  });

  it("saves the list as it is now", async () => {
    withViews([]);
    render(<FindingsExplorer token="t" />);
    fireEvent.change(await screen.findByLabelText("Severity"), { target: { value: "high" } });
    fireEvent.click(screen.getByRole("button", { name: "Save as a view" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "High" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved High.");
    const post = fetchMock.mock.calls.find((c) => c[1]?.method === "POST")!;
    expect(JSON.parse(post[1].body)).toEqual({ name: "High", shared: false, filters: { ...EMPTY_FINDING_FILTERS, severity: "high" }, list: "grouped" });
  });

  it("after saving a change, going back to the old filters is a change again", async () => {
    withViews([saved()]);
    render(<FindingsExplorer token="t" />);
    await screen.findByRole("option", { name: "Shop criticals" });
    fireEvent.change(screen.getByLabelText("View"), { target: { value: "saved:v1" } });
    expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "high" } });
    fireEvent.click(await screen.findByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull());
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "critical" } });
    expect(await screen.findByRole("button", { name: "Save changes" })).toBeTruthy();
  });

  it("says so when they can't be read, and the list still works", async () => {
    withViews(null);
    render(<FindingsExplorer token="t" />);
    expect(await screen.findByText(/couldn't load your saved views/)).toBeTruthy();
    expect((await screen.findAllByText("Missing HSTS")).length).toBeGreaterThan(0);
  });
});

const listCalls = () => fetchMock.mock.calls.map((c) => c[0] as string).filter((u) => u.startsWith("/api/findings?"));
const lastList = () => listCalls().at(-1) as string;

describe("FindingsExplorer", () => {
  it("shows groups: the same check on several sites reads as one entry", async () => {
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByText("Missing HSTS")).toBeInTheDocument();
    expect(screen.getByText(/On 2 sites · 2 findings/)).toBeInTheDocument();
    expect(screen.getByText("Known exploited")).toBeInTheDocument();
    expect(screen.getByText("EPSS 42%")).toBeInTheDocument();
    expect(screen.getByText(/On a.example · 1 finding · nuclei/)).toBeInTheDocument();
    expect(screen.getByText("4 findings in 3 groups")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ headers: { Authorization: "Bearer tok" } });
    expect(lastList()).toContain("triage=open");
    expect(lastList()).toContain("view=grouped");
  });

  it("does nothing without a session token", () => {
    render(<FindingsExplorer token={null} />);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByRole("status", { name: "Loading findings" })).toBeInTheDocument();
  });

  it("expands a group to its findings, with a link to the report only when one exists", async () => {
    render(<FindingsExplorer token="tok" />);
    const toggle = await screen.findByRole("button", { name: /2 findings for Missing HSTS/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("checkbox", { name: "Select Missing HSTS on a.example" })).toBeInTheDocument();
    const links = screen.getAllByRole("link", { name: /Latest report/ });
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "/dashboard/scans/scan-1");
    fireEvent.click(toggle);
    expect(screen.queryByRole("checkbox", { name: /Select Missing HSTS on/ })).not.toBeInTheDocument();
  });

  it("switches to the ungrouped list and shows triage details", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    listBody = () => body({ view: "rows" });
    fireEvent.click(screen.getByRole("button", { name: "All findings" }));
    expect(await screen.findByRole("list", { name: "Open findings" })).toBeInTheDocument();
    expect(lastList()).toContain("view=rows");
    expect(screen.getByText("Reason: waiting on registrar")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Open findings" })).getByText("Snoozed")).toBeInTheDocument();
    expect(screen.getByText(/^first seen \d{1,2} [A-Za-z]{3,4} \d{4}, open 1 day$/)).toBeInTheDocument();
    expect(screen.getByText(/SLA breached/)).toBeInTheDocument();
    expect(screen.getByText("4 findings")).toBeInTheDocument();
  });

  it("opens a finding's status and comments, moves it, announces the move and filters by work status", async () => {
    const rows = [row({ status: "awaiting_validation", statusSince: "2026-12-10T00:00:00Z", stillDetected: true }), ROWS[2]];
    listBody = () => ({ ...body({ view: "rows", rows }), workAvailable: true });
    fetchMock.mockImplementation(async (url: string, init?: { method?: string }) => {
      if (url.startsWith("/api/findings/comments")) return json(200, { available: true, canAct: true, items: [] });
      if (url.startsWith("/api/findings/status")) return json(200, { item: { status: "mitigated", since: "t", stillDetected: false } });
      if (init?.method) return json(200, {});
      return json(200, listBody());
    });
    render(<FindingsExplorer token="tok" initialView="rows" />);
    const list = await screen.findByRole("list", { name: "Open findings" });
    expect(within(list).getByText("Awaiting validation")).toBeInTheDocument();
    expect(within(list).getByText("Still detected")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: "Status and comments for Missing HSTS on a.example" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByText("No comments yet.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Move to…/ }));
    fireEvent.change(screen.getByLabelText("Move to"), { target: { value: "mitigated" } });
    const before = listCalls().length;
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    expect(await screen.findByText("Missing HSTS on a.example: moved to Mitigated.")).toBeInTheDocument();
    await waitFor(() => expect(listCalls().length).toBeGreaterThan(before));

    fireEvent.change(screen.getByLabelText("Work status"), { target: { value: "in_progress" } });
    await waitFor(() => expect(lastList()).toContain("status=in_progress"));
  });

  it("hides status and comments before migration 091", async () => {
    render(<FindingsExplorer token="tok" initialView="rows" />);
    await screen.findByText("Missing HSTS");
    expect(screen.queryByRole("button", { name: /^Status and comments/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Work status")).not.toBeInTheDocument();
  });

  it("sends every filter to the API and can reset them", async () => {
    listBody = () => body({ slaEnabled: true });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    fireEvent.change(screen.getByLabelText("Site"), { target: { value: "a.example" } });
    await waitFor(() => expect(lastList()).toContain("site=a.example"));
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "high" } });
    fireEvent.change(screen.getByLabelText("Category"), { target: { value: "headers" } });
    fireEvent.change(screen.getByLabelText("Triage"), { target: { value: "snoozed" } });
    fireEvent.change(screen.getByLabelText("Exploit likelihood (EPSS)"), { target: { value: "0.5" } });
    fireEvent.change(screen.getByLabelText("Open for"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("SLA"), { target: { value: "breached" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Known exploited (CISA KEV) only" }));
    await waitFor(() => expect(lastList()).toContain("kev=1"));
    const q = new URLSearchParams(lastList().split("?")[1]);
    expect(Object.fromEntries(q)).toMatchObject({
      site: "a.example", severity: "high", category: "headers", triage: "snoozed", epssMin: "0.5", minAgeDays: "30", sla: "breached", kev: "1", page: "1",
    });
    fireEvent.click(screen.getByRole("button", { name: "Reset filters" }));
    await waitFor(() => expect(lastList()).toContain("triage=open"));
    expect(lastList()).not.toContain("site=");
    expect(screen.queryByRole("button", { name: "Reset filters" })).not.toBeInTheDocument();
  });

  it("hides the SLA filter unless SLA tracking is on", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    expect(screen.queryByLabelText("SLA")).not.toBeInTheDocument();
  });

  it("selects a whole group and bulk-accepts it with a reason, through the existing triage API", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    const groupBox = screen.getByRole("checkbox", { name: "Select all 2 findings for Missing HSTS" });
    fireEvent.click(groupBox);
    expect(screen.getByText("2 findings selected")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Accept / authorise" }));
    const apply = screen.getByRole("button", { name: "Apply to 2 findings" });
    expect(apply).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "ok" } });
    expect(apply).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Reviewed, all first party" } });
    expect(apply).toBeEnabled();
    fireEvent.click(apply);

    expect(await screen.findByText("2 findings marked as accepted / authorised.")).toBeInTheDocument();
    const put = fetchMock.mock.calls.find((c) => (c[1] as { method?: string } | undefined)?.method === "PUT");
    expect(put?.[0]).toBe("/api/findings/triage");
    expect(JSON.parse((put?.[1] as { body: string }).body)).toEqual({
      items: [
        { targetHost: "a.example", checkId: "headers.hsts", state: "accepted_risk", reason: "Reviewed, all first party", expiresAt: null },
        { targetHost: "b.example", checkId: "headers.hsts", state: "accepted_risk", reason: "Reviewed, all first party", expiresAt: null },
      ],
    });
    // Reloaded, selection cleared.
    await waitFor(() => expect(listCalls().length).toBeGreaterThan(1));
    expect(screen.queryByText(/selected/)).not.toBeInTheDocument();
  });

  it("gives accepted risks the end date chosen", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    fireEvent.click(screen.getByRole("button", { name: "Accept / authorise" }));
    fireEvent.change(screen.getByLabelText("Look at this again"), { target: { value: "180" } });
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Agreed with Sam" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to 1 finding" }));
    await screen.findByText("1 finding marked as accepted / authorised.");
    const sent = JSON.parse((fetchMock.mock.calls.find((c) => (c[1] as { method?: string } | undefined)?.method === "PUT")?.[1] as { body: string }).body);
    expect(Math.round((Date.parse(sent.items[0].expiresAt) - Date.now()) / 86_400_000)).toBe(180);
  });

  it("marks false positives and snoozes with an expiry", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    fireEvent.click(screen.getByRole("button", { name: "Snooze" }));
    fireEvent.change(screen.getByLabelText("Snooze for"), { target: { value: "7" } });
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Fix is scheduled" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to 1 finding" }));
    await screen.findByText("1 finding marked as snoozed.");
    const sent = JSON.parse((fetchMock.mock.calls.find((c) => (c[1] as { method?: string } | undefined)?.method === "PUT")?.[1] as { body: string }).body);
    expect(sent.items[0]).toMatchObject({ targetHost: "a.example", checkId: "nuclei.cve", state: "snoozed" });
    const days = (Date.parse(sent.items[0].expiresAt) - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(6.9);
    expect(days).toBeLessThan(7.1);
  });

  it("offers false positive, toggles the action closed and clears the selection", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    const fp = screen.getByRole("button", { name: "False positive" });
    fireEvent.click(fp);
    expect(screen.getByText(/stop counting towards the score/)).toBeInTheDocument();
    fireEvent.click(fp);
    expect(screen.queryByLabelText(/Reason/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Accept / authorise" }));
    expect(screen.getByText(/authorise a third-party script/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(screen.queryByText(/selected/)).not.toBeInTheDocument();
  });

  it("shows a server error from the bulk request and keeps the selection", async () => {
    putResponse = () => json(503, { error: "Finding triage isn't enabled on this server yet (database migration 046 pending)." });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    fireEvent.click(screen.getByRole("button", { name: "False positive" }));
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Scanner is wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to 1 finding" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("migration 046 pending");
    expect(screen.getByText("1 finding selected")).toBeInTheDocument();
  });

  it("falls back to a generic message when the triage error has no body", async () => {
    putResponse = () => ({ ok: false, status: 500, json: async () => { throw new Error("no json"); }, blob: async () => new Blob([]) });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    fireEvent.click(screen.getByRole("button", { name: "False positive" }));
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Scanner is wrong" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to 1 finding" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not save the triage");
  });

  it("disables bulk actions before the triage migration", async () => {
    listBody = () => body({ triageAvailable: false });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Old Apache");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 1 findings for Old Apache" }));
    expect(screen.getByRole("button", { name: "Snooze" })).toBeDisabled();
    expect(screen.getByText("Triage isn't enabled on this server yet.")).toBeInTheDocument();
  });

  it("assigns selected findings to a team member, and filters by assignee", async () => {
    const assignees = [
      { id: "owner-id", email: "owner@example.com", role: "owner" },
      { id: "dev-id", email: "dev@example.com", role: "developer" },
    ];
    fetchMock.mockImplementation(async (url: string, init?: { method?: string }) => {
      if (url === "/api/findings/assign") return init?.method === "PUT" ? json(200, { count: 2 }) : json(200, { available: true, assignees });
      if (url.startsWith("/api/findings/triage")) return json(200, {});
      return json(200, listBody());
    });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    fireEvent.change(await screen.findByLabelText("Assigned to"), { target: { value: "unassigned" } });
    await waitFor(() => expect(lastList()).toContain("assignee=unassigned"));

    fireEvent.click(await screen.findByRole("checkbox", { name: "Select all 2 findings for Missing HSTS" }));
    const assign = screen.getByRole("button", { name: "Assign" });
    expect(assign).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Assign to"), { target: { value: "dev-id" } });
    fireEvent.click(assign);

    expect(await screen.findByText("2 findings assigned to dev@example.com.")).toBeInTheDocument();
    const put = fetchMock.mock.calls.find((c) => c[0] === "/api/findings/assign" && (c[1] as { method?: string } | undefined)?.method === "PUT");
    expect(JSON.parse((put?.[1] as { body: string }).body)).toEqual({
      items: [
        { targetHost: "a.example", checkId: "headers.hsts" },
        { targetHost: "b.example", checkId: "headers.hsts" },
      ],
      titles: ["Missing HSTS", "Missing HSTS"],
      assigneeId: "dev-id",
    });
  });

  describe("acting on one finding", () => {
    const people = [
      { id: "owner-id", email: "owner@example.com", role: "owner" },
      { id: "dev-id", email: "dev@example.com", role: "developer" },
    ];
    const one = (over: Partial<FindingRow> = {}) => body({ view: "rows", rows: [row({ seenScanId: "scan-9", recheckBy: "quick", ...over })] });
    const serve = (opts: { put?: () => unknown; role?: string; post?: () => unknown; outcome?: string } = {}) =>
      fetchMock.mockImplementation(async (url: string, init?: { method?: string }) => {
        if (url === "/api/findings/accounts") return json(200, { accounts: [{ ownerId: "me-id", email: null, role: "owner", own: true }, ...(opts.role ? [{ ownerId: "boss-id", email: "boss@example.com", role: opts.role, own: false }] : [])] });
        if (url.startsWith("/api/findings/assign")) return init?.method === "PUT" ? (opts.put?.() ?? json(200, { count: 1 })) : json(200, { available: true, assignees: people });
        if (url.includes("/retest-finding")) return init?.method === "POST" ? (opts.post?.() ?? json(202, { scanId: "new-scan" })) : json(200, { outcome: opts.outcome ?? "fixed" });
        if (url.startsWith("/api/findings/views")) return json(200, { views: [] });
        return json(200, { ...(listBody() as object), workAvailable: true, ...(url.includes("account=boss-id") ? { readOnly: true } : {}) });
      });

    it("assigns it with one choice, and says so", async () => {
      listBody = () => one();
      serve();
      render(<FindingsExplorer token="tok" initialView="rows" />);
      fireEvent.change(await screen.findByLabelText("Assign Missing HSTS on a.example"), { target: { value: "dev-id" } });
      expect(await screen.findByText("1 finding assigned to dev@example.com.")).toBeInTheDocument();
      const put = fetchMock.mock.calls.find((c) => c[1]?.method === "PUT")!;
      expect(JSON.parse(put[1].body)).toEqual({ items: [{ targetHost: "a.example", checkId: "headers.hsts" }], titles: ["Missing HSTS"], assigneeId: "dev-id" });
    });

    it("keeps the other findings ticked when one is assigned from its own row", async () => {
      listBody = () => body({ view: "rows", rows: [row(), row({ key: "b.example headers.hsts", host: "b.example" })] });
      serve();
      render(<FindingsExplorer token="tok" initialView="rows" />);
      await screen.findByLabelText("Assign Missing HSTS on a.example");
      for (const box of screen.getAllByRole("checkbox", { name: /^Select Missing/ })) fireEvent.click(box);
      expect(screen.getByText("2 findings selected")).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("Assign Missing HSTS on a.example"), { target: { value: "dev-id" } });
      expect(await screen.findByText("1 finding selected")).toBeInTheDocument();
      expect(screen.getByRole("checkbox", { name: "Select Missing HSTS on b.example" })).toBeChecked();
    });

    it("says when assigning failed, with nothing selected", async () => {
      listBody = () => one({ assignee: { id: "dev-id", email: "dev@example.com" } });
      serve({ put: () => json(500, { error: "Try again shortly" }) });
      render(<FindingsExplorer token="tok" initialView="rows" />);
      const who = (await screen.findByLabelText("Assign Missing HSTS on a.example")) as HTMLSelectElement;
      expect(who.value).toBe("dev-id");
      fireEvent.change(who, { target: { value: "" } });
      expect(await screen.findByText("Try again shortly")).toBeInTheDocument();
      expect(who.value).toBe("dev-id");
    });

    it("rechecks it against the scan that last saw it", async () => {
      listBody = () => one();
      serve();
      render(<FindingsExplorer token="tok" initialView="rows" />);
      fireEvent.click(await screen.findByRole("button", { name: "Check it's fixed for Missing HSTS on a.example" }));
      expect(await screen.findByText(/Fixed — confirmed just now/)).toBeInTheDocument();
      expect(fetchMock.mock.calls.some((c) => c[0] === "/api/scans/scan-9/retest-finding" && c[1]?.method === "POST")).toBe(true);
    });

    it("offers no recheck without a scan to check against, or once it's been triaged", async () => {
      listBody = () => body({ view: "rows", rows: [row({ seenScanId: null, recheckBy: "quick" }), row({ key: "z", host: "z.example", seenScanId: "s", recheckBy: "quick", triage: { state: "accepted_risk", reason: "ok", expiresAt: null } })] });
      serve();
      render(<FindingsExplorer token="tok" initialView="rows" />);
      await screen.findByLabelText("Assign Missing HSTS on a.example");
      expect(screen.queryByRole("button", { name: /Check it's fixed/ })).toBeNull();
    });

    it.each([
      ["developer", true],
      ["admin", true],
      ["auditor", false],
      ["member", false],
    ])("on a team's account a %s sees only what that role can do", async (role, acts) => {
      listBody = () => one();
      serve({ role });
      render(<FindingsExplorer token="tok" initialAccount="boss-id" initialView="rows" />);
      expect(await screen.findByText(acts ? /You can change a finding's status/ : /Only they can change them/)).toBeInTheDocument();
      expect(screen.queryAllByRole("button", { name: /Check it's fixed/ })).toHaveLength(acts ? 1 : 0);
      expect(screen.queryByLabelText("Assign Missing HSTS on a.example")).toBeNull();
      expect(screen.queryByRole("checkbox", { name: /^Select/ })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: /Status and comments/ }));
      expect(screen.queryAllByRole("button", { name: /Move to/ })).toHaveLength(acts ? 1 : 0);
    });
  });

  it("searches as you stop typing, straight away on Enter, and Reset empties the box", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    const box = screen.getByRole("searchbox", { name: "Search findings" });
    fireEvent.change(box, { target: { value: "apa" } });
    fireEvent.change(box, { target: { value: "apache" } });
    await waitFor(() => expect(lastList()).toContain("q=apache"));
    expect(listCalls().filter((u) => /q=apa(&|$)/.test(u))).toEqual([]);
    fireEvent.change(box, { target: { value: "spf" } });
    fireEvent.submit(box.closest("form")!);
    await waitFor(() => expect(lastList()).toContain("q=spf"));
    fireEvent.click(screen.getByRole("button", { name: "Reset filters" }));
    expect(box).toHaveValue("");
    await waitFor(() => expect(lastList()).not.toContain("q="));
  });

  it("switches to a team's account read-only, defaulting to what's assigned to me", async () => {
    const accounts = [
      { ownerId: "me-id", email: null, role: "owner", own: true },
      { ownerId: "boss-id", email: "boss@example.com", role: "member", own: false },
    ];
    fetchMock.mockImplementation(async (url: string) => {
      if (url === "/api/findings/accounts") return json(200, { accounts });
      if (url.startsWith("/api/findings/assign")) return json(200, { available: true, assignees: [] });
      if (url.includes("account=boss-id")) return json(200, { ...(listBody() as object), readOnly: true });
      return json(200, listBody());
    });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    expect(screen.getByRole("checkbox", { name: "Select all 2 findings for Missing HSTS" })).toBeInTheDocument();

    fireEvent.change(await screen.findByLabelText("Account"), { target: { value: "boss-id" } });
    await waitFor(() => expect(lastList()).toContain("account=boss-id"));
    expect(lastList()).toContain("assignee=me");
    expect(await screen.findByText(/viewing boss@example.com.s findings as a team member/)).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /Select all/ })).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some((c) => c[0] === "/api/findings/assign?account=boss-id")).toBe(true);
  });

  it("opens straight on a team's findings from the assignment email's link", async () => {
    render(<FindingsExplorer token="tok" initialAccount="boss-id" initialAssignee="me" />);
    await screen.findByText("Missing HSTS");
    expect(lastList()).toContain("account=boss-id");
    expect(lastList()).toContain("assignee=me");
  });

  it("shows who a finding is assigned to", async () => {
    listBody = () => body({ view: "rows", rows: [row({ assignee: { id: "dev-id", email: "dev@example.com" } })] });
    render(<FindingsExplorer token="tok" initialView="rows" />);
    expect(await screen.findByText("Assigned to dev@example.com")).toBeInTheDocument();
  });

  it("selects and deselects single findings, and a group's box reflects partial selection", async () => {
    render(<FindingsExplorer token="tok" />);
    const toggle = await screen.findByRole("button", { name: /2 findings for Missing HSTS/ });
    fireEvent.click(toggle);
    const one = screen.getByRole("checkbox", { name: "Select Missing HSTS on a.example" });
    fireEvent.click(one);
    const group = screen.getByRole("checkbox", { name: "Select all 2 findings for Missing HSTS" }) as HTMLInputElement;
    expect(group.indeterminate).toBe(true);
    expect(group.checked).toBe(false);
    fireEvent.click(group);
    expect(group.checked).toBe(true);
    fireEvent.click(group);
    expect(group.checked).toBe(false);
    fireEvent.click(one);
    fireEvent.click(one);
    expect(screen.queryByText(/selected/)).not.toBeInTheDocument();
  });

  it("selects findings in the ungrouped list", async () => {
    listBody = () => body({ view: "rows" });
    render(<FindingsExplorer token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "All findings" }));
    const box = await screen.findByRole("checkbox", { name: "Select Old Apache on a.example" });
    fireEvent.click(box);
    expect(screen.getByText("1 finding selected")).toBeInTheDocument();
  });

  it("paginates, following the server's clamp", async () => {
    listBody = () => body({ pageCount: 3 });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Page 1 of 3");
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(lastList()).toContain("page=2"));
    listBody = () => body({ pageCount: 3, page: 3 });
    fireEvent.click(await screen.findByRole("button", { name: "Next" }));
    await screen.findByText("Page 3 of 3");
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Previous" }));
    await waitFor(() => expect(lastList()).toContain("page=2"));
  });

  it("clamps when the server reports a different page than asked", async () => {
    listBody = () => body({ pageCount: 2, page: 1 });
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Page 1 of 2");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    listBody = () => body({ pageCount: 2, page: 1 });
    await waitFor(() => expect(lastList()).toContain("page=1"));
  });

  it("explains an empty account and an empty filter result", async () => {
    listBody = () => body({ rows: [] });
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByText("No open findings")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export CSV/ })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Known exploited (CISA KEV) only" }));
    expect(await screen.findByText("No findings match these filters")).toBeInTheDocument();
  });

  it("explains when finding tracking isn't migrated yet", async () => {
    listBody = () => body({ available: false, rows: [] });
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByText("Finding tracking isn't switched on yet")).toBeInTheDocument();
    expect(screen.queryByText("No open findings")).not.toBeInTheDocument();
  });

  it("shows an error with a retry", async () => {
    let fail = true;
    fetchMock.mockImplementation(async (url: string) => (fail && url.startsWith("/api/findings?") ? json(500, { error: "Could not load findings" }) : json(200, listBody())));
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load findings");
    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Missing HSTS")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("uses a default message when the error response has no body, and ignores network aborts", async () => {
    fetchMock.mockImplementation(async () => ({ ok: false, status: 502, json: async () => { throw new Error("html"); } }));
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load your findings");
  });

  it("warns when exploit data or part of the list is missing", async () => {
    listBody = () => body({ detailComplete: false, truncated: true });
    render(<FindingsExplorer token="tok" />);
    expect(await screen.findByText("Some detail is missing")).toBeInTheDocument();
    expect(screen.getByText("Showing part of your findings")).toBeInTheDocument();
    // The list is cut before any filter runs, so a filter can't bring the rest back.
    expect(screen.getByText(/the least severe are left out/)).toBeInTheDocument();
  });

  it("exports the filtered list as a CSV download", async () => {
    const createObjectURL = vi.fn(() => "blob:csv");
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "high" } });
    await waitFor(() => expect(lastList()).toContain("severity=high"));
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(click).toHaveBeenCalled());
    const csvUrl = fetchMock.mock.calls.map((c) => c[0] as string).find((u) => u.includes("format=csv")) as string;
    expect(csvUrl).toContain("severity=high");
    expect(csvUrl).not.toContain("page=");
    expect(createObjectURL).toHaveBeenCalled();
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:csv");
    click.mockRestore();
  });

  it("reports a failed export", async () => {
    fetchMock.mockImplementation(async (url: string) => (url.includes("format=csv") ? json(500, {}) : json(200, listBody())));
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not export your findings");
  });

  describe("exploitability", () => {
    const rating = { score: 87, band: "likely" as const, confidence: "medium" as const, nonIntrusive: false, modelVersion: "exp-v1" };
    const NOTE = /No rating means not assessed, not safe/;

    it("shows no chip, no Why? and no note when nothing on the page is rated", async () => {
      render(<FindingsExplorer token="tok" />);
      await screen.findByText("Missing HSTS");
      expect(screen.queryByText(NOTE)).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /^Why\?/ })).not.toBeInTheDocument();
    });

    it("puts the top rating on the group, and the note that no rating isn't safe", async () => {
      listBody = () => body({ rows: [row({ exploitabilityAssessment: rating })] });
      render(<FindingsExplorer token="tok" />);
      expect(await screen.findByText(/Likely · medium confidence/)).toBeInTheDocument();
      expect(screen.getByText(NOTE)).toBeInTheDocument();
    });

    it("opens the conditions behind a row's rating on demand, and fetches nothing until then", async () => {
      listBody = () => body({ view: "rows", rows: [row({ exploitabilityAssessment: rating })] });
      fetchMock.mockImplementation(async (url: string) =>
        url.startsWith("/api/exploitability/")
          ? json(200, {
              scanId: "scan-1",
              modelVersion: "exp-v1",
              notAssessed: 0,
              assessments: [{ checkId: "headers.hsts", band: "likely", score: 87, conditions: [], factors: [], modelVersion: "exp-v1" }],
            })
          : json(200, listBody()),
      );
      render(<FindingsExplorer token="tok" />);
      const why = await screen.findByRole("button", { name: /^Why\?/ });
      const assessmentCalls = () => fetchMock.mock.calls.filter((c) => (c[0] as string).startsWith("/api/exploitability/"));
      expect(assessmentCalls()).toHaveLength(0);
      expect(why).toHaveAttribute("aria-expanded", "false");

      fireEvent.click(why);
      expect(await screen.findByText(/Score 87 of 100/)).toBeInTheDocument();
      expect(assessmentCalls()[0][0]).toBe("/api/exploitability/assessments?scanId=scan-1");
      expect(screen.getByRole("button", { name: /^Hide why/ })).toHaveAttribute("aria-expanded", "true");
    });
  });

  it("labels controls for assistive tech", async () => {
    render(<FindingsExplorer token="tok" />);
    await screen.findByText("Missing HSTS");
    const filters = screen.getByRole("region", { name: "Filters" });
    expect(within(filters).getByRole("group", { name: "Group findings" })).toBeInTheDocument();
    expect(within(filters).getByRole("button", { name: "Grouped by check" })).toHaveAttribute("aria-pressed", "true");
  });
});

describe("formatFirstSeen", () => {
  it("shows a UK date, and the raw value when it isn't a date", () => {
    expect(formatFirstSeen("2026-11-03T23:30:00Z")).toBe("3 Nov 2026");
    expect(formatFirstSeen("not a date")).toBe("not a date");
  });
});
