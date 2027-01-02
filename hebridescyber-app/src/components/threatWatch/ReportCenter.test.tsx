import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ReportCenter } from "./ReportCenter";
import { TrendsPanel } from "./TrendsPanel";

type Reply = { status: number; body: unknown; headers?: Record<string, string>; blob?: Blob };
const fetchMock = vi.fn();
let routes: Record<string, Reply>;
const reply = (r: Reply) => ({ ok: r.status < 400, status: r.status, json: async () => r.body, blob: async () => r.blob ?? new Blob(["%PDF-"]), headers: { get: (h: string) => r.headers?.[h] ?? null } });

const view = (id: string, name: string, broken: string | null = null) => ({ id, name, broken, shared: true, isDefault: false, mine: true, canEdit: true, updatedAt: "x", filters: {}, sort: "priority", group: null, columns: [] });
const schedule = { id: "s1", viewId: "v1", needsView: false, sections: ["headline"], format: "pdf", frequency: "weekly", recipients: ["owner@example.test"], enabled: true, lastSent: null, nextDue: null, mine: true };
const options = (act = true) => ({ threats: [], tags: [], people: [{ id: "o1", email: "owner@example.test", role: "owner" }, { id: "u2", email: "dev@example.test", role: "developer" }], viewerId: "o1", rights: { act, tag: act, manageTags: act, context: act, devices: act } });

beforeEach(() => {
  routes = {
    "/api/threats/views": { status: 200, body: { views: [view("v1", "Production"), view("v2", "Old", "unknown filter")] } },
    "/api/threats/exposures/options": { status: 200, body: options() },
    "/api/threats/report/schedules": { status: 200, body: { schedules: [schedule] } },
  };
  fetchMock.mockReset().mockImplementation(async (url: string, init?: { method?: string }) => {
    const path = String(url).split("?")[0];
    if (path === "/api/threats/report/schedules" && init?.method && init.method !== "GET") return reply({ status: 200, body: {} });
    if (path === "/api/threats/report") return reply(routes[path] ?? { status: 200, body: {}, headers: { "Content-Disposition": 'attachment; filename="threat-watch-report-2026-12-17.pdf"' } });
    return reply(routes[path] ?? { status: 404, body: { error: "Not found" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() }));
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ReportCenter", () => {
  it("downloads a report for the chosen view and sections", async () => {
    render(<ReportCenter token="tok" account="o1" />);
    fireEvent.change(await screen.findByLabelText("Which exposures"), { target: { value: "v1" } });
    expect(screen.getByRole("option", { name: "Old (needs fixing)" })).toBeDisabled();
    fireEvent.click(screen.getAllByLabelText("Trends")[0]);
    fireEvent.click(screen.getByRole("button", { name: "Download the report" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).startsWith("/api/threats/report?"))).toBe(true));
    const url = new URL(String(fetchMock.mock.calls.find(([u]) => String(u).startsWith("/api/threats/report?"))![0]), "https://x.test");
    expect(Object.fromEntries(url.searchParams)).toEqual({ format: "pdf", sections: "headline,by_threat,by_asset,overdue,approvals,mitigations,coverage", view: "v1", account: "o1" });
  });

  it("shows why a report couldn't be made", async () => {
    routes["/api/threats/report"] = { status: 429, body: { error: "You've made a lot of reports this hour." } };
    render(<ReportCenter token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Download the report" }));
    expect(await screen.findByText("You've made a lot of reports this hour.")).toBeInTheDocument();
  });

  it("lists, pauses and schedules reports to people on the account", async () => {
    render(<ReportCenter token="tok" />);
    expect(await screen.findByText(/Production · weekly · PDF/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "PATCH" && JSON.parse(i.body).enabled === false)).toBe(true));
    const schedule = screen.getByRole("button", { name: "Schedule it" });
    expect(schedule).toBeDisabled();
    fireEvent.click(screen.getByLabelText("dev@example.test"));
    fireEvent.click(schedule);
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "POST")).toBe(true));
    const body = JSON.parse(fetchMock.mock.calls.find(([, i]) => i?.method === "POST")![1].body);
    expect(body).toMatchObject({ view_id: "v1", frequency: "weekly", format: "pdf", recipients: ["dev@example.test"] });
    expect(screen.getByText(/rather than at a set time/)).toBeInTheDocument();
  });

  it("without the right to change them, only lists them; unread schedules say so", async () => {
    routes["/api/threats/exposures/options"] = { status: 200, body: options(false) };
    routes["/api/threats/report/schedules"] = { status: 500, body: { error: "boom" } };
    render(<ReportCenter token="tok" />);
    expect(await screen.findByText(/couldn't read the scheduled reports/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Schedule it" })).toBeNull();
  });

  it("asks for a saved view first, and says when it can't load", async () => {
    routes["/api/threats/views"] = { status: 200, body: { views: [] } };
    routes["/api/threats/report/schedules"] = { status: 200, body: { schedules: [{ ...schedule, viewId: null, needsView: true }] } };
    const { unmount } = render(<ReportCenter token="tok" />);
    expect(await screen.findByText(/Save a view on the exposures page first/)).toBeInTheDocument();
    expect(screen.getByText(/Its view was deleted/)).toBeInTheDocument();
    unmount();
    routes["/api/threats/views"] = { status: 500, body: { error: "Something went wrong." } };
    render(<ReportCenter token="tok" />);
    expect(await screen.findByText("Something went wrong.")).toBeInTheDocument();
  });
});

describe("ReportCenter, every control", () => {
  it("downloads JSON, and needs a section", async () => {
    render(<ReportCenter token="tok" />);
    await screen.findByRole("button", { name: "Download the report" });
    fireEvent.change(screen.getAllByLabelText("Format")[0], { target: { value: "json" } });
    for (const s of ["Headline figures", "By threat", "By asset", "Overdue", "Mitigations", "Coverage gaps", "Trends"]) fireEvent.click(screen.getAllByLabelText(s)[0]);
    fireEvent.click(screen.getAllByLabelText(/Accepted risks and/)[0]);
    expect(screen.getByRole("button", { name: "Download the report" })).toBeDisabled();
    fireEvent.click(screen.getAllByLabelText("One-page board summary")[0]);
    fireEvent.click(screen.getByRole("button", { name: "Download the report" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes("format=json") && String(u).includes("sections=board_summary"))).toBe(true));
  });

  it("a server it can't reach says so", async () => {
    render(<ReportCenter token="tok" />);
    const button = await screen.findByRole("button", { name: "Download the report" });
    fetchMock.mockImplementationOnce(async () => {
      throw new Error("offline");
    });
    fireEvent.click(button);
    expect(await screen.findByText("We couldn't reach the server.")).toBeInTheDocument();
  });

  it("sets the frequency and format of a new schedule, shows a refusal, and deletes and resumes", async () => {
    routes["/api/threats/report/schedules"] = { status: 200, body: { schedules: [{ ...schedule, enabled: false, lastSent: "2026-12-10T00:00:00Z" }] } };
    render(<ReportCenter token="tok" />);
    expect(await screen.findByText(/last sent/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Resume" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "PATCH" && JSON.parse(i.body).enabled === true)).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "DELETE")).toBe(true));
    fireEvent.change(screen.getByLabelText("How often"), { target: { value: "monthly" } });
    fireEvent.change(screen.getAllByLabelText("Format")[1], { target: { value: "csv" } });
    fireEvent.change(screen.getByLabelText("Saved view"), { target: { value: "v1" } });
    fireEvent.click(screen.getAllByLabelText("Trends")[1]);
    fireEvent.click(screen.getByLabelText("owner@example.test"));
    fireEvent.click(screen.getByLabelText("owner@example.test"));
    fireEvent.click(screen.getByLabelText("dev@example.test"));
    fetchMock.mockImplementationOnce(async () => reply({ status: 400, body: { error: "Threat Watch reports go only to people on this account." } }));
    fireEvent.click(screen.getByRole("button", { name: "Schedule it" }));
    expect(await screen.findByText(/go only to people on this account/)).toBeInTheDocument();
  });

  it("says when it can't read the people, or the options", async () => {
    routes["/api/threats/exposures/options"] = { status: 200, body: { ...options(), people: null } };
    const { unmount } = render(<ReportCenter token="tok" />);
    expect(await screen.findByText(/couldn't read who is on the account/)).toBeInTheDocument();
    unmount();
    routes["/api/threats/exposures/options"] = { status: 500, body: { error: "Options failed." } };
    render(<ReportCenter token="tok" />);
    expect(await screen.findByText("Options failed.")).toBeInTheDocument();
  });
});

describe("TrendsPanel", () => {
  const month = (m: string, over = {}) => ({ month: m, partial: false, opened: 5, settledOther: 1, fixed: 2, fixedInTime: 1, percentInTime: 50, medianTimeToFixMs: 3 * 86_400_000, openExposedAtEnd: 4, ...over });
  it("shows each month, and the current one as so far", async () => {
    routes["/api/threats/trends"] = { status: 200, body: { trends: [month("2026-11"), month("2026-12", { partial: true, fixed: 0, percentInTime: null, medianTimeToFixMs: null })] } };
    render(<TrendsPanel token="tok" />);
    // The last whole month, not the one we're in.
    expect(await screen.findByText("In Nov 2026: 5 opened and 3 were settled: 2 more to deal with.")).toBeInTheDocument();
    expect(await screen.findByText("50%")).toBeInTheDocument();
    expect(screen.getByText("3 days")).toBeInTheDocument();
    expect(screen.getByText("(so far)")).toBeInTheDocument();
    expect(screen.getByText("none fixed")).toBeInTheDocument();
  });

  it("says when it couldn't read the history, and hides below Pro", async () => {
    routes["/api/threats/trends"] = { status: 500, body: {} };
    const { unmount } = render(<TrendsPanel token="tok" />);
    expect(await screen.findByText(/couldn't read the history/)).toBeInTheDocument();
    unmount();
    routes["/api/threats/trends"] = { status: 403, body: { code: "plan_required" } };
    const { container } = render(<TrendsPanel token="tok" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(container).toBeEmptyDOMElement();
  });
});
