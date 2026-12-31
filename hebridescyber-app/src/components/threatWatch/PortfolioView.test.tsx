import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clientTotals, type Portfolio, type PortfolioCell, type PortfolioClient, type PortfolioMetricsView, type PortfolioThreat } from "@/lib/threatWatch/portfolioView";
import type { PooledMetrics } from "@/lib/threatWatch/timeline";
import { PortfolioView } from "./PortfolioView";

const THREAT: PortfolioThreat = { slug: "big-one", name: "Big one", severity: "critical", cves: ["CVE-2026-1111"], checkable: true };
const cell = (n: Partial<PortfolioCell> = {}): PortfolioCell => ({ exposed: 0, possibly: 0, notSeen: 0, couldntCheck: 0, checkFailed: 0, fixed: 0, overdue: 0, updatedAt: "2026-12-15T00:00:00Z", ...n });
const client = (ownerId: string, c: Partial<PortfolioClient> = {}): PortfolioClient => {
  const base: PortfolioClient = { ownerId, label: `${ownerId}@example.test`, own: false, role: "auditor", canAct: false, access: "full", countsRead: true, overdue: "ok", cells: {}, totals: null, ...c };
  return { ...base, totals: base.countsRead && base.access !== "none" ? clientTotals(base.cells, [THREAT], base.overdue === "ok") : null };
};
const OWN = client("me", { label: "Your account", own: true, role: "owner", canAct: true, cells: { "big-one": cell({ notSeen: 2 }) } });
const CLIENTS = [
  client("acme", { cells: { "big-one": cell({ exposed: 2, overdue: 1 }) } }),
  client("basic", { access: "counts", overdue: "plan", cells: { "big-one": cell({ possibly: 1 }) } }),
  client("unread", { countsRead: false, overdue: "unread" }),
  client("new", { canAct: true, role: "admin" }),
  client("lapsed", { access: "none", overdue: "plan" }),
  OWN,
];
const portfolio = (p: Partial<Portfolio> = {}): Portfolio => ({ generatedAt: "2026-12-16T12:00:00Z", clientsRead: true, threats: [THREAT], clients: CLIENTS, ...p });
const measured: PooledMetrics = { threats: 1, total: 4, open: 2, patchedUnconfirmed: 0, accepted: 0, gone: 0, notAffected: 0, fixed: 2, within14: 1, late: 1, medianTimeToFixMs: 3 * 86_400_000, medianTimeToAlertMs: 2 * 3_600_000 };
const metrics: PortfolioMetricsView = {
  periodDays: 365,
  clientsRead: true,
  overall: measured,
  clients: [
    { ownerId: "acme", label: "acme@example.test", own: false, state: "ok", metrics: measured },
    { ownerId: "basic", label: "basic@example.test", own: false, state: "plan", metrics: null },
    { ownerId: "unread", label: "unread@example.test", own: false, state: "unread", metrics: null },
  ],
};

const fetchMock = vi.fn();
const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body, blob: async () => new Blob(["csv"]) });
function serve(p: () => unknown, m: () => unknown = () => json(200, { metrics }), c: () => unknown = () => json(200, {})) {
  fetchMock.mockImplementation(async (url: string) =>
    url.endsWith("/schedules") ? json(200, { schedules: [] }) : url.endsWith("/options") ? json(200, { people: [] }) : url.endsWith("/metrics") ? m() : url.includes("format=csv") ? c() : p()
  );
}
const row = (table: HTMLElement, name: string) => within(table).getByText(name).closest("tr")!;

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  URL.createObjectURL = vi.fn(() => "blob:x");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("PortfolioView", () => {
  it("shows each client's counts, or the words for why there are none, and links to their own page", async () => {
    serve(() => json(200, { portfolio: portfolio() }));
    render(<PortfolioView token="tok" />);
    const table = await screen.findByRole("table", { name: /Each account you can see/ });
    expect(fetchMock).toHaveBeenCalledWith("/api/threats/portfolio", { headers: { Authorization: "Bearer tok" } });
    expect(row(table, "acme@example.test").textContent).toContain("Read only");
    expect(within(row(table, "acme@example.test")).getByText("2")).toBeTruthy();
    expect(within(row(table, "basic@example.test")).getByText("On Pro and above")).toBeTruthy();
    expect(within(row(table, "unread@example.test")).getAllByText("Couldn't check")).toHaveLength(4);
    expect(within(row(table, "new@example.test")).getAllByText("Not checked yet")).toHaveLength(4);
    expect(within(row(table, "lapsed@example.test")).getByText("Nothing to open")).toBeTruthy();
    expect(within(table).getByRole("link", { name: "Threats for acme@example.test" }).getAttribute("href")).toBe("/dashboard/threats?account=acme");
    expect(within(table).getByRole("link", { name: "Threats for Your account" }).getAttribute("href")).toBe("/dashboard/threats");
    expect(screen.getByText("of 3")).toBeTruthy();
    expect(screen.getByText(/Not counting 2 accounts we couldn't read/)).toBeTruthy();
  });

  it("opens a threat to each client's answer", async () => {
    serve(() => json(200, { portfolio: portfolio() }));
    render(<PortfolioView token="tok" />);
    const button = await screen.findByRole("button", { name: "Accounts for Big one" });
    expect(button.getAttribute("aria-expanded")).toBe("false");
    await userEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    const table = screen.getByRole("table", { name: "How Big one affects each account" });
    expect(within(row(table, "acme@example.test")).getByRole("link", { name: "Details: Big one for acme@example.test" }).getAttribute("href")).toBe("/dashboard/threats/big-one?account=acme");
    expect(within(row(table, "unread@example.test")).getAllByText("Couldn't check").length).toBeGreaterThan(1);
    expect(within(row(table, "lapsed@example.test")).queryByRole("link")).toBeNull();
  });

  it("shows fix times, and who isn't in them", async () => {
    serve(() => json(200, { portfolio: portfolio() }));
    render(<PortfolioView token="tok" />);
    const table = await screen.findByRole("table", { name: "Alert and fix times for each account" });
    expect(row(table, "acme@example.test").textContent).toContain("2 of 4");
    expect(within(row(table, "basic@example.test")).getAllByText("On Pro and above")).toHaveLength(4);
    expect(screen.getByText(/1 account couldn't be read, so it isn't in these totals/)).toBeTruthy();
  });

  it("fix times that don't load leave the counts alone, and can be retried", async () => {
    let up = false;
    serve(() => json(200, { portfolio: portfolio() }), () => (up ? json(200, { metrics }) : json(500, { error: "x" })));
    render(<PortfolioView token="tok" />);
    await screen.findByText(/We couldn't load the fix times/);
    expect(screen.getByRole("table", { name: /Each account you can see/ })).toBeTruthy();
    up = true;
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table", { name: "Alert and fix times for each account" })).toBeTruthy();
  });

  it("with the client list unread says the clients are missing, and offers no file", async () => {
    serve(() => json(200, { portfolio: portfolio({ clientsRead: false, clients: [OWN] }) }), () => json(200, { metrics: { ...metrics, clientsRead: false, clients: [], overall: null } }));
    render(<PortfolioView token="tok" />);
    expect(await screen.findByText("Your clients are missing from this page")).toBeTruthy();
    expect(screen.queryByText("You can't see any clients yet")).toBeNull();
    expect(screen.queryByRole("button", { name: "Download CSV" })).toBeNull();
    expect(await screen.findByText(/these are your own fix times only/)).toBeTruthy();
  });

  it("with no clients explains how to get one, and with no threats says so", async () => {
    serve(() => json(200, { portfolio: portfolio({ clients: [OWN], threats: [] }) }));
    render(<PortfolioView token="tok" />);
    expect(await screen.findByText("You can't see any clients yet")).toBeTruthy();
    expect(screen.getByText("No major threats on the board")).toBeTruthy();
  });

  it("the tiles say why there is no number when nothing could be counted", async () => {
    serve(() => json(200, { portfolio: portfolio({ clients: [client("unread", { countsRead: false, overdue: "unread" })] }) }));
    const { unmount } = render(<PortfolioView token="tok" />);
    await screen.findByText("Accounts exposed");
    expect(screen.queryByText("0")).toBeNull();
    unmount();
    serve(() => json(200, { portfolio: portfolio({ clients: [CLIENTS[1]] }) }));
    render(<PortfolioView token="tok" />);
    const tile = (await screen.findByText("Overdue fixes")).parentElement!;
    expect(tile.textContent).toContain("On Pro and above");
  });

  it("a paused board, a failed load and no connection each say so", async () => {
    serve(() => json(503, { error: "Back soon.", code: "paused" }));
    const first = render(<PortfolioView token="tok" />);
    expect(await screen.findByText("The threat board is paused")).toBeTruthy();
    first.unmount();
    let attempts = 0;
    serve(() => {
      if (attempts++ === 0) throw new Error("offline");
      return json(200, { portfolio: portfolio() });
    });
    render(<PortfolioView token="tok" />);
    expect((await screen.findByRole("alert")).textContent).toContain("We couldn't reach the server");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table", { name: /Each account you can see/ })).toBeTruthy();
  });

  it("downloads the CSV, or says why it couldn't", async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    let ok = false;
    serve(() => json(200, { portfolio: portfolio() }), undefined, () => (ok ? json(200, {}) : json(429, { error: "Too many exports. Try again later." })));
    render(<PortfolioView token="tok" />);
    const button = await screen.findByRole("button", { name: "Download CSV" });
    await userEvent.click(button);
    expect((await screen.findByRole("alert")).textContent).toContain("Too many exports");
    expect(click).not.toHaveBeenCalled();
    ok = true;
    await userEvent.click(button);
    expect(fetchMock).toHaveBeenCalledWith("/api/threats/portfolio?format=csv", { headers: { Authorization: "Bearer tok" } });
    expect(click).toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
