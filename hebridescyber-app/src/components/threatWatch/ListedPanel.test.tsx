import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import { ListedPanel } from "./ListedPanel";

const fetchMock = vi.fn();
let reply: { status: number; body: unknown };
beforeEach(() => {
  fetchMock.mockReset().mockImplementation(async () => ({ ok: reply.status < 400, status: reply.status, json: async () => reply.body }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const asset = (over: Record<string, unknown> = {}) => ({ kind: "device", label: "LAPTOP-1", software: "Mozilla Firefox", version: "161.0", state: "behind", fixedIn: "162", ...over });
const match = (over: Record<string, unknown> = {}) => ({ cveId: "CVE-2026-1001", product: "Mozilla Firefox", name: "Mozilla Firefox flaw", date: "2026-12-20", exploited: true, ransomware: false, state: "behind", assets: [asset()], assetTotal: 1, ...over });
const list = (over: Record<string, unknown> = {}) => ({ status: 200, body: { list: { matches: [match()], total: 1, withFix: 0, lastCheckedAt: "2026-12-28T06:00:00Z", lastCheckFailed: false, allAssets: true, ...over } } });

describe("ListedPanel", () => {
  it("names the flaw, the asset and the version with the fix, and links to the entry", async () => {
    reply = list({ matches: [match(), match({ cveId: "CVE-2026-1002", product: "Fortinet FortiOS", exploited: false, state: "check", assets: [asset({ kind: "kit_item", label: "Office firewall", software: "FortiOS", version: null, state: "check", fixedIn: null })], assetTotal: 12 })], total: 2 });
    render(<ListedPanel token="tok" account="o1" />);
    const first = (await screen.findByRole("link", { name: /CVE-2026-1001/ })).closest("li")!;
    expect(within(first).getByRole("link")).toHaveAttribute("href", "/threats/cve-2026-1001");
    expect(first).toHaveTextContent("Older than the fix");
    expect(first).toHaveTextContent("Used in attacks");
    expect(first).toHaveTextContent("LAPTOP-1: Mozilla Firefox 161.0. The fix is in 162.");
    const second = screen.getByRole("link", { name: /CVE-2026-1002/ }).closest("li")!;
    expect(second).toHaveTextContent("Check the version");
    expect(second).toHaveTextContent("Office firewall: FortiOS, version not known.");
    expect(second).toHaveTextContent("And 11 more.");
    expect(second).not.toHaveTextContent("Used in attacks");
    expect(String(fetchMock.mock.calls[0][0])).toBe("/api/threats/listed?account=o1");
  });

  it("says a listed version is listed when the maker doesn't name the fix", async () => {
    reply = list({ matches: [match({ assets: [asset({ fixedIn: null })] })] });
    render(<ListedPanel token="tok" />);
    expect(await screen.findByText(/The maker lists this version as affected\./)).toBeInTheDocument();
  });

  it("never turns no match into good news", async () => {
    reply = list({ matches: [], total: 0, withFix: 3 });
    render(<ListedPanel token="tok" />);
    expect(await screen.findByText(/Nothing on the list matches/)).toHaveTextContent("This compares names and versions only, so it can miss things.");
    expect(screen.getByText("3 more entries name something you run that already has the fix.")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/safe|not affected|all clear/i);
  });

  it("says when the list is out of date, or not everything was compared", async () => {
    reply = list({ lastCheckFailed: true, allAssets: false, total: 60 });
    render(<ListedPanel token="tok" />);
    expect(await screen.findByText(/The last check for new entries failed/)).toBeInTheDocument();
    expect(screen.getByText(/more assets than we compare in one go/)).toBeInTheDocument();
    expect(screen.getByText("Showing 1 of 60.")).toBeInTheDocument();
  });

  it("says when it couldn't compare, and stays out of the way on Basic or with the list off", async () => {
    reply = { status: 500, body: {} };
    const { unmount } = render(<ListedPanel token="tok" />);
    expect(await screen.findByText(/We couldn't compare the list with your assets just now/)).toBeInTheDocument();
    unmount();
    for (const r of [{ status: 403, body: {} }, { status: 200, body: { list: null } }]) {
      reply = r;
      fetchMock.mockClear();
      const { container, unmount: done } = render(<ListedPanel token="tok" />);
      await waitFor(() => expect(fetchMock).toHaveBeenCalled());
      await waitFor(() => expect(container).toBeEmptyDOMElement());
      done();
    }
  });
});
