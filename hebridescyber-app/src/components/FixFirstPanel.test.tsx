import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import FixFirstPanel from "./FixFirstPanel";

const fetchMock = vi.fn();
const item = (n: number, over = {}) => ({ key: `k${n}`, product: "scan", severity: "high", title: `Item ${n}`, host: "shop.example", reason: "High severity, KEV listed", href: `/dashboard/scans/s${n}`, ...over });
const list = (items: unknown[], over = {}) => ({ ok: true, status: 200, json: async () => ({ items, counts: { total: 12, todo: 12, threat: 0 }, complete: true, couldNotCheck: [], ...over }) });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("FixFirstPanel", () => {
  it("shows the top five of the work list, in its order, whichever product they came from", async () => {
    fetchMock.mockResolvedValue(list([item(1, { product: "test", href: "/dashboard/engagements/g1" }), item(2, { product: "threat" }), item(3, { href: null }), item(4), item(5), item(6)]));
    render(<FixFirstPanel token="tok" />);
    expect(await screen.findByRole("link", { name: "Item 1" })).toHaveAttribute("href", "/dashboard/engagements/g1");
    expect(screen.getAllByRole("listitem").map((li) => li.textContent?.match(/Item \d/)?.[0])).toEqual(["Item 1", "Item 2", "Item 3", "Item 4", "Item 5"]);
    expect(screen.queryByRole("link", { name: "Item 3" })).toBeNull();
    expect(screen.getAllByText("Why here: High severity, KEV listed")).toHaveLength(5);
    expect(screen.getByRole("link", { name: "See all 12" })).toHaveAttribute("href", "/dashboard/work");
    expect(screen.queryByText(/may be incomplete/)).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith("/api/work?view=todo", { headers: { Authorization: "Bearer tok" } });
  });

  it("still links to the assets Exposed to a threat", async () => {
    fetchMock.mockResolvedValue(list([item(1)], { counts: { todo: 8, threat: 7 } }));
    render(<FixFirstPanel token="tok" />);
    expect(await screen.findByRole("link", { name: "Exposed to threats: 7" })).toHaveAttribute("href", expect.stringContaining("/dashboard/threats/exposures?verdict=exposed&status=open"));
  });

  it("says when some data couldn't be read, and never calls that nothing to fix", async () => {
    fetchMock.mockResolvedValue(list([item(1)], { complete: false }));
    const { unmount } = render(<FixFirstPanel token="tok" />);
    expect(await screen.findByText(/this ranking may be incomplete/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValue(list([], { complete: false, counts: { todo: 0, threat: 0 } }));
    render(<FixFirstPanel token="tok" />);
    expect(await screen.findByText(/this ranking may be incomplete/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing open to fix/)).toBeNull();
  });

  it("says when there is nothing to fix", async () => {
    fetchMock.mockResolvedValue(list([], { counts: { todo: 0, threat: 0 } }));
    render(<FixFirstPanel token="tok" />);
    expect(await screen.findByText("Nothing open to fix across your sites.")).toBeInTheDocument();
  });

  it("reports a failed load, or scan findings it couldn't read, instead of an empty list", async () => {
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500, json: async () => ({}) });
    render(<FixFirstPanel token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load your priority list");
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    render(<FixFirstPanel token="tok2" />);
    await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(2));
    fetchMock.mockResolvedValueOnce(list([item(1)], { complete: false, couldNotCheck: ["scan"] }));
    render(<FixFirstPanel token="tok3" />);
    await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(3));
  });

  it("renders nothing without a token", () => {
    const { container } = render(<FixFirstPanel token={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});
