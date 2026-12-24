import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import PulsePanel from "./PulsePanel";
import type { Pulse } from "@/lib/pulse";

const pulse = (over: Partial<Pulse> = {}): Pulse => ({
  generatedAt: "2026-12-24T09:00:00Z",
  sites: { monitored: 3, checkedRecently: 3, notChecked: 0, foundNotMonitored: 0 },
  findings: { open: 0, critical: 0, high: 0, knownExploited: 0, overdue: null, inProgress: 0, complete: true },
  certificates: { expired: 0, expiringSoon: 0, unknown: 0 },
  uptime: null,
  threats: null,
  tests: null,
  attention: [],
  couldNotCheck: [],
  ...over,
});

const answer = (body: unknown, ok = true) => {
  const fetchMock = vi.fn(async () => ({ ok, json: async () => body }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("PulsePanel", () => {
  it("lists what needs attention in order, each linking to where it is fixed", async () => {
    const fetchMock = answer(
      pulse({
        attention: [
          { key: "exploited", count: 2, text: "open findings on flaws attackers are using now", href: "/dashboard/findings?sort=priority" },
          { key: "high", count: 1, text: "high-severity finding is open", href: "/dashboard/findings?sort=priority" },
        ],
      })
    );
    render(<PulsePanel token="tok" />);
    const links = within(await screen.findByRole("list", { name: "Needs attention" })).getAllByRole("link");
    expect(links.map((l) => l.textContent)).toEqual(["2 open findings on flaws attackers are using now", "1 high-severity finding is open"]);
    expect(links[0]).toHaveAttribute("href", "/dashboard/findings?sort=priority");
    expect(fetchMock).toHaveBeenCalledWith("/api/pulse", { headers: { Authorization: "Bearer tok" } });
  });

  it("says nothing urgent only for what was checked", async () => {
    answer(pulse());
    const { unmount } = render(<PulsePanel token="tok" />);
    expect(await screen.findByText("Nothing urgent in what we checked.")).toBeInTheDocument();
    unmount();
    answer(pulse({ findings: null, couldNotCheck: ["findings"] }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("Nothing urgent in the parts we could check.")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("We couldn't check open findings just now.");
    expect(screen.queryByText("Open findings")).not.toBeInTheDocument();
  });

  it("marks cut-short counts as minimums", async () => {
    answer(pulse({ findings: { open: 1000, critical: 1, high: 2, knownExploited: 0, overdue: null, inProgress: 0, complete: false } }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("1000+")).toBeInTheDocument();
    expect(screen.getByText(/counts are minimums/)).toBeInTheDocument();
  });

  it("says when the summary couldn't be loaded, and stays out of the way with no sites", async () => {
    answer({}, false);
    const { unmount } = render(<PulsePanel token="tok" />);
    expect(await screen.findByText("Couldn't load your summary")).toBeInTheDocument();
    unmount();
    const fetchMock = answer(pulse({ sites: { monitored: 0, checkedRecently: 0, notChecked: 0, foundNotMonitored: 4 } }));
    const { container } = render(<PulsePanel token="tok" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
