import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));
import PulsePanel from "./PulsePanel";
import type { Pulse } from "@/lib/pulse";

const pulse = (over: Partial<Pulse> = {}): Pulse => ({
  generatedAt: "2026-12-24T09:00:00Z",
  sites: { monitored: 3, checkedRecently: 3, notChecked: 0, foundNotMonitored: 0 },
  findings: { open: 0, critical: 0, high: 0, info: 0, knownExploited: 0, overdue: null, inProgress: 0, accepted: 0, setAside: 0, complete: true },
  certificates: { expired: 0, expiringSoon: 0, unknown: 0 },
  uptime: null,
  threats: null,
  tests: null,
  change: null,
  timeToFix: null,
  assets: null,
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

  describe("for someone on another account's team", () => {
    const BOSS = { ownerId: "boss", email: "boss@example.test", own: false };
    let theirs: Pulse;
    beforeEach(() => {
      theirs = pulse({
        shared: true,
        attention: [
          { key: "critical", count: 2, text: "critical findings are open", href: "/dashboard/findings?sort=priority" },
          { key: "certs_expired", count: 1, text: "certificate has expired", href: "/dashboard/assets" },
        ],
      });
    });
    const serve = (own: Pulse) =>
      vi.stubGlobal("fetch", vi.fn(async (url: string) => ({ ok: true, json: async () => (url === "/api/findings/accounts" ? { accounts: [BOSS] } : url.includes("account=boss") ? theirs : own) })));

    it("opens on the team's account when they have no sites, linking only to pages that can show it", async () => {
      serve(pulse({ sites: { monitored: 0, checkedRecently: 0, notChecked: 0, foundNotMonitored: 0 } }));
      render(<PulsePanel token="tok" />);
      const list = await screen.findByRole("list", { name: "Needs attention" });
      expect(within(list).getAllByRole("link").map((l) => l.getAttribute("href"))).toEqual(["/dashboard/findings?sort=priority&account=boss"]);
      expect(list).toHaveTextContent("1 certificate has expired");
      expect(screen.getByText(/shown only to the account's owner/)).toBeInTheDocument();
      const chooser = screen.getByLabelText("Account");
      chooser.focus();
      expect(screen.getByLabelText("Account")).toHaveValue("boss");
      fireEvent.change(screen.getByLabelText("Account"), { target: { value: "" } });
      expect(await screen.findByText("You aren't monitoring any sites of your own.")).toBeInTheDocument();
      expect(document.activeElement).toBe(chooser);
      expect(screen.getByLabelText("Account")).toBe(chooser);
    });

    it("never says all clear for a team's account, and keeps one account's failed download off another's page", async () => {
      theirs.attention = [];
      serve(pulse());
      render(<PulsePanel token="tok" />);
      fireEvent.change(await screen.findByLabelText("Account"), { target: { value: "boss" } });
      expect(await screen.findByText("Nothing urgent in the parts we could check.")).toBeInTheDocument();
      vi.mocked(fetch).mockResolvedValueOnce({ ok: false } as Response);
      fireEvent.click(screen.getByRole("button", { name: "One-page summary (PDF)" }));
      expect(await screen.findByText(/couldn't be downloaded/)).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("Account"), { target: { value: "" } });
      expect(await screen.findByText("Nothing urgent in what we checked.")).toBeInTheDocument();
      expect(screen.queryByText(/couldn't be downloaded/)).toBeNull();
    });

    it("starts on their own account when it has sites", async () => {
      serve(pulse());
      render(<PulsePanel token="tok" />);
      expect(await screen.findByText("Nothing urgent in what we checked.")).toBeInTheDocument();
      fireEvent.change(await screen.findByLabelText("Account"), { target: { value: "boss" } });
      expect(await screen.findByText("critical findings are open", { exact: false })).toBeInTheDocument();
    });
  });

  it("shows one tag at a time, says so, and never calls a part all clear", async () => {
    const tags = [{ id: "t1", name: "Client A" }];
    const empty = { monitored: 0, checkedRecently: 0, notChecked: 0, foundNotMonitored: 0 };
    vi.stubGlobal("fetch", vi.fn(async (url: string) => ({ ok: true, json: async () => (url === "/api/findings/accounts" ? { accounts: [] } : { ...pulse(url.includes("tag=") ? { filtered: true, sites: empty } : {}), tags }) })));
    render(<PulsePanel token="tok" />);
    const chooser = await screen.findByLabelText("Tag");
    expect(within(chooser).getAllByRole("option").map((o) => o.textContent)).toEqual(["Everything", "Client A", "No tag"]);
    expect(screen.getByRole("button", { name: "One-page summary (PDF)" })).toBeInTheDocument();
    fireEvent.change(chooser, { target: { value: "t1" } });
    expect(await screen.findByText(/Only what carries the chosen tag/)).toBeInTheDocument();
    expect(fetch).toHaveBeenLastCalledWith("/api/pulse?tag=t1", expect.anything());
    expect(await screen.findByText("Nothing urgent in the parts we could check.")).toBeInTheDocument();
    // The PDF is of everything, so it isn't offered beside a part.
    expect(screen.queryByRole("button", { name: "One-page summary (PDF)" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Tag"), { target: { value: "none" } });
    expect(await screen.findByText(/Only what has no tag/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Tag"), { target: { value: "" } });
    expect(await screen.findByText("Nothing urgent in what we checked.")).toBeInTheDocument();
  });

  it("says how much of the asset list was seen", async () => {
    answer(pulse({ assets: { known: 9, byKind: [{ kind: "web_host", known: 7, seenRecently: 5 }, { kind: "kit_item", known: 2, seenRecently: null }] } }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("Websites and hostnames: 5 of 7 seen recently")).toBeInTheDocument();
    expect(screen.getByText("Office kit: 2, listed, not looked for")).toBeInTheDocument();
  });

  it("downloads the one-page summary, and says so when it can't", async () => {
    const fetchMock = answer(pulse());
    render(<PulsePanel token="tok" />);
    const button = await screen.findByRole("button", { name: "One-page summary (PDF)" });
    fetchMock.mockResolvedValue({ ok: false, json: async () => ({}) });
    button.click();
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be downloaded");
    expect(fetchMock).toHaveBeenLastCalledWith("/api/pulse/summary-pdf", { headers: { Authorization: "Bearer tok" } });
  });

  it("compares open findings with a month ago, but not against a count that isn't whole", async () => {
    const trend = { since: "2026-11-29", open: 18, critical: 3 };
    const findings = { ...pulse().findings!, open: 12 };
    answer({ ...pulse({ findings }), trend });
    const { unmount } = render(<PulsePanel token="tok" />);
    expect(await screen.findByText("6 fewer open findings than on 29 November: 18 then, 12 now.")).toBeInTheDocument();
    unmount();
    answer({ ...pulse({ findings: { ...findings, complete: false } }), trend });
    render(<PulsePanel token="tok" />);
    await screen.findByText(/counts are minimums/);
    expect(screen.queryByText(/than on 29 November/)).toBeNull();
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
    answer(pulse({ findings: { open: 1000, critical: 1, high: 2, info: 0, knownExploited: 0, overdue: null, inProgress: 0, accepted: 0, setAside: 0, complete: false } }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("1000+")).toBeInTheDocument();
    expect(screen.getByText(/counts are minimums/)).toBeInTheDocument();
  });

  it("shows the week's change with every event behind it, time to fix and what we know about", async () => {
    answer(
      pulse({
        change: {
          since: "2026-12-17T09:00:00Z",
          found: 1,
          fixed: 1,
          events: [
            { kind: "found", host: "shop.example", checkId: "a", severity: "high", title: "Old TLS version", at: "2026-12-22T09:00:00Z" },
            { kind: "fixed", host: "shop.example", checkId: "b", severity: "low", title: "Missing header", at: "2026-12-20T09:00:00Z" },
          ],
        },
        timeToFix: { days: 90, cases: 1, medianDays: 0.4, bySeverity: { critical: { cases: 1, medianDays: 0.4 }, high: { cases: 0, medianDays: null }, medium: { cases: 0, medianDays: null }, low: { cases: 0, medianDays: null } } },
        assets: { known: 4, byKind: [{ kind: "web_host", known: 3, seenRecently: 2 }, { kind: "kit_item", known: 1, seenRecently: null }] },
      })
    );
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("1 found, 1 fixed in the last 7 days")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "What changed" })).getAllByRole("listitem").map((l) => l.textContent)).toEqual(["Found: Old TLS version (high), shop.example", "Fixed: Missing header (low), shop.example"]);
    expect(screen.getByText("Under a day")).toBeInTheDocument();
    expect(screen.getByText("middle of 1 fix in 90 days")).toBeInTheDocument();
    expect(screen.getByText("1 not seen recently")).toBeInTheDocument();
  });

  it("names each finding that came back, even in a week when nothing was found or fixed", async () => {
    const item = { host: "shop.example", checkId: "a", severity: "high", title: "Old TLS version", goneAt: "2026-12-20T09:00:00Z", backAt: "2026-12-22T09:00:00Z" };
    answer(pulse({ change: { since: "2026-12-17T09:00:00Z", found: 0, fixed: 0, events: [] }, cameBack: { count: 3, items: [item] } }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("3 findings that looked fixed have come back in the last 7 days")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Came back" })).getAllByRole("listitem").map((l) => l.textContent)).toEqual(["Old TLS version (high), shop.example: gone on 20 December, back on 22 December"]);
    expect(screen.getByText("And 2 more.")).toBeInTheDocument();
  });

  it("says nothing about findings coming back when none did", async () => {
    answer(pulse({ cameBack: { count: 0, items: [] } }));
    render(<PulsePanel token="tok" />);
    await screen.findByText("Nothing urgent in what we checked.");
    expect(screen.queryByText(/come back/)).not.toBeInTheDocument();
  });

  it("says nothing changed, and gives no time to fix when nothing was fixed", async () => {
    const none = { cases: 0, medianDays: null };
    answer(pulse({ change: { since: "2026-12-17T09:00:00Z", found: 0, fixed: 0, events: [] }, timeToFix: { days: 90, ...none, bySeverity: { critical: none, high: none, medium: none, low: none } } }));
    render(<PulsePanel token="tok" />);
    expect(await screen.findByText("Nothing found or fixed in the last 7 days.")).toBeInTheDocument();
    expect(screen.queryByText("Time to fix")).not.toBeInTheDocument();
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

  it("says when an uptime reading is too old to be about now, and doesn't call that all clear", async () => {
    answer(pulse({ uptime: { down: 0, monitored: 3, notKnown: 2 } }));
    render(<PulsePanel token="t" />);
    expect(await screen.findByText("of 3 watched for uptime, 2 not known")).toBeInTheDocument();
    expect(screen.getByText("Nothing urgent in the parts we could check.")).toBeInTheDocument();
  });
});
