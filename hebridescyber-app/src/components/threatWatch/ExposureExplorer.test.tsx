import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ListedExposure } from "@/lib/threatWatch/exposureList";
import { STARTER_VIEWS } from "@/lib/threatWatch/filters";
import type { SavedView } from "@/lib/threatWatch/views";
import type { Options } from "./api";

vi.mock("./FixTracker", () => ({ FixTracker: ({ assetLabel }: { assetLabel: string }) => <p>Tracker for {assetLabel}</p> }));
import { ExposureExplorer, specFromQuery } from "./ExposureExplorer";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const ME = id(1), SAM = id(2), FINANCE = id(3), SALES = id(4);

const exposure = (n: number, over: Partial<ListedExposure> = {}): ListedExposure =>
  ({
    id: `e${n}`, assetId: `a${n}`, asset: { kind: "web_host", kindLabel: "Website", label: `s${n}.example` },
    threat: { slug: "nemesiis", name: "NemesIIS", severity: "critical", kev: true, epss: 0.9 },
    verdict: "exposed", verdictLabel: "Exposed", confidence: "high", confidenceLabel: "High", confidenceText: "We saw it.", reason: "version_in_range", reasonText: "The version is affected.", caveat: null, evidence: { source: "web_scan", observed: {}, ruleId: null, catalogueVersion: 1, observedAt: null },
    status: "open", statusLabel: "Open", workStatus: "open", workStatusLabel: "Open", awaitingApproval: false, mitigated: false,
    priority: { score: 90 - n, reason: "Critical severity, KEV listed" }, context: { criticality: "high", environment: null, tags: [{ id: FINANCE, name: "Finance" }] },
    assignee: null, dueAt: "2026-12-15T00:00:00Z", overdue: true, checkError: null, firstSeenAt: "2026-12-01T00:00:00Z", lastCheckedAt: "2026-12-16T00:00:00Z", lastChangedAt: "2026-12-01T00:00:00Z", ...over,
  }) as ListedExposure;
const saved = (over: Partial<SavedView> = {}): SavedView =>
  ({ id: "v1", name: "Urgent", shared: false, mine: true, isDefault: false, canEdit: true, filters: { verdict: ["exposed"] }, sort: "due", group: null, columns: ["threat", "status"], broken: null, ...over }) as SavedView;

const OPTIONS: Options = {
  threats: [{ slug: "nemesiis", name: "NemesIIS" }],
  tags: [{ id: FINANCE, name: "Finance" }, { id: SALES, name: "Sales" }],
  people: [{ id: ME, email: "me@example.test", role: "owner" }, { id: SAM, email: "sam@example.test", role: "developer" }],
  viewerId: ME,
  rights: { act: true, tag: true, manageTags: true, context: true, devices: true },
};

type Reply = { status: number; body: unknown };
const fetchMock = vi.fn();
let options: Reply, views: Reply, list: (q: URLSearchParams) => Reply, write: (method: string, path: string, body: Record<string, unknown>) => Reply;
/** The list calls, as their query strings. */
const asked = () => fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => /\/exposures(\?|$)/.test(u)).map((u) => new URLSearchParams(u.split("?")[1]));
const sent = () => fetchMock.mock.calls.filter((c) => c[1].method !== "GET").map((c) => [c[1].method, String(c[0]), c[1].body ? JSON.parse(c[1].body) : undefined]);

beforeEach(() => {
  window.history.replaceState(null, "", "/dashboard/threats/exposures");
  options = { status: 200, body: OPTIONS };
  views = { status: 200, body: { views: [] } };
  list = (q) => ({ status: 200, body: { exposures: [exposure(1), exposure(2)], nextCursor: null, total: q.has("cursor") ? null : 2, groups: null } });
  write = () => ({ status: 200, body: {} });
  fetchMock.mockReset().mockImplementation(async (url: string, init: { method: string; body?: string }) => {
    const [path, qs] = url.split("?");
    const r =
      init.method !== "GET" ? write(init.method, path, init.body ? JSON.parse(init.body) : {})
      : path.endsWith("/options") ? options
      : path.endsWith("/views") ? views
      : list(new URLSearchParams(qs));
    return { ok: r.status < 400, status: r.status, json: async () => r.body };
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const show = async (initialQuery = "", account?: string) => {
  render(<ExposureExplorer token="tok" account={account} initialQuery={initialQuery} />);
  await screen.findByText("2 exposures", { exact: false });
  await screen.findByText("s1.example");
  return userEvent.setup();
};

it("keeps the filters someone chose when their sign-in is renewed", async () => {
  views = { status: 200, body: { views: [saved({ isDefault: true })] } };
  const { rerender } = render(<ExposureExplorer token="tok" initialQuery="" />);
  await screen.findByText("s1.example");
  await userEvent.setup().selectOptions(screen.getByLabelText("Sort by"), "asset");
  await waitFor(() => expect(asked().at(-1)!.get("sort")).toBe("asset"));
  rerender(<ExposureExplorer token="tok-2" initialQuery="" />);
  await waitFor(() => expect(fetchMock.mock.calls.filter((c) => String(c[0]).includes("/views") && c[1].headers.Authorization === "Bearer tok-2")).toHaveLength(1));
  await waitFor(() => expect(asked().length).toBeGreaterThan(2));
  expect(asked().at(-1)!.get("sort")).toBe("asset");
  expect(window.location.search).toContain("sort=asset");
});

describe("specFromQuery", () => {
  it("reads a link, and says when it can't rather than dropping a filter", () => {
    expect(specFromQuery("")).toBeNull();
    expect(specFromQuery("account=x")).toBeNull();
    expect(specFromQuery("verdict=exposed&verdict=error&sort=due&group=tag&columns=owner,threat,nope")).toEqual({
      spec: { filters: { verdict: ["exposed", "error"] }, sort: "due", group: "tag", columns: ["threat", "owner"] },
      problem: null,
    });
    const bad = specFromQuery("verdict=safe&kev=yes");
    expect(bad?.problem).toBeTruthy();
    expect(bad?.spec.filters).toEqual({});
  });
});

describe("the list", () => {
  it("shows each exposure, why it ranks where it does, and keeps the address in step", async () => {
    const user = await show("verdict=exposed");
    expect(asked()[0].get("verdict")).toBe("exposed");
    const row = screen.getByText("s1.example").closest("tr")!;
    expect(within(row).getByText("89")).toBeInTheDocument();
    expect(within(row).getByText("Critical severity, KEV listed")).toBeInTheDocument();
    expect(within(row).getByText("Overdue: was due 15 Dec 2026")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Sort by"), "due");
    await waitFor(() => expect(asked().at(-1)!.get("sort")).toBe("due"));
    expect(window.location.search).toBe("?verdict=exposed&sort=due");
  });

  it("opens a row for the reason, the asset's details and the fix tracker", async () => {
    const user = await show();
    await user.click(screen.getByRole("button", { name: "Details: NemesIIS on s1.example" }));
    expect(screen.getByText("The version is affected.")).toBeInTheDocument();
    expect(screen.getByText("Tracker for s1.example")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Environment"), "production");
    expect(sent()).toEqual([["PATCH", "/api/threats/assets/a1", { environment: "production" }]]);
    await user.selectOptions(await screen.findByLabelText("Add a tag"), SALES);
    await waitFor(() => expect(sent().at(-1)).toEqual(["POST", "/api/threats/exposures/bulk", { action: "tag_add", ids: ["e1"], tag: SALES }]));
    // A refusal is shown, in a 200 too.
    write = () => ({ status: 200, body: { results: [{ id: "e1", ok: false, error: "That tag has gone." }] } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Remove the tag Finance from s1.example" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Remove the tag Finance from s1.example" }));
    expect(await screen.findByText("That tag has gone.")).toBeInTheDocument();
  });

  it("says what a status doesn't mean", async () => {
    list = () => ({
      status: 200,
      body: {
        exposures: [
          exposure(1, { workStatus: "mitigated", workStatusLabel: "Mitigated", mitigated: true }),
          exposure(2, { status: "risk_requested", awaitingApproval: true }),
          exposure(3, { status: "no_longer_seen", workStatus: "resolved", workStatusLabel: "Resolved", dueAt: null, overdue: false }),
          exposure(4, { status: "in_progress", workStatus: "in_progress", workStatusLabel: "In progress", mitigated: true, verdict: "error", checkError: { text: "Timed out." } as never, assignee: id(9) }),
          exposure(5, { status: null, workStatus: null, workStatusLabel: null, asset: { kind: "device", kindLabel: "Device", label: "Laptop" } as never }),
        ],
        nextCursor: null, total: 2, groups: null,
      },
    });
    await show("columns=verdict,confidence,status,owner,asset_kind,tags,criticality,environment,first_seen,deadline");
    expect(screen.getByText("Risk acceptance waiting for approval")).toBeInTheDocument();
    expect(screen.getByText("No longer seen, not confirmed fixed")).toBeInTheDocument();
    expect(screen.getByText("Mitigation in place")).toBeInTheDocument();
    expect(screen.getByText("The last check failed")).toBeInTheDocument();
    expect(screen.getByText("Someone no longer on the team")).toBeInTheDocument();
    expect(screen.getByText("Nothing to fix")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\bsafe\b/i);
  });

  it("reads more pages, and keeps them after a change", async () => {
    list = (q) => ({ status: 200, body: q.get("cursor") ? { exposures: [exposure(2), exposure(3)], nextCursor: null } : { exposures: [exposure(1), exposure(2)], nextCursor: "c1", total: 2 } });
    const user = await show();
    await user.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByText("s3.example")).toBeInTheDocument();
    expect(screen.getAllByText("s2.example")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
  });

  it("a failure is never an empty list", async () => {
    list = () => ({ status: 500, body: { error: "Something broke." } });
    render(<ExposureExplorer token="tok" initialQuery="" />);
    expect(await screen.findByText(/We couldn't load this list/)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing matches/)).toBeNull();
    list = () => ({ status: 200, body: { exposures: [], nextCursor: null, total: 0 } });
    await userEvent.setup().click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/Nothing matches\. That only covers what our scans and agents can see\./)).toBeInTheDocument();
  });

  it("shows the plan's answer, or a retry, when it can't start", async () => {
    options = { status: 403, body: { error: "Pro shows every exposure.", code: "plan_required" } };
    const { unmount } = render(<ExposureExplorer token="tok" initialQuery="" />);
    expect(await screen.findByRole("link", { name: "Compare plans" })).toHaveAttribute("href", "/pricing");
    unmount();
    options = { status: 500, body: {} };
    render(<ExposureExplorer token="tok" initialQuery="" />);
    await screen.findByText(/We couldn't load your exposures/);
    options = { status: 200, body: OPTIONS };
    await userEvent.setup().click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("s1.example")).toBeInTheDocument();
  });
});

describe("filters", () => {
  it("apply together from the panel by keyboard, show as chips, and clear one at a time", async () => {
    const user = await show();
    screen.getByRole("button", { name: "Filters" }).focus();
    await user.keyboard("{Enter}");
    const form = screen.getByRole("form", { name: "Filters" });
    await user.type(within(form).getByLabelText("Asset name starts with"), "shop");
    within(form).getByLabelText("Possibly exposed").focus();
    await user.keyboard(" ");
    await user.selectOptions(within(form).getByLabelText("Owner"), "me");
    await user.selectOptions(within(form).getByLabelText("CISA's exploited list (KEV)"), "yes");
    await user.type(within(form).getByLabelText("EPSS at least (%)"), "50");
    await user.click(within(form).getByLabelText("No tags"));
    const before = asked().length;
    within(form).getByRole("button", { name: "Apply filters" }).focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(asked().length).toBe(before + 1));
    expect(Object.fromEntries(asked().at(-1)!)).toEqual({ verdict: "possibly_exposed", tag: "none", assignee: "me", kev: "yes", min_epss: "0.5", q: "shop", sort: "priority" });
    const chips = screen.getByRole("list", { name: "Filters in use" });
    await user.click(within(chips).getByRole("button", { name: "Remove filter: Owner: Me" }));
    await waitFor(() => expect(asked().at(-1)!.has("assignee")).toBe(false));
    await user.click(within(chips).getByRole("button", { name: "Clear all" }));
    await waitFor(() => expect([...asked().at(-1)!.keys()]).toEqual(["sort"]));
  });

  it("refuses dates the wrong way round, and says when a list is missing", async () => {
    options = { status: 200, body: { ...OPTIONS, tags: null, threats: null, people: null } };
    const user = await show();
    await user.click(screen.getByRole("button", { name: "Filters" }));
    expect(screen.getAllByText(/We couldn't load this list\. Reload/)).toHaveLength(2);
    const form = screen.getByRole("form", { name: "Filters" });
    await user.type(within(form).getByLabelText("First seen from"), "2026-12-10");
    await user.type(within(form).getByLabelText("First seen to"), "2026-12-01");
    await user.click(within(form).getByRole("button", { name: "Apply filters" }));
    expect(within(form).getByRole("alert")).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("form", { name: "Filters" })).toBeNull();
  });

  it("a link it can't read says so and shows everything", async () => {
    await show("verdict=safe");
    expect(screen.getByText(/So this is every exposure, not a filtered list/)).toBeInTheDocument();
    expect(asked()[0].has("verdict")).toBe(false);
  });

  it("columns can be chosen, but never none", async () => {
    const user = await show("columns=status");
    await user.click(screen.getByRole("button", { name: "Columns" }));
    expect(screen.getByRole("checkbox", { name: "Status" })).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: "Tags" }));
    expect(screen.getByRole("columnheader", { name: "Tags" })).toBeInTheDocument();
  });
});

describe("groups", () => {
  it("show counts, and read a group's rows when it's opened", async () => {
    list = (q) =>
      q.get("group")
        ? { status: 200, body: { exposures: [], nextCursor: null, total: 2, groups: [{ key: FINANCE, label: "Finance", total: 2, exposed: 1, possibly: 1, overdue: 1, topPriority: 89 }, { key: "none", label: null, total: 1, exposed: 0, possibly: 0, overdue: 0, topPriority: 0 }] } }
        : { status: 200, body: { exposures: [exposure(1)], nextCursor: null, total: 1 } };
    render(<ExposureExplorer token="tok" initialQuery="group=tag&kev=yes" />);
    const user = userEvent.setup();
    const finance = await screen.findByRole("button", { name: /Finance.*2 exposures, 1 exposed, 1 possibly exposed, 1 overdue/ });
    expect(screen.getByRole("button", { name: /No tags/ })).toBeInTheDocument();
    await user.click(finance);
    expect(await screen.findByText("s1.example")).toBeInTheDocument();
    expect(Object.fromEntries(asked().at(-1)!)).toEqual({ kev: "yes", tag: FINANCE, sort: "priority" });
    await user.click(finance);
    expect(screen.queryByText("s1.example")).toBeNull();
  });

  it("names people, and offers a retry", async () => {
    list = () => ({ status: 500, body: {} });
    render(<ExposureExplorer token="tok" initialQuery="group=owner" />);
    const user = userEvent.setup();
    await screen.findByText(/We couldn't load this list/);
    list = () => ({ status: 200, body: { exposures: [], nextCursor: null, total: 2, groups: [{ key: SAM, total: 1, exposed: 1, possibly: 0, overdue: 0 }, { key: "unassigned", total: 1, exposed: 1, possibly: 0, overdue: 0 }, { key: id(9), total: 1, exposed: 1, possibly: 0, overdue: 0 }] } });
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: /sam@example\.test/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Unassigned/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Someone no longer on the team/ })).toBeInTheDocument();
  });
});

describe("views", () => {
  it("opens on the default view, and a link beats it", async () => {
    views = { status: 200, body: { views: [saved({ isDefault: true })] } };
    const { unmount } = render(<ExposureExplorer token="tok" initialQuery="" />);
    await screen.findByText("s1.example");
    expect(Object.fromEntries(asked()[0])).toEqual({ verdict: "exposed", sort: "due" });
    expect(screen.getByLabelText("View")).toHaveDisplayValue("Urgent (default)");
    unmount();
    fetchMock.mockClear();
    await show("kev=yes");
    expect(Object.fromEntries(asked()[0])).toEqual({ kev: "yes", sort: "priority" });
  });

  it("offers every starter view", async () => {
    const user = await show();
    for (const v of STARTER_VIEWS) expect(screen.getByRole("option", { name: v.name })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("View"), "KEV only");
    await waitFor(() => expect(asked().at(-1)!.get("kev")).toBe("yes"));
    // Nobody's to change or delete.
    expect(screen.queryByRole("button", { name: "Delete view" })).toBeNull();
    await user.selectOptions(screen.getByLabelText("View"), "All exposures");
    await waitFor(() => expect(asked().at(-1)!.has("kev")).toBe(false));
  });

  it("saves the list as it is now, and can share, default, update and delete it", async () => {
    let stored = saved({ name: "Mine", filters: { kev: true }, sort: "priority", columns: ["threat"] });
    write = (method, _path, body) => {
      if (method === "DELETE") return { status: 200, body: {} };
      stored = { ...stored, ...(body as Partial<SavedView>), isDefault: Boolean(body.is_default), shared: Boolean(body.shared ?? stored.shared) };
      return { status: 200, body: { view: stored } };
    };
    const user = await show("kev=yes&columns=threat");
    await user.click(screen.getByRole("button", { name: "Save as a view" }));
    await user.type(screen.getByLabelText("Name"), "Mine");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Saved Mine.")).toBeInTheDocument();
    expect(sent()[0]).toEqual(["POST", "/api/threats/views", { name: "Mine", shared: false, filters: { kev: true }, sort: "priority", group: null, columns: ["threat"] }]);
    await user.click(screen.getByRole("button", { name: "Share with the team" }));
    expect(await screen.findByText("Everyone on the account can use this view now.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open here by default" }));
    expect(await screen.findByText("This page now opens on Mine.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Sort by"), "asset");
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(sent().at(-1)![2]).toMatchObject({ sort: "asset" }));
    await user.click(screen.getByRole("button", { name: "Delete view" }));
    await user.click(screen.getByRole("button", { name: "Delete Mine for everyone" }));
    expect(await screen.findByText("Deleted Mine.")).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /Mine/ })).toBeNull();
  });

  it("shows a refusal, a broken view and views that couldn't be read", async () => {
    views = { status: 200, body: { views: [saved({ name: "Old", broken: "Unknown filter: colour." })] } };
    write = () => ({ status: 409, body: { error: "You already have a view with that name." } });
    const user = await show();
    expect(screen.getByRole("option", { name: "Old (needs updating)" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Save as a view" }));
    await user.type(screen.getByLabelText("Name"), "Old");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("You already have a view with that name.")).toBeInTheDocument();
  });

  it("someone who can't change exposures can't share, and a failed read says so", async () => {
    options = { status: 200, body: { ...OPTIONS, rights: { act: false, tag: false, manageTags: false, context: false, devices: false } } };
    views = { status: 500, body: {} };
    const user = await show();
    expect(screen.getByText(/We couldn't load your saved views/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save as a view" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Tags" })).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: "Select NemesIIS on s1.example" }));
    expect(screen.getByText("Your team role can read these but not change them.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Details: NemesIIS on s1.example" }));
    expect(screen.getByLabelText("Criticality")).toBeDisabled();
  });
});

describe("bulk actions", () => {
  it("assign the selected rows by keyboard, and keep only the refused ones selected", async () => {
    write = (_m, _p, body) => ({ status: 200, body: { results: (body.ids as string[]).map((x) => (x === "e2" ? { id: x, ok: false, error: "That's closed." } : { id: x, ok: true, changed: true })), changed: 1, failed: 1 } });
    const user = await show();
    expect(screen.queryByRole("region", { name: "Bulk actions" })).toBeNull();
    screen.getByRole("checkbox", { name: "Select all 2 shown" }).focus();
    await user.keyboard(" ");
    const bar = screen.getByRole("region", { name: "Bulk actions" });
    expect(within(bar).getByText("2 selected")).toBeInTheDocument();
    within(bar).getByRole("button", { name: "Assign" }).focus();
    await user.keyboard("{Enter}");
    await user.selectOptions(within(bar).getByLabelText("Who's fixing them"), SAM);
    within(bar).getByRole("button", { name: "Assign 2" }).focus();
    await user.keyboard("{Enter}");
    expect(await within(bar).findByText("1 assigned. 1 didn't go through.")).toBeInTheDocument();
    expect(sent()).toEqual([["POST", "/api/threats/exposures/bulk", { action: "assign", assignee: SAM, ids: ["e1", "e2"] }]]);
    expect(within(bar).getByText("1 selected")).toBeInTheDocument();
    expect(within(bar).getByRole("list", { name: "What didn't go through" })).toHaveTextContent("NemesIIS on s2.example: That's closed.");
  });

  it("tag, ask to accept a risk, and check it's fixed", async () => {
    write = (_m, _p, body) => ({ status: 200, body: { results: (body.ids as string[]).map((x) => ({ id: x, ok: true, changed: true })), changed: 1, failed: 0 } });
    const user = await show("", id(8));
    const pick = async () => user.click(screen.getByRole("checkbox", { name: "Select NemesIIS on s1.example" }));
    await pick();
    await user.click(within(screen.getByRole("region", { name: "Bulk actions" })).getByRole("button", { name: "Tag" }));
    await user.selectOptions(screen.getByLabelText("Tag", { selector: "select" }), SALES);
    await user.click(screen.getByRole("button", { name: "Add tag" }));
    expect(await screen.findByText("Tag added to 1.")).toBeInTheDocument();
    await pick();
    await user.click(screen.getByRole("button", { name: "Accept risk" }));
    expect(screen.getByText(/An accepted risk isn't a fix/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Why these can't be fixed yet/), "Waiting on the vendor's fix.");
    await user.click(screen.getByRole("button", { name: "Ask for approval" }));
    expect(await screen.findByText("Asked for 1. Each one needs approving before it counts as accepted.")).toBeInTheDocument();
    await pick();
    await user.click(screen.getByRole("button", { name: "Check it's fixed" }));
    expect(await screen.findByText(/1 queued to check/)).toBeInTheDocument();
    expect(sent().map((s) => [s[1], (s[2] as { action: string }).action])).toEqual(["tag_add", "request_risk", "recheck"].map((a) => [`/api/threats/exposures/bulk?account=${id(8)}`, a]));
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("region", { name: "Bulk actions" })).toBeNull();
  });

  it("stop at 100, and at 25 for a check", async () => {
    let n = 26;
    list = () => ({ status: 200, body: { exposures: Array.from({ length: n }, (_, i) => exposure(i + 1)), nextCursor: null, total: 2 } });
    const user = await show();
    await user.click(screen.getByRole("checkbox", { name: "Select all 26 shown" }));
    expect(screen.getByRole("button", { name: "Check it's fixed" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Assign" })).toBeEnabled();
    n = 101;
    await user.selectOptions(screen.getByLabelText("Sort by"), "asset");
    await user.click(await screen.findByRole("checkbox", { name: "Select all 101 shown" }));
    expect(screen.getByText("Choose at most 100 at a time.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Assign" })).toBeDisabled();
  }, 30_000);

  it("a refused action changes nothing and says so, and new filters clear the selection", async () => {
    write = () => ({ status: 500, body: { error: "Couldn't do that." } });
    const user = await show("kev=yes");
    await user.click(screen.getByRole("checkbox", { name: "Select NemesIIS on s1.example" }));
    await user.click(screen.getByRole("button", { name: "Check it's fixed" }));
    expect(await screen.findByText("Couldn't do that.")).toBeInTheDocument();
    expect(screen.getByText("1 selected")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Remove filter: KEV listed" }));
    expect(screen.queryByText("1 selected")).toBeNull();
  });
});

describe("tags", () => {
  it("are made and deleted under Tags", async () => {
    const user = await show();
    await user.click(screen.getByRole("button", { name: "Tags" }));
    const box = screen.getByRole("region", { name: "Tags" });
    await user.type(within(box).getByRole("textbox"), "Warehouse");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(sent()).toEqual([["POST", "/api/threats/tags", { name: "Warehouse" }]]));
    write = () => ({ status: 409, body: { error: "There's already a tag called that." } });
    await user.type(within(box).getByRole("textbox"), "Sales");
    await user.keyboard("{Enter}");
    expect(await within(box).findByText("There's already a tag called that.")).toBeInTheDocument();
  });
});
