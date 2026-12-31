import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ThreatReportItem, TrackerView } from "@/lib/threatWatch/tracker";
import { AccountPicker } from "./AccountPicker";
import { eventText, FixTracker, RECHECK_POLL_MS } from "./FixTracker";
import { ThreatTimeline } from "./ThreatTimeline";

const push = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));

const ME = "u-me", OTHER = "u-other";
const base: TrackerView = {
  id: "e1",
  ownerId: "o1",
  status: "open",
  statusLabel: "Open",
  nextStatuses: ["in_progress", "patched_unverified"],
  assignee: null,
  patchedAt: null,
  dueAt: "2026-12-28T00:00:00.000Z",
  overdue: false,
  timeline: { disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", openedAt: "2026-12-14T00:00:00.000Z", alertedAt: null, firstAlertedAt: null, patchedAt: null, verifiedAt: null, state: "open", within14: "pending", timeToFixMs: null },
  history: [{ at: "2026-12-14T00:00:00.000Z", kind: "opened", from: null, to: "open", actor: null, detail: {} }],
  risk: { available: true, pending: null, accepted: null, statement: null, canRequest: true, canRequestNotAffected: false, canDecide: false, selfApproval: false },
  ticket: { available: true, link: null, canCreate: false },
  checklist: [{ position: 0, text: "Rotate the machine keys.", linkUrl: "https://vendor.example/keys", done: null }],
  recheck: { kind: "scan", available: true, description: "Reads the server version.", nextReportAt: null, latest: null },
  people: [{ id: ME, email: "me@example.test", role: "owner" }, { id: OTHER, email: "other@example.test", role: "admin" }],
  mitigations: { available: true, active: [], canEdit: true },
  notes: { available: true, items: [] },
  tests: [],
  canAct: true,
};
const view = (over: Partial<TrackerView> = {}): TrackerView => ({ ...base, ...over });

const fetchMock = vi.fn();
let current: TrackerView;
let reply: (method: string, path: string, body: unknown) => { status: number; body: unknown } | null;
const sent = () => fetchMock.mock.calls.filter((c) => c[1].method !== "GET").map((c) => [c[1].method, String(c[0]).replace("/api/threats/exposures/e1", ""), c[1].body ? JSON.parse(c[1].body) : undefined]);

beforeEach(() => {
  current = view();
  reply = () => null;
  fetchMock.mockReset().mockImplementation(async (url: string, init: { method: string; body?: string }) => {
    const r = (init.method !== "GET" && reply(init.method, url, init.body && JSON.parse(init.body))) || { status: 200, body: { tracker: current } };
    return { ok: r.status < 400, status: r.status, json: async () => r.body };
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const open = async (t = current, onStatus = vi.fn()) => {
  current = t;
  render(<FixTracker token="tok" slug="big-one" exposureId="e1" assetLabel="www.example.test" onStatus={onStatus} />);
  await screen.findByRole("region", { name: "Fix tracker for www.example.test" });
  return onStatus;
};

describe("FixTracker", () => {
  it("shows where the fix stands, and dates without claiming a fix", async () => {
    await open();
    expect(screen.getByText(/Due 28 Dec 2026/)).toBeInTheDocument();
    expect(screen.getByText("Not confirmed")).toBeInTheDocument();
    expect(screen.getByText(/Fixed within 14 days of us finding it: Still inside 14 days\./)).toBeInTheDocument();
    expect(screen.getByText(/guidance, not proof that the system is clean/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\bsafe\b/i);
  });

  it("adds a note, and offers to delete only your own", async () => {
    const user = userEvent.setup();
    const note = (id: string, over = {}) => ({ id, body: `Note ${id}`, by: OTHER, at: "2026-12-15T09:00:00.000Z", mine: false, ...over });
    await open(view({ notes: { available: true, items: [note("one"), note("two", { by: ME, mine: true }), note("three", { by: null })] } }));
    expect(screen.getAllByRole("button", { name: /Delete your note/ })).toHaveLength(1);
    expect(screen.getByText(/Someone no longer on the account/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add note" })).toBeDisabled();
    await user.type(screen.getByLabelText("Add a note"), "  Asked the host  ");
    await user.click(screen.getByRole("button", { name: "Add note" }));
    await waitFor(() => expect(sent()).toEqual([["POST", "/notes", { body: "Asked the host" }]]));
    await waitFor(() => expect(screen.getByLabelText("Add a note")).toHaveValue(""));
  });

  it("notes are read-only for an auditor, and hidden when there are none for them or no server support", async () => {
    await open(view({ canAct: false, notes: { available: true, items: [{ id: "n", body: "Looked", by: ME, at: "2026-12-15T09:00:00.000Z", mine: true }] } }));
    expect(screen.getByText("Looked")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /note/i })).toBeNull();
  });

  it("starts work, assigns it, and tells the row", async () => {
    const user = userEvent.setup();
    const onStatus = await open();
    current = view({ status: "in_progress", statusLabel: "In progress", nextStatuses: ["patched_unverified"] });
    await user.click(screen.getByRole("button", { name: "Start work" }));
    expect(await screen.findByText("Moved to In progress.")).toBeInTheDocument();
    expect(onStatus).toHaveBeenLastCalledWith("In progress");
    current = { ...current, assignee: OTHER };
    await user.selectOptions(screen.getByLabelText("Who's fixing it"), OTHER);
    expect(await screen.findByText("Assigned to other@example.test.")).toBeInTheDocument();
    expect(sent()).toEqual([["PATCH", "", { status: "in_progress" }], ["PATCH", "", { assignee: OTHER }]]);
  });

  it("marks it patched today, or on an earlier date, and says it still needs a check", async () => {
    const user = userEvent.setup();
    await open();
    await user.click(screen.getByRole("button", { name: "I've patched it" }));
    current = view({ status: "patched_unverified", statusLabel: "Patched, not yet confirmed", nextStatuses: ["in_progress", "patched_unverified"] });
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/A check still has to confirm it/)).toBeInTheDocument();
    expect(screen.getByText("We count this as fixed once a check confirms it.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Not patched after all" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "I've patched it" }));
    const date = screen.getByLabelText("Patched on");
    await user.clear(date);
    await user.type(date, "2026-01-02");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()).toEqual([["PATCH", "", { status: "patched_unverified" }], ["PATCH", "", { status: "patched_unverified", patched_at: "2026-01-02T23:59:59.000Z" }]]);
  });

  it("shows a refusal, and what's true now", async () => {
    const user = userEvent.setup();
    await open();
    reply = () => ({ status: 409, body: { error: "That move isn't possible from here." } });
    current = view({ status: "verified_fixed", statusLabel: "Fixed (confirmed)", nextStatuses: [], dueAt: null });
    await user.click(screen.getByRole("button", { name: "Start work" }));
    expect(await screen.findByText("That move isn't possible from here.")).toBeInTheDocument();
    expect(screen.getByText("Fixed (confirmed)")).toBeInTheDocument();
  });

  it("offers retry when it can't load", async () => {
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    render(<FixTracker token="tok" slug="big-one" exposureId="e1" assetLabel="www.example.test" />);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/Due 28 Dec 2026/)).toBeInTheDocument();
  });

  it("a viewer sees it all and can change nothing", async () => {
    await open(view({ canAct: false, nextStatuses: [], assignee: "gone", risk: { ...base.risk, canRequest: false }, recheck: { ...base.recheck, available: false }, mitigations: { available: true, canEdit: false, active: [{ id: "m1", description: "Blocked at the firewall", by: null, at: "2026-12-12T09:00:00Z" }] } }));
    expect(screen.getByText("Blocked at the firewall")).toBeInTheDocument();
    expect(screen.getByText("With: someone no longer on the account")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByRole("checkbox")).toBeDisabled();
  });

  it("ticks a checklist step", async () => {
    const user = userEvent.setup();
    await open();
    current = view({ checklist: [{ ...base.checklist![0], done: { by: ME, at: "2026-12-15T10:00:00.000Z" } }] });
    await user.click(screen.getByRole("checkbox", { name: "Rotate the machine keys." }));
    expect(await screen.findByText(/Done by me@example.test/)).toBeInTheDocument();
    expect(sent()).toEqual([["PUT", "/checklist", { position: 0, done: true }]]);
  });
});

describe("Check it's fixed", () => {
  const latest = { id: "r1", state: "queued" as const, requestedAt: "2026-12-15T10:00:00.000Z", settledAt: null, outcome: null, outcomeLabel: null, note: null };

  it("queues a check and follows it to the answer", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await open();
    reply = () => ({ status: 202, body: { message: "Checking now." } });
    current = view({ recheck: { ...base.recheck, latest } });
    await user.click(screen.getByRole("button", { name: "Check it's fixed on www.example.test" }));
    expect(await screen.findByText(/Waiting to start/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Checking www.example.test" })).toBeDisabled();
    current = view({ recheck: { ...base.recheck, latest: { ...latest, state: "running" } } });
    await act(() => vi.advanceTimersByTimeAsync(RECHECK_POLL_MS));
    expect(await screen.findByText(/Checking now\. This updates by itself/)).toBeInTheDocument();
    current = view({ recheck: { ...base.recheck, latest: { ...latest, state: "done", settledAt: "2026-12-15T10:05:00.000Z", outcome: "couldnt_check", outcomeLabel: "Couldn't check", note: "The site didn't answer." } } });
    await act(() => vi.advanceTimersByTimeAsync(RECHECK_POLL_MS));
    expect(await screen.findByText(/Couldn't check\. The site didn't answer\./)).toBeInTheDocument();
    // Settled: no more asking.
    const calls = fetchMock.mock.calls.length;
    await act(() => vi.advanceTimersByTimeAsync(RECHECK_POLL_MS * 3));
    expect(fetchMock.mock.calls.length).toBe(calls);
  });

  it("says when a device reports next, and what to do for office kit", async () => {
    await open(view({ recheck: { kind: "agent", available: true, description: null, nextReportAt: "2026-12-16T10:00:00.000Z", latest: null } }));
    expect(screen.getByText(/The next report is due around 16 Dec/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Check it's fixed/ })).toBeNull();
  });

  it("office kit is checked from its version", async () => {
    await open(view({ recheck: { kind: "kit", available: true, description: null, nextReportAt: null, latest: null } }));
    expect(screen.getByText(/Update its version in Kit Watch/)).toBeInTheDocument();
  });
});

describe("accepting a risk", () => {
  const pending = { kind: "accept_risk" as const, justification: null, requester: ME, reason: "Vendor fix due in January.", requestedAt: "2026-12-15T10:00:00.000Z", until: "2027-01-14T12:00:00.000Z", mine: true };
  const asked = (over: Partial<TrackerView["risk"]>) => view({ status: "risk_requested", statusLabel: "Risk acceptance requested", nextStatuses: [], risk: { ...base.risk, canRequest: false, pending, ...over } });

  it("says it isn't a fix before anyone asks", async () => {
    const user = userEvent.setup();
    await open();
    await user.click(screen.getByRole("button", { name: /Ask to accept the risk/ }));
    expect(screen.getByText(/never counts as patched for Cyber Essentials/)).toBeInTheDocument();
    const submit = screen.getByRole("button", { name: "Ask for approval" });
    expect(submit).toBeDisabled();
    await user.type(screen.getByLabelText(/Why it can't be fixed yet/), "Vendor fix due in January.");
    current = asked({});
    await user.click(submit);
    expect(await screen.findByText(/It needs approving/)).toBeInTheDocument();
    expect(sent()[0]).toEqual(["POST", "/risk", { action: "request", reason: "Vendor fix due in January.", until: expect.stringMatching(/^\d{4}-\d\d-\d\dT12:00:00\.000Z$/) }]);
  });

  it("whoever asked can't approve: it gives them a link for someone else", async () => {
    await open(asked({ canDecide: true }));
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(screen.getByText(/\/dashboard\/threats\/big-one\?account=o1$/)).toBeInTheDocument();
    current = view();
    await userEvent.setup().click(screen.getByRole("button", { name: "Withdraw" }));
    expect(await screen.findByText(/Withdrawn/)).toBeInTheDocument();
  });

  it("another person approves or refuses", async () => {
    const user = userEvent.setup();
    await open(asked({ canDecide: true, pending: { ...pending, requester: OTHER, mine: false } }));
    await user.click(screen.getByRole("button", { name: "Approve" }));
    await user.click(await screen.findByRole("button", { name: "Refuse" }));
    await waitFor(() => expect(sent()).toEqual([["POST", "/risk", { action: "approve" }], ["POST", "/risk", { action: "reject" }]]));
  });

  it("someone on their own types it", async () => {
    const user = userEvent.setup();
    await open(asked({ canDecide: true, selfApproval: true }));
    const approve = screen.getByRole("button", { name: "Approve" });
    expect(approve).toBeDisabled();
    await user.type(screen.getByLabelText("Type ACCEPT THE RISK"), "accept the risk");
    await user.click(approve);
    await waitFor(() => expect(sent()).toEqual([["POST", "/risk", { action: "approve", confirmation: "accept the risk" }]]));
  });

  it("an accepted risk says it isn't a fix, and who approved it", async () => {
    const accepted = { approver: ME, requester: OTHER, reason: "Vendor fix due.", until: "2027-01-14T12:00:00.000Z", selfApproved: false };
    await open(view({ status: "risk_accepted", statusLabel: "Risk accepted", nextStatuses: [], risk: { ...base.risk, canRequest: false, accepted } }));
    const alert = screen.getByText("Risk accepted until 14 Jan 2027").closest("[role]") ?? document.body;
    expect(within(alert as HTMLElement).getByText(/An accepted risk isn't a fix/)).toBeInTheDocument();
    expect(screen.getByText(/Asked for by other@example.test, approved by me@example.test/)).toBeInTheDocument();
  });
});

describe("marking it not affected", () => {
  const pending = { kind: "not_affected" as const, justification: "component_not_present" as const, requester: OTHER, reason: "The product isn't installed on this host.", requestedAt: "2026-12-15T10:00:00.000Z", until: "2026-12-15T10:00:00.000Z", mine: false };
  const asked = (over: Partial<TrackerView["risk"]>) => view({ status: "risk_requested", statusLabel: "Not affected requested", nextStatuses: [], risk: { ...base.risk, canRequest: false, pending, ...over } });

  it("asks with a reason and a note, says it isn't a fix, and can be cancelled", async () => {
    const user = userEvent.setup();
    await open(view({ risk: { ...base.risk, canRequestNotAffected: true } }));
    await user.click(screen.getByRole("button", { name: "Not affected? Say why" }));
    expect(screen.getAllByText(/Not affected isn't a fix/).length).toBeGreaterThan(0);
    const submit = screen.getAllByRole("button", { name: "Ask for approval" }).at(-1)!;
    expect(submit).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Why it isn't affected"), "component_not_present");
    await user.type(screen.getByLabelText(/What you checked/), "short");
    expect(submit).toBeDisabled();
    await user.type(screen.getByLabelText(/What you checked/), " but now long enough.");
    current = asked({});
    await user.click(submit);
    await waitFor(() => expect(sent()).toEqual([["POST", "/risk", { action: "request_not_affected", justification: "component_not_present", detail: "short but now long enough." }]]));
    expect(await screen.findByText(/asked to mark this asset not affected/)).toBeInTheDocument();
  });

  it("closes the form on cancel", async () => {
    const user = userEvent.setup();
    await open(view({ risk: { ...base.risk, canRequestNotAffected: true } }));
    await user.click(screen.getByRole("button", { name: "Not affected? Say why" }));
    await user.click(screen.getAllByRole("button", { name: "Cancel" }).at(-1)!);
    expect(screen.getByRole("button", { name: "Not affected? Say why" })).toBeInTheDocument();
  });

  it("someone else approves or refuses; the person who asked can't", async () => {
    const user = userEvent.setup();
    await open(asked({ canDecide: true }));
    expect(screen.getByText(/other@example.test asked to mark this asset not affected: The affected product isn't installed on this asset/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Approve" }));
    await user.click(await screen.findByRole("button", { name: "Refuse" }));
    await waitFor(() => expect(sent()).toEqual([["POST", "/risk", { action: "approve" }], ["POST", "/risk", { action: "reject" }]]));
  });

  it("alone on the account, whoever asked approves it themselves and is told it's recorded", async () => {
    const user = userEvent.setup();
    await open(asked({ canDecide: true, pending: { ...pending, requester: ME, mine: true } }));
    expect(screen.getByText(/so you can approve it yourself. It's recorded as self-approved/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Approve it myself" }));
    await waitFor(() => expect(sent()).toEqual([["POST", "/risk", { action: "approve" }]]));
  });

  it("a self-approved statement says so", async () => {
    const statement = { justification: "component_not_present" as const, detail: "Not installed here.", requester: ME, approver: ME, approvedAt: "2026-12-16T09:00:00.000Z", selfApproved: true };
    await open(view({ status: "not_affected", statusLabel: "Not affected", nextStatuses: [], risk: { ...base.risk, canRequest: false, statement } }));
    expect(screen.getByText(/self-approved: nobody else on the account could approve it/)).toBeInTheDocument();
  });

  it("whoever asked is told someone else has to approve", async () => {
    await open(asked({ canDecide: false, pending: { ...pending, requester: ME, mine: true, justification: null } }));
    expect(screen.getByText(/no reason given/)).toBeInTheDocument();
    expect(screen.getByText(/has to approve it, and not the person who asked/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("an approved statement names who asked and who approved, and isn't a fix", async () => {
    const statement = { justification: "inline_mitigations_already_exist" as const, detail: "The WAF blocks the request.", requester: OTHER, approver: ME, approvedAt: "2026-12-16T09:00:00.000Z", selfApproved: false };
    await open(view({ status: "not_affected", statusLabel: "Not affected", nextStatuses: [], risk: { ...base.risk, canRequest: false, statement } }));
    expect(screen.getByText(/Marked not affected: Protections built into the product already block it/)).toBeInTheDocument();
    expect(screen.getByText(/Asked for by other@example.test, approved by me@example.test on/)).toBeInTheDocument();
    expect(screen.getByText(/Not affected isn't a fix/)).toBeInTheDocument();
  });
});

describe("tickets", () => {
  const link = { provider: "jira", issueKey: "SEC-7", issueUrl: "https://jira.example.test/SEC-7", closedAt: null, resolvedSeenAt: null };

  it("makes a ticket", async () => {
    const user = userEvent.setup();
    await open(view({ ticket: { available: true, link: null, canCreate: true } }));
    current = view({ ticket: { available: true, link, canCreate: true } });
    await user.click(screen.getByRole("button", { name: "Make a ticket" }));
    await waitFor(() => expect(sent()).toEqual([["POST", "/ticket", undefined]]));
    expect(await screen.findByRole("link", { name: /SEC-7/ })).toHaveAttribute("href", link.issueUrl);
    expect(screen.getByText(/Only that check confirms the fix/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Make a ticket" })).toBeNull();
  });

  it("says when it was resolved or closed, and offers a new one once closed", async () => {
    await open(view({ ticket: { available: true, link: { ...link, provider: "linear", resolvedSeenAt: "2026-12-16T09:00:00.000Z" }, canCreate: false } }));
    expect(screen.getByText(/in Linear, resolved there/)).toBeInTheDocument();
  });

  it("a closed one can be followed by another, and nothing shows without a tracker", async () => {
    await open(view({ ticket: { available: true, link: { ...link, provider: "other", closedAt: "2026-12-16T09:00:00.000Z" }, canCreate: true } }));
    expect(screen.getByText(/in other, closed/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Make a ticket" })).toBeInTheDocument();
  });

  it("shows nothing without a tracker", async () => {
    await open(view({ ticket: { available: false, link: null, canCreate: false } }));
    expect(screen.queryByText(/Ticket/)).toBeNull();
  });

  it("an answer with no ticket field at all still shows the rest", async () => {
    const older: Partial<TrackerView> = view();
    delete older.ticket;
    await open(older as TrackerView);
    expect(screen.queryByRole("button", { name: "Make a ticket" })).toBeNull();
    expect(screen.getByRole("button", { name: "Start work" })).toBeInTheDocument();
  });
});

describe("eventText", () => {
  it("has plain words for every kind of event", () => {
    const still = { detail: { still_exposed: true } };
    expect(eventText({ at: "", kind: "status_changed", from: "patched_unverified", to: "in_progress", actor: null, ...still }, () => "us")).toBe("A check still found the problem, so it moved back to In progress");
    expect(eventText({ at: "", kind: "patched_recorded", from: null, to: null, actor: null, ...still }, () => "us")).toContain("a later check still found the problem");
    const e = (kind: string, over = {}) => eventText({ at: "", kind, from: null, to: null, actor: null, detail: {}, ...over }, (id) => id ?? "us");
    expect(e("status_changed", { from: "open", to: "in_progress" })).toBe("Moved from Open to In progress");
    expect(e("closed")).toBe("No longer seen, not confirmed fixed");
    expect(e("risk_accepted")).toContain("not a fix");
    expect(e("rechecked", { to: "fixed" })).toBe("Checked: confirmed fixed");
    expect(e("rechecked")).toBe("Checked: couldn't check");
    expect(e("assigned", { to: "Sam" })).toBe("Assigned to Sam");
    expect(e("assigned")).toBe("Unassigned");
    expect(e("patched_recorded", { detail: { patched_at: "2026-12-12T00:00:00Z", source: "device_agent" } })).toBe("Patched date set to 12 Dec 2026, from the device agent");
    expect(e("patched_recorded")).toBe("Patched date removed");
    expect(e("verdict_changed", { from: "exposed", to: "not_seen" })).toBe("Verdict changed from Exposed to Not seen");
    expect(e("reopened", { from: "verified_fixed" })).toBe("Reopened (was Fixed (confirmed))");
    for (const kind of ["opened", "verified", "risk_requested", "risk_rejected", "acceptance_expired", "recheck_requested", "deadline_missed", "first_assessed", "check_failed", "check_recovered", "threat_version", "evidence_changed"]) expect(e(kind).length).toBeGreaterThan(5);
  });
});

describe("ThreatTimeline", () => {
  const item: ThreatReportItem = {
    threatId: "t1", slug: "big-one", name: "Big one", severity: "high", cves: [], dates: { disclosedAt: null, kevDateAdded: "2026-12-09", publishedAt: "2026-12-10T00:00:00Z" },
    metrics: { timeToAlertMs: 7_200_000, firstAlertedAt: null, medianTimeToFixMs: null, total: 4, fixed: 1, patchedUnconfirmed: 1, open: 0, accepted: 1, gone: 1, notAffected: 0, within14: 1, late: 0 },
    assets: [{ exposureId: "e1", label: "www.example.test", kindLabel: "Website", verdict: "exposed", status: "risk_accepted", statusLabel: "Risk accepted", timeline: { ...base.timeline, state: "accepted" }, dueAt: null, acceptedUntil: null, checkFailingSince: null, lastCheckedAt: "2026-12-20T06:00:00Z" }],
  };
  const answer = (status: number, body: unknown) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });

  it("shows measured times, and never counts an accepted risk as fixed", async () => {
    answer(200, { report: item });
    render(<ThreatTimeline token="tok" slug="big-one" account="o1" />);
    expect(await screen.findByText("2 hours")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/threats/big-one/timeline?account=o1");
    expect(screen.getAllByText("1 of 4")).toHaveLength(2);
    expect(screen.getByText(/1 with the risk accepted, which isn't a fix/)).toBeInTheDocument();
    expect(screen.getByText("Risk accepted, not fixed")).toBeInTheDocument();
    expect(screen.getByText(/not a promise about the next threat/)).toBeInTheDocument();
  });

  it("shows nothing when it never affected you or the plan lacks it, and says when it couldn't load", async () => {
    answer(200, { report: null });
    const a = render(<ThreatTimeline token="tok" slug="x" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(a.container).toBeEmptyDOMElement();
    a.unmount();
    answer(403, {});
    const b = render(<ThreatTimeline token="tok" slug="x" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(b.container).toBeEmptyDOMElement();
    b.unmount();
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    render(<ThreatTimeline token="tok" slug="x" />);
    expect(await screen.findByText(/couldn't load your times/)).toBeInTheDocument();
  });
});

describe("AccountPicker", () => {
  it("is there only for someone on another team, and opens their board", async () => {
    fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ accounts: [{ ownerId: ME, email: null, own: true }, { ownerId: "o1", email: "boss@example.test", own: false }] }) });
    const user = userEvent.setup();
    const r = render(<AccountPicker token="tok" account="" path="/dashboard/threats" />);
    await user.selectOptions(await screen.findByLabelText("Account"), "o1");
    expect(push).toHaveBeenLastCalledWith("/dashboard/threats?account=o1");
    r.unmount();
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    const none = render(<AccountPicker token="tok" account="" path="/dashboard/threats" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(none.container).toBeEmptyDOMElement();
  });
});
