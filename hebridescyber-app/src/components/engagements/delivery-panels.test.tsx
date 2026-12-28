// The panels of migration 170, for the customer and our team.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MessageThread } from "./MessageThread";
import { ReadinessList } from "./ReadinessList";
import { RiskDecisions } from "./RiskDecisions";
import { WhoTests } from "./WhoTests";
import FixProgressCard from "@/app/dashboard/engagements/FixProgressCard";
import ExploitReadinessPanel from "@/app/admin/_tabs/ExploitReadinessPanel";
import TestersPanel, { EngagementTesters } from "@/app/admin/_tabs/TestersPanel";

const fetchMock = vi.fn();
let data: unknown;
let refuse: string | null;
const answer = (ok: boolean, body: unknown) => ({ ok, status: ok ? 200 : 409, json: async () => body, text: async () => JSON.stringify(body), blob: async () => new Blob(["x"]) });
beforeEach(() => {
  refuse = null;
  fetchMock.mockReset().mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "POST" ? answer(!refuse, refuse ? { error: refuse } : {}) : answer(true, data)));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const posted = () => fetchMock.mock.calls.filter((c) => c[1]?.method === "POST").map((c) => JSON.parse(String(c[1].body)));
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

describe("ReadinessList", () => {
  const item = (id: string, over: object = {}) => ({ id, title: `Title ${id}`, why: "Because", status: "todo", note: "", answeredAt: null, ...over });
  it("takes an answer, and asks why when something doesn't apply", async () => {
    data = { canAnswer: true, items: [item("a"), item("b", { status: "not_needed", note: "Static site" })] };
    render(<ReadinessList engagementId="e1" accessToken="t" />);
    expect(await screen.findByText("1 of 2 sorted")).toBeInTheDocument();
    expect(screen.getByText("Static site")).toBeInTheDocument();
    click("Doesn't apply: Title a");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    type("Why doesn't it apply?", " We host it ");
    click("Save");
    await waitFor(() => expect(posted()).toEqual([{ item: "a", status: "not_needed", note: "We host it" }]));
    await waitFor(() => expect(screen.getByRole("button", { name: "Done: Title a" })).toBeEnabled());
    click("Done: Title a");
    await waitFor(() => expect(posted()).toHaveLength(2));
    await waitFor(() => expect(screen.getByRole("button", { name: "Change the answer: Title b" })).toBeEnabled());
    click("Change the answer: Title b");
    await waitFor(() => expect(posted().at(-1)).toEqual({ item: "b", status: "todo", note: "" }));
  });
  it("keeps what was typed when it is refused", async () => {
    data = { canAnswer: true, items: [item("a")] };
    refuse = "Not now";
    render(<ReadinessList engagementId="e1" accessToken="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Doesn't apply: Title a" }));
    type("Why doesn't it apply?", "Reason");
    click("Save");
    expect(await screen.findByRole("alert")).toHaveTextContent("Not now");
    expect(screen.getByLabelText("Why doesn't it apply?")).toHaveValue("Reason");
    click("Cancel");
    expect(screen.queryByLabelText("Why doesn't it apply?")).not.toBeInTheDocument();
  });
  it("is read-only for our team, and says it doesn't hold up a test", async () => {
    data = { canAnswer: false, items: [item("a")] };
    render(<ReadinessList engagementId="e1" accessToken="t" asTeam />);
    expect(await screen.findByText(/doesn't stop you testing/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
  it("says when it can't load", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<ReadinessList engagementId="e1" accessToken="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});

describe("RiskDecisions", () => {
  const decision = { id: "d1", reason: "Being replaced", name: "Ann", role: "Director", reviewOn: "2027-03-01", decidedAt: "2026-12-20T00:00:00Z", endedAt: null };
  const finding = (id: string, over: object = {}) => ({ id, host: "a.example", title: `Finding ${id}`, severity: "high", fixed: false, accepted: null, reviewDue: false, history: [], ...over });
  it("records a decision only once everything is filled in", async () => {
    data = { canDecide: true, findings: [finding("1"), finding("2", { fixed: true })] };
    render(<RiskDecisions engagementId="e1" accessToken="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Accept the risk: Finding 1 on a.example" }));
    expect(screen.queryByRole("button", { name: /Accept the risk: Finding 2/ })).not.toBeInTheDocument();
    type("Why not fix it now?", "The system goes in March");
    type("Who is deciding?", "Ann");
    type("Their role", "Director");
    type("Look at it again on", "2027-03-01");
    expect(screen.getByRole("button", { name: "Accept until that date" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    click("Accept until that date");
    await waitFor(() => expect(posted()).toEqual([{ action: "accept", findingId: "1", reason: "The system goes in March", name: "Ann", role: "Director", reviewOn: "2027-03-01", agree: true }]));
    expect(await screen.findByText(/off your work list/)).toBeInTheDocument();
  });
  it("shows what was decided, lets the customer end it, and says when it has run out", async () => {
    data = { canDecide: true, findings: [finding("1", { accepted: decision, history: [decision] }), finding("2", { reviewDue: true, history: [{ ...decision, id: "d2", endedAt: "2026-12-22T00:00:00Z" }] })] };
    render(<RiskDecisions engagementId="e1" accessToken="t" />);
    expect(await screen.findByText(/Risk accepted until 1 Mar 2027 by Ann, Director/)).toBeInTheDocument();
    expect(screen.getByText(/That has run out/)).toBeInTheDocument();
    expect(screen.getByText("Earlier decisions (1)")).toBeInTheDocument();
    click("Stop accepting the risk: Finding 1 on a.example");
    await waitFor(() => expect(posted()).toEqual([{ action: "end", decisionId: "d1" }]));
  });
  it("gives our team nothing to press", async () => {
    data = { canDecide: false, findings: [finding("1", { accepted: decision, history: [decision] }), finding("2")] };
    render(<RiskDecisions engagementId="e1" accessToken="t" asTeam />);
    expect(await screen.findByText(/Risk accepted until/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
  it("says when there is nothing yet, and when it can't load", async () => {
    data = { canDecide: true, findings: [] };
    const { unmount } = render(<RiskDecisions engagementId="e1" accessToken="t" />);
    expect(await screen.findByText(/nothing to decide/)).toBeInTheDocument();
    unmount();
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<RiskDecisions engagementId="e2" accessToken="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});

describe("a message about a finding", () => {
  it("sends which one, and shows it on the message", async () => {
    const msg = (id: string, over: object) => ({ id, from_team: false, body: id, created_at: "2026-12-20T09:00:00Z", read_at: null, ...over });
    data = { messages: [msg("m1", { finding_id: "f1" }), msg("m2", { finding_id: null, about_gone: true }), msg("m3", { finding_id: null })], findings: [{ id: "f1", title: "Old TLS", host: "a.example" }], alerts: [], chatAlerts: false, closed: false };
    render(<MessageThread engagementId="e1" accessToken="t" />);
    expect(await screen.findByText("About: Old TLS (a.example)")).toBeInTheDocument();
    expect(screen.getAllByText(/^About/)).toHaveLength(2);
    type("What is it about?", "f1");
    type("Message the testing team", "Which page?");
    click("Send message");
    await waitFor(() => expect(posted()).toEqual([{ action: "send", body: "Which page?", findingId: "f1" }]));
  });
});

describe("WhoTests", () => {
  it("names the tester and what we checked, or says nobody is named", async () => {
    data = { testers: [{ name: "Test Person", role: "Tester", qualifications: [{ title: "Q", awardedBy: "Board", checkedOn: "2026-12-01", expiresOn: "2027-12-01" }] }] };
    const { unmount } = render(<WhoTests engagementId="e1" accessToken="t" />);
    expect(await screen.findByText(/Q, Board. We checked the proof on 1 Dec 2026, and it lasts until 1 Dec 2027/)).toBeInTheDocument();
    unmount();
    data = { testers: [] };
    render(<WhoTests engagementId="e2" accessToken="t" />);
    expect(await screen.findByText(/Nobody has been named yet/)).toBeInTheDocument();
  });
  it("says when it can't load", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<WhoTests engagementId="e1" accessToken="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});

describe("FixProgressCard", () => {
  const none = { open: 0, fixed: 0, accepted: 0 };
  const progress = { tests: 2, total: 3, open: 1, fixed: 1, accepted: 1, overdue: 1, medianDaysToFix: 10, timedFrom: 1, bySeverity: { critical: { ...none, fixed: 1 }, high: { ...none, open: 1 }, medium: none, low: { ...none, accepted: 1 } } };
  it("shows the counts, what the time is based on, and gives the spreadsheet", async () => {
    data = progress;
    const made = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: made, revokeObjectURL: vi.fn() }));
    const press = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    render(<FixProgressCard accessToken="t" />);
    expect(await screen.findByText("10 days")).toBeInTheDocument();
    expect(screen.getByText(/From 1 fixed finding, up to its retest/)).toBeInTheDocument();
    expect(within(screen.getByRole("row", { name: /high/i })).getAllByRole("cell").map((c) => c.textContent)).toEqual(["1", "0", "0"]);
    click("Download the findings (CSV)");
    await waitFor(() => expect(press).toHaveBeenCalled());
    expect(made).toHaveBeenCalled();
    press.mockRestore();
  });
  it("shows nothing without findings, and says when the file or the counts fail", async () => {
    data = { ...progress, total: 0 };
    const { container, unmount } = render(<FixProgressCard accessToken="t" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    unmount();
    data = { ...progress, medianDaysToFix: null, timedFrom: 0 };
    const second = render(<FixProgressCard accessToken="t" />);
    expect(await screen.findByText("Nothing retested as fixed yet")).toBeInTheDocument();
    fetchMock.mockRejectedValue(new Error("offline"));
    click("Download the findings (CSV)");
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be made");
    second.unmount();
    render(<FixProgressCard accessToken="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});

const openPanel = () => {
  const details = document.querySelector("details")!;
  details.open = true;
  fireEvent(details, new Event("toggle"));
};

describe("the admin panels", () => {
  it("runs the launch check when opened, and leaves the owner's part to the owner", async () => {
    data = { checks: [{ id: "a", label: "Emails", status: "done", detail: "Yes" }, { id: "b", label: "Admins", status: "unknown", detail: "No idea" }], ownerItems: ["OT-51"] };
    render(<ExploitReadinessPanel token="t" />);
    expect(fetchMock).not.toHaveBeenCalled();
    openPanel();
    expect(await screen.findByText("Couldn't check")).toBeInTheDocument();
    expect(screen.getByText(/OT-51.*doesn't mean go/)).toBeInTheDocument();
  });
  it("says when the launch check fails", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<ExploitReadinessPanel token="t" />);
    openPanel();
    expect(await screen.findByRole("alert")).toHaveTextContent("offline");
  });

  const person = (over: object = {}) => ({ id: "t1", name: "Test Person", role: "Tester", active: true, qualifications: [{ id: "q1", title: "Q", awardedBy: "Board", reference: "R1", expiresOn: "2020-01-01", checkedOn: "2019-01-01" }, { id: "q2", title: "Q2", awardedBy: "Board", reference: "", expiresOn: null, checkedOn: null }], ...over });
  it("keeps the list of testers, and says which qualifications a customer won't see", async () => {
    data = { testers: [person()] };
    render(<TestersPanel token="t" />);
    openPanel();
    expect(await screen.findByText(/ran out 2020-01-01, so no customer sees it/)).toBeInTheDocument();
    expect(screen.getByText(/proof not checked/)).toBeInTheDocument();
    click("Add a qualification for Test Person");
    type("Qualification", "New");
    type("Awarded by", "Board");
    click("Save the qualification");
    await waitFor(() => expect(posted()).toEqual([{ action: "add_qualification", testerId: "t1", title: "New", awardedBy: "Board", reference: "", expiresOn: null, checkedOn: null }]));
    await waitFor(() => expect(screen.getByRole("button", { name: "Remove Q from Test Person" })).toBeEnabled());
    click("Remove Q from Test Person");
    await waitFor(() => expect(posted().at(-1)).toEqual({ action: "remove_qualification", id: "q1" }));
    await waitFor(() => expect(screen.getByRole("button", { name: /Mark as no longer testing/ })).toBeEnabled());
    click(/Mark as no longer testing/);
    await waitFor(() => expect(posted().at(-1)).toEqual({ action: "set_active", testerId: "t1", active: false }));
    type("Name", "Someone");
    type("Role", "Lead");
    await waitFor(() => expect(screen.getByRole("button", { name: "Add this person" })).toBeEnabled());
    click("Add this person");
    await waitFor(() => expect(posted().at(-1)).toEqual({ action: "add", name: "Someone", role: "Lead" }));
  });

  it("puts someone on an engagement, and warns about a clash", async () => {
    data = { testers: [person(), person({ id: "t2", name: "Free Person" }), person({ id: "t3", name: "Left", active: false })], assigned: [{ testerId: "t1", name: "Test Person", role: "Tester", clashes: [{ reference: "ENG-2", why: "overlaps" }, { reference: "ENG-3", why: "no_dates" }] }] };
    render(<EngagementTesters token="t" engagementId="e1" ended={false} />);
    expect(await screen.findByText(/also on ENG-2, and the dates overlap/)).toBeInTheDocument();
    expect(screen.getByText(/ENG-3, and one of the two has no dates/)).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /Left|Test Person/ })).not.toBeInTheDocument();
    type("Add someone", "t2");
    click("Add to this engagement");
    await waitFor(() => expect(posted()).toEqual([{ action: "assign", engagementId: "e1", testerId: "t2" }]));
    await waitFor(() => expect(screen.getByRole("button", { name: /Take Test Person off/ })).toBeEnabled());
    refuse = "Already gone";
    click(/Take Test Person off/);
    expect(await screen.findByRole("alert")).toHaveTextContent("Already gone");
  });
});
