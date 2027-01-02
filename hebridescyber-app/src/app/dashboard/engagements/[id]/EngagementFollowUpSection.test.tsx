import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementFollowUpSection from "./EngagementFollowUpSection";

const { downloadFile } = vi.hoisted(() => ({ downloadFile: vi.fn() }));
vi.mock("@/lib/downloadFile", () => ({ downloadFile }));

const RETEST = { id: "r1", status: "requested", customer_note: "", authorised_by_name: "A Person", authorised_by_role: "Director", authorised_text: "T", authorised_until: "2027-01-20T00:00:00Z", requested_at: "2026-12-21T00:00:00Z", tested_at: null, answer: "", answered_at: null, items: [{ item_id: "i1", result: null, note: "", host: "a.example", title: "Weak lock-out", severity: "high" }] };
const LETTER = { id: "l1", code: "ABCDE-FGHJK-MNPQR-STVWX", details: {}, issued_at: "2026-12-21T00:00:00Z", withdrawn_at: null, url: "https://www.example.test/verify/ABCDE" };
let retests: object | null;
let letters: object | null;
let refuse: string | null;
const fetchMock = vi.fn();

beforeEach(() => {
  retests = { terms: { included: 2, left: 2, askBefore: "2027-02-08T00:00:00Z", problem: null }, retests: [], items: [{ id: "i1", host: "a.example", severity: "high", title: "Weak lock-out" }], until: "2027-01-22T00:00:00Z" };
  letters = { enabled: true, problem: null, letters: [] };
  refuse = null;
  downloadFile.mockReset().mockResolvedValue(true);
  fetchMock.mockReset().mockImplementation(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") return refuse ? { ok: false, json: async () => ({ error: refuse }) } : { ok: true, json: async () => ({}) };
    const data = url.endsWith("/retests") ? retests : letters;
    return data ? { ok: true, json: async () => data } : { ok: false, json: async () => ({}) };
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const show = () => render(<EngagementFollowUpSection engagementId="e1" accessToken="t" />);
const sent = () => fetchMock.mock.calls.filter((c) => (c[1] as RequestInit)?.method === "POST").map((c) => JSON.parse(String((c[1] as RequestInit).body)));

describe("retests", () => {
  it("needs the exact permission agreed to, and asks again if the findings change", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Ask for a retest" }));
    const finding = screen.getByRole("checkbox", { name: /Weak lock-out/ });
    fireEvent.click(finding);
    fireEvent.change(screen.getByLabelText("Your full name"), { target: { value: "A Person" } });
    fireEvent.change(screen.getByLabelText("Your role"), { target: { value: "Director" } });
    const submit = screen.getByRole("button", { name: "Give permission and ask" });
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: /test the chosen findings again on a\.example until 2027-01-22/ }));
    expect(submit).toBeEnabled();
    fireEvent.click(finding);
    fireEvent.click(finding);
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: /I have the authority/ }));
    fireEvent.click(submit);
    await waitFor(() => expect(sent()).toEqual([{ action: "request", itemIds: ["i1"], name: "A Person", role: "Director", note: "", agree: true }]));
  });

  it("starts with what is marked as fixed on the work list, and still needs permission", async () => {
    const other = { id: "i2", host: "b.example", severity: "low", title: "Old banner", marked_fixed: false, returned: true };
    retests = { ...retests, work_read: true, items: [{ id: "i1", host: "a.example", severity: "high", title: "Weak lock-out", marked_fixed: true, returned: false }, other] };
    show();
    expect(await screen.findByText(/1 finding is marked as fixed on your work list, and nobody has checked it yet\. 1 more isn't marked as fixed/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Ask for a retest" }));
    expect(screen.getByRole("checkbox", { name: /Weak lock-out/ })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /Old banner.*a scan has seen it since/ })).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: /again on a\.example until/ })).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Give permission and ask" })).toBeDisabled();
  });

  it("says when the work list couldn't be read, and ticks nothing", async () => {
    retests = { ...retests, work_read: false };
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Ask for a retest" }));
    expect(screen.getByText(/couldn't read your work list/)).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /Weak lock-out/ })).not.toBeChecked();
  });

  it("scrolls to the form when the work list sent them", async () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    window.location.hash = "#retests";
    show();
    await screen.findByRole("button", { name: "Ask for a retest" });
    expect(scroll).toHaveBeenCalled();
    window.location.hash = "";
  });

  it("shows a waiting one with who gave permission, and lets it be cancelled", async () => {
    retests = { ...retests, terms: { included: 2, left: 1, askBefore: null, problem: "A retest is already waiting." }, retests: [RETEST] };
    refuse = "That retest isn't waiting any more.";
    show();
    expect(await screen.findByText(/A Person \(Director\) gave permission until 2027-01-20/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ask for a retest" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel this retest" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(refuse);
  });

  it("says when we plan to test again, or that no date is set yet", async () => {
    retests = { ...retests, retests: [RETEST] };
    const { unmount } = show();
    expect(await screen.findByText("We'll set a date and tell you.")).toBeInTheDocument();
    unmount();
    retests = { ...retests, retests: [{ ...RETEST, planned_for: "2027-01-10T09:30:00Z" }] };
    show();
    expect(await screen.findByText("We plan to test on 2027-01-10.")).toBeInTheDocument();
  });

  it("shows each result with what was seen", async () => {
    retests = { ...retests, items: [], retests: [{ ...RETEST, status: "done", tested_at: "2026-12-22T00:00:00Z", answer: "All good.", items: [{ ...RETEST.items[0], result: "fixed", note: "Locked after five tries" }] }] };
    show();
    expect(await screen.findByText("Fixed (verified)")).toBeInTheDocument();
    expect(screen.getByText("Locked after five tries")).toBeInTheDocument();
    expect(screen.getByText("All good.")).toBeInTheDocument();
    expect(screen.getByText(/has been shown to be fixed/)).toBeInTheDocument();
  });
});

describe("letters", () => {
  it("are created with the customer's choices", async () => {
    show();
    fireEvent.click(await screen.findByRole("checkbox", { name: /how many problems were found/ }));
    fireEvent.click(screen.getByRole("button", { name: "Create a letter" }));
    await waitFor(() => expect(sent()).toEqual([{ action: "issue", showSystems: true, showFindings: false }]));
  });

  it("can be downloaded, and withdrawn after confirming", async () => {
    letters = { enabled: true, problem: null, letters: [LETTER, { ...LETTER, id: "l0", withdrawn_at: "2026-12-20T00:00:00Z" }] };
    downloadFile.mockResolvedValue(false);
    show();
    expect(await screen.findByText("Withdrawn 2026-12-20")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Download PDF" }));
    expect(await screen.findByText(/PDF couldn't be produced/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Withdraw" }));
    fireEvent.click(screen.getByRole("button", { name: "Keep it" }));
    fireEvent.click(screen.getByRole("button", { name: "Withdraw" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, withdraw it for good" }));
    await waitFor(() => expect(sent()).toEqual([{ action: "withdraw", letterId: "l1" }]));
  });

  it("stay out of sight while switched off, and say why one can't be made", async () => {
    letters = { enabled: false, problem: null, letters: [] };
    const first = show();
    await screen.findByText("Retests");
    expect(screen.queryByText("Testing letter")).not.toBeInTheDocument();
    first.unmount();
    letters = { enabled: true, problem: "Testing was stopped before it finished.", letters: [] };
    show();
    expect(await screen.findByText("Testing was stopped before it finished.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create a letter" })).not.toBeInTheDocument();
  });

  it("says when either couldn't be loaded", async () => {
    letters = null;
    show();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    expect(screen.getByText("Retests")).toBeInTheDocument();
  });
});
