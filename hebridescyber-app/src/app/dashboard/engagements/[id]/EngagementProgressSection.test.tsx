import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { fullCoverage } from "@/lib/engagementCoverage";
import { summariseDefence } from "@/lib/engagementDefence";
import type { ActivityEntry, CustomerProgress } from "@/lib/engagementProgress";
import type { Screenshot } from "@/lib/screenshotRules";
import EngagementProgressSection from "./EngagementProgressSection";

const ENTRY: ActivityEntry = {
  id: "a1",
  host: "a.example",
  area: "ATHN",
  kind: "manual",
  description: "Repeated failed sign-ins",
  source_ip: "192.0.2.1",
  started_at: "2026-12-02T09:00:00.000Z",
  ended_at: "2026-12-02T10:00:00.000Z",
  shared_at: "2026-12-05T00:00:00.000Z",
  response: null,
  noticed_at: null,
  response_note: "",
  responded_at: null,
};
const FINDING = {
  id: "f1",
  host: "a.example",
  area: "ATHN",
  severity: "high",
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  title: "Weak lock-out",
  evidence: "Seen",
  business_impact: "Accounts could be taken over",
  remediation: "Limit attempts",
  attack_refs: [],
  cve_ids: [],
  threats: [],
  status: "confirmed",
  withdrawn_reason: null,
  found_at: "2026-12-02T09:00:00.000Z",
  confirmed_at: "2026-12-03T09:00:00.000Z",
  updated_at: "2026-12-03T09:00:00.000Z",
  evidence_sha256: "b".repeat(64),
  evidence_shown_sha256: "b".repeat(64),
  screenshots: [] as Screenshot[],
  evidence_changed_at: null,
} as CustomerProgress["findings"][number];

let data: CustomerProgress;
let answerWith: { ok: boolean; body: unknown };
const fetchMock = vi.fn();

function progress(over: Partial<CustomerProgress> = {}): CustomerProgress {
  const activity = over.activity ?? [];
  return { coverage: fullCoverage([]), findings: [], activity, defence: summariseDefence(activity), ...over };
}

beforeEach(() => {
  data = progress();
  answerWith = { ok: true, body: { ok: true } };
  fetchMock.mockReset().mockImplementation(async (_url: string, init?: RequestInit) =>
    init?.method === "POST" ? { ok: answerWith.ok, status: answerWith.ok ? 200 : 400, json: async () => answerWith.body } : { ok: true, status: 200, json: async () => data },
  );
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const show = (hideFindings = false) => render(<EngagementProgressSection engagementId="e1" accessToken="t" hideFindings={hideFindings} />);
const posted = () => JSON.parse(String((fetchMock.mock.calls.find((c) => (c[1] as RequestInit)?.method === "POST")![1] as RequestInit).body));

describe("EngagementProgressSection", () => {
  it("shows nothing until there is something to show", async () => {
    const { container } = show();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });

  it("says when it can't load, but stays quiet before the feature is there", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 500 });
    const first = show();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    first.unmount();
    fetchMock.mockResolvedValue({ ok: false, status: 503 });
    const { container } = show();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(container).toBeEmptyDOMElement();
  });

  it("shows the areas tested, with the reason one doesn't apply", async () => {
    data = progress({ coverage: fullCoverage([{ area: "ATHN", status: "done", note: "" }, { area: "APIT", status: "not_applicable", note: "There is no API" }]) });
    show();
    expect(await screen.findByText(/1 of 11 areas done/)).toBeInTheDocument();
    expect(screen.getByText("There is no API")).toBeInTheDocument();
  });

  it("counts the tests in an area, and says why any weren't done", async () => {
    data = progress({ coverage: fullCoverage([{ area: "ATHZ", status: "in_progress", note: "" }]).map((c) => (c.area === "ATHZ" ? { ...c, tests: { total: 4, done: 2, notTested: 1, reasons: ["No second account"] } } : c)) });
    show();
    expect(await screen.findByText("2 of 4 tests done. 1 not tested: No second account.")).toBeInTheDocument();
    expect(screen.getAllByText(/tests? done/)).toHaveLength(1);
  });

  it("offers a finding's screenshots even when nothing was written down", async () => {
    data = progress({ findings: [{ ...FINDING, evidence: "", remediation: "", screenshots: [{ id: "s1", caption: "The order page", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null }] }] });
    show();
    fireEvent.click(await screen.findByText("Evidence and how to fix it"));
    fetchMock.mockResolvedValue({ ok: false, status: 500 });
    fireEvent.click(screen.getByRole("button", { name: "Show screenshot: The order page" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/engagements/e1/screenshots?screenshot=s1", { headers: { Authorization: "Bearer t" } }));
  });

  it("groups the areas when more than one list is used", async () => {
    data = progress({ coverage: fullCoverage([{ area: "AOBJ", status: "done", note: "" }], ["api", "cloud"]) });
    show();
    expect(await screen.findByText(/1 of 18 areas done, following the OWASP API Security Top 10 \(2023\) and/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "API" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Cloud account" })).toBeInTheDocument();
  });

  it("names CVSS 4.0 for a finding scored with it", async () => {
    data = progress({ findings: [{ ...FINDING, cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }] });
    show();
    expect(await screen.findByText(/CVSS 4.0 9.3/)).toBeInTheDocument();
  });

  it("shows confirmed findings with a score, and a withdrawn one's reason, until the report takes over", async () => {
    data = progress({ findings: [FINDING, { ...FINDING, id: "f2", title: "Gone", status: "withdrawn", withdrawn_reason: "Not a real problem", evidence: "", business_impact: "", remediation: "", cvss_vector: null }] });
    const first = show();
    expect(await screen.findByText("Weak lock-out")).toBeInTheDocument();
    expect(screen.getByText(/CVSS 3.1 7.5/)).toBeInTheDocument();
    expect(screen.getByText("Withdrawn: Not a real problem")).toBeInTheDocument();
    expect(screen.getByText(/1 confirmed/)).toBeInTheDocument();
    first.unmount();
    show(true);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(screen.queryByText("Weak lock-out")).not.toBeInTheDocument();
  });

  it("records an answer with the time it took to notice", async () => {
    data = progress({ activity: [ENTRY] });
    show();
    fireEvent.click(await screen.findByRole("button", { name: /^Answer/ }));
    expect(screen.getByRole("button", { name: "Save answer" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("What happened?"), { target: { value: "alerted" } });
    fireEvent.change(screen.getByLabelText(/How many minutes/), { target: { value: "30" } });
    data = progress({ activity: [{ ...ENTRY, response: "alerted", noticed_at: "2026-12-02T09:30:00.000Z", responded_at: "2026-12-06T00:00:00.000Z" }] });
    fireEvent.click(screen.getByRole("button", { name: "Save answer" }));
    expect(await screen.findByText(/Noticed 1 of 1 \(100%\), half of them within 30 minutes/)).toBeInTheDocument();
    expect(posted()).toEqual({ activityId: "a1", response: "alerted", noticedAt: "2026-12-02T09:30:00.000Z", note: "" });
  });

  it("offers advice when something was missed, and sends no time", async () => {
    data = progress({ activity: [ENTRY] });
    show();
    fireEvent.click(await screen.findByRole("button", { name: /^Answer/ }));
    fireEvent.change(screen.getByLabelText("What happened?"), { target: { value: "not_noticed" } });
    expect(screen.getByText(/repeated failed sign-ins for one account/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/How many minutes/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save answer" }));
    await waitFor(() => expect(posted()).toMatchObject({ response: "not_noticed", noticedAt: null }));
  });

  it("keeps the form open and says why when an answer is refused", async () => {
    data = progress({ activity: [ENTRY] });
    show();
    fireEvent.click(await screen.findByRole("button", { name: /^Answer/ }));
    fireEvent.change(screen.getByLabelText("What happened?"), { target: { value: "blocked" } });
    fireEvent.change(screen.getByLabelText(/How many minutes/), { target: { value: "soon" } });
    fireEvent.click(screen.getByRole("button", { name: "Save answer" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/as a number/);
    fireEvent.change(screen.getByLabelText(/How many minutes/), { target: { value: "5" } });
    answerWith = { ok: false, body: { error: "The time can't be in the future." } };
    fireEvent.click(screen.getByRole("button", { name: "Save answer" }));
    expect(await screen.findByText("The time can't be in the future.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("What happened?")).not.toBeInTheDocument();
  });

  it("lists where to improve first, and lets an answer be changed", async () => {
    data = progress({ activity: [{ ...ENTRY, response: "logged", responded_at: "2026-12-06T00:00:00.000Z" }] });
    show();
    expect(await screen.findByText("Where to improve first")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Change/ })).toBeInTheDocument();
    expect(screen.getByText("Recorded, but nobody was told")).toBeInTheDocument();
  });
});
