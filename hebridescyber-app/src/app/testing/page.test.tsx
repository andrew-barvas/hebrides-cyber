// The Testing page: what a tester sees, and that nothing only an admin may do is
// offered. The server's own refusals are in src/__tests__/api/tester-access.test.ts.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/useSessionToken", () => ({ useSessionToken: () => "tok" }));
import TestingPage from "./page";

const E = { id: "e1", reference: "ENG-1", customer_name: "Example Ltd", state: "in_window", scan_profile: "exposure", window_start: "2026-12-20T09:00:00Z", window_end: "2027-01-02T17:00:00Z", yourAccessEnds: "2027-01-01T00:00:00Z", mayOpenSecrets: false };
const F = { id: "f1", source: "manual", host: "a.example", check_id: "manual:1", area: null, severity: "high", cvss_vector: null, title: "Draft one", evidence: "", business_impact: "", remediation: "", attack_refs: [], status: "draft", withdrawn_reason: null, scan_id: null, found_at: "2026-12-21T09:00:00Z", confirmed_at: null, updated_at: "1", screenshots: [] };
const A = { id: "l1", host: "a.example", area: null, kind: "manual", description: "My entry", source_ip: null, started_at: "2026-12-21T09:00:00Z", ended_at: null, shared_at: null, response: null, noticed_at: null, response_note: "", responded_at: null, mine: true };
let answers: Record<string, unknown>;
const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
  const key = `${init?.method ?? "GET"} ${url.split("?")[0]}`;
  const answer = answers[key];
  return answer === undefined ? { ok: false, status: 401, statusText: "", json: async () => ({ error: "Sign in with two-step sign-in to open this page." }) } : { ok: true, status: 200, json: async () => answer };
});

beforeEach(() => {
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  answers = {
    "GET /api/testing": { engagements: [E] },
    "GET /api/testing/e1": { engagement: E, scope: [{ host: "a.example", included: true }, { host: "mail.example", included: false }], contacts: [{ kind: "emergency", name: "Night Desk", role: null, email: null, phone: "01851 000000" }], testingWindows: [], pauses: [], notNow: null },
    "GET /api/admin/engagement-handling": { secrets: [{ id: "s1", kind: "for_testing", host: "a.example", label: "Standard user", created_at: "2026-12-20T09:00:00Z", erased_at: null }], ended: false, mayOpen: false },
    "GET /api/admin/engagement-progress": { coverage: [], lists: ["web"], findings: [F, { ...F, id: "f2", title: "Confirmed one", status: "confirmed" }], activity: [A, { ...A, id: "l2", description: "Someone else's", mine: false }], defence: { shared: 0, answered: 0, noticedPercent: null } },
    "GET /api/admin/finding-library": { entries: [{ id: "w1", title: "Old TLS", severity: "low", area: null, cvss_vector: null, business_impact: "", remediation: "" }] },
    "POST /api/engagements/e1/abort": { state: "aborted" },
  };
});
const open = async () => {
  render(<TestingPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Open ENG-1" }));
  await screen.findByText(/Draft one/);
  document.querySelectorAll("details").forEach((d) => (d.open = true));
};

describe("the Testing page", () => {
  it("says what may and may not be tested, and who to call", async () => {
    await open();
    expect(screen.getByText("Never test").nextSibling?.textContent).toBe("mail.example");
    expect(screen.getByText("Night Desk, 01851 000000")).toBeTruthy();
  });

  it("gives the speed limit, when there is one", async () => {
    await open();
    expect(screen.queryByText("Speed limit")).toBeNull();
    cleanup();
    answers["GET /api/testing/e1"] = { ...(answers["GET /api/testing/e1"] as object), engagement: { ...E, max_requests_per_second: 5 } };
    await open();
    expect(screen.getByText("Speed limit").nextSibling?.textContent).toBe("Send no more than 5 requests a second to each system, by hand as well as with tools.");
  });

  it("moves a system taken out part-way to what must never be tested, but it can still be written up", async () => {
    const view = answers["GET /api/testing/e1"] as { scope: object[] };
    answers["GET /api/testing/e1"] = { ...view, scope: [...view.scope, { host: "out.example", included: false, takenOutAt: "2026-12-28T10:00:00Z" }] };
    await open();
    expect(screen.getByText("What you may test").nextSibling?.textContent).toBe("a.example");
    expect(screen.getByText("Never test").nextSibling?.textContent).toMatch(/out\.example \(taken out .*28 Dec/);
    fireEvent.click(screen.getByRole("button", { name: "Add a finding by hand" }));
    expect(screen.getAllByRole("option", { name: "out.example" }).length).toBeGreaterThan(0);
  });

  it("warns when nothing may be tested now, and why", async () => {
    answers["GET /api/testing/e1"] = { ...(answers["GET /api/testing/e1"] as object), notNow: "Outside today's testing times" };
    await open();
    expect(screen.getByText("Don't test anything now. Outside today's testing times.")).toBeTruthy();
  });

  it("offers a tester their own work and nothing that needs an admin", async () => {
    await open();
    for (const name of ["Add a finding by hand", "Bring in another tool's results", "Save test areas", "Save a found secret", "Stop testing", "Delete My entry, a.example"]) expect(screen.getByRole("button", { name })).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Save" })).toHaveLength(1);
    expect(screen.queryByRole("button", { name: /confirm|withdraw|share \d|erase|library|show standard/i })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete Someone else's, a.example" })).toBeNull();
    expect(screen.queryByText("What kind of test")).toBeNull();
    // The checklist names who on our side set each result.
    expect(screen.queryByText("Tests in each area")).toBeNull();
    expect(fetchMock.mock.calls.some(([u]) => u.includes("engagement-checklist"))).toBe(false);
    expect(screen.getAllByLabelText("Add a screenshot")).toHaveLength(1);
    expect((document.getElementById("f2-title") as HTMLInputElement).disabled).toBe(true);
    expect((document.getElementById("f1-title") as HTMLInputElement).disabled).toBe(false);
  });

  it("offers to open a password only when the server says so", async () => {
    answers["GET /api/admin/engagement-handling"] = { ...(answers["GET /api/admin/engagement-handling"] as object), mayOpen: true };
    await open();
    expect(await screen.findByRole("button", { name: "Show Standard user" })).toBeTruthy();
  });

  it("stops testing only after asking, then closes the engagement", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Stop testing" }));
    expect(fetchMock.mock.calls.some(([u]) => u.endsWith("/abort"))).toBe(false);
    fireEvent.change(screen.getByLabelText(/What happened/), { target: { value: "Site down" } });
    answers["GET /api/testing"] = { engagements: [] };
    fireEvent.click(screen.getByRole("button", { name: "Yes, stop testing" }));
    expect(await screen.findByText(/ENG-1 has been stopped/)).toBeTruthy();
    expect(JSON.parse(String(fetchMock.mock.calls.find(([u]) => u.endsWith("/abort"))![1]!.body))).toEqual({ reason: "Site down" });
    await waitFor(() => expect(screen.getByText("No engagements to test")).toBeTruthy());
  });

  it("says so when stopping fails, and who to call", async () => {
    await open();
    delete answers["POST /api/engagements/e1/abort"];
    fireEvent.click(screen.getByRole("button", { name: "Stop testing" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, stop testing" }));
    expect(await screen.findByText(/It wasn't stopped.*Call the emergency contact/)).toBeTruthy();
  });

  it("explains two-step sign-in, and an empty list", async () => {
    delete answers["GET /api/testing"];
    const { unmount } = render(<TestingPage />);
    expect(await screen.findByRole("link", { name: "Enter your code" })).toBeTruthy();
    unmount();
    answers["GET /api/testing"] = { engagements: [] };
    render(<TestingPage />);
    expect(await screen.findByText("No engagements to test")).toBeTruthy();
  });
});
