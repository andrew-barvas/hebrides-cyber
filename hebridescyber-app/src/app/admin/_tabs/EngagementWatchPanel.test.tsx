import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementWatchPanel from "./EngagementWatchPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const FINDING = { id: "f1", host: "A.example", title: "Old certificate", severity: "high", watch_check_id: null as string | null };
const CHECK = { host: "a.example", check_id: "tls.expired", title: "Expired certificate", last_seen_at: "2027-01-06T00:00:00Z" };
let data: { findings: object[]; checks: object[] };
beforeEach(() => {
  data = { findings: [FINDING], checks: [CHECK, { ...CHECK, host: "b.example", check_id: "other", title: "Elsewhere" }] };
  apiFetch.mockReset().mockImplementation(async (_u: string, _t: string, init?: RequestInit) => (init ? {} : data));
});
const show = () => render(<EngagementWatchPanel engagementId="e1" token="t" />);

it("offers only the checks seen on that system, and saves the one chosen", async () => {
  show();
  const select = await screen.findByLabelText("Scan check for Old certificate");
  expect(screen.queryByText(/Elsewhere/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  fireEvent.change(select, { target: { value: "tls.expired" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText(/the customer is told if that check sees it again/)).toBeInTheDocument();
  expect(JSON.parse(String((apiFetch.mock.calls.find((c) => c[2])![2] as RequestInit).body))).toEqual({ engagementId: "e1", findingId: "f1", checkId: "tls.expired" });
});

it("still shows a chosen check that is no longer on record, so it can be removed", async () => {
  data = { findings: [{ ...FINDING, watch_check_id: "gone.check" }], checks: [] };
  show();
  fireEvent.change(await screen.findByLabelText("Scan check for Old certificate"), { target: { value: "" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText(/No scan watches it now/)).toBeInTheDocument();
});

it("says so when there is no check to choose, and shows nothing when there is no finding", async () => {
  data.checks = [];
  const page = show();
  expect(await screen.findByText(/there is no check to choose/)).toBeInTheDocument();
  page.unmount();
  data.findings = [];
  apiFetch.mockClear();
  const { container } = show();
  await waitFor(() => expect(apiFetch).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});

it("says when it can't load", async () => {
  apiFetch.mockRejectedValue(new Error("down"));
  show();
  expect(await screen.findByText(/Couldn't load what the scans can watch: down/)).toBeInTheDocument();
});
