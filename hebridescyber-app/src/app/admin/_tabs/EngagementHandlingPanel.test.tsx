import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementHandlingPanel from "./EngagementHandlingPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));
const base = { secrets: [], ended: false, evidence: { days: 365, deleteOn: null, deletedAt: null }, approval: { required: true, createdBy: "first@example.test", changedBy: [] as string[], approvedBy: null, approvedAt: null, yours: true } };
let data: object;
beforeEach(() => {
  data = base;
  apiFetch.mockReset().mockImplementation(async (_u: string, _t: string, init?: RequestInit) => (init ? {} : data));
});
const show = () => render(<EngagementHandlingPanel engagementId="e1" hosts={["a.example"]} token="t" />);
const sent = () => apiFetch.mock.calls.filter((c) => c[2]).map((c) => JSON.parse(String((c[2] as RequestInit).body)));

it("tells whoever set it up that someone else must authorise it", async () => {
  show();
  expect(await screen.findByText(/You set or changed this, so you can't authorise it/)).toBeInTheDocument();
  expect(screen.queryByText(/two-person check is off/)).not.toBeInTheDocument();
});

it("says when the two-person check is off, and names everyone who changed the details", async () => {
  data = { ...base, approval: { ...base.approval, required: false, changedBy: ["second@example.test", "third@example.test"] } };
  show();
  expect(await screen.findByText(/two-person check is off, so whoever sets this up can also authorise it/)).toBeInTheDocument();
  expect(screen.getByText(/Changed by second@example.test, third@example.test\./)).toBeInTheDocument();
});

it("saves a found secret and clears the form", async () => {
  show();
  fireEvent.change(await screen.findByLabelText("Found on"), { target: { value: "a.example" } });
  fireEvent.change(screen.getByLabelText("What it opens"), { target: { value: "Admin page" } });
  fireEvent.change(screen.getByLabelText("Password or key"), { target: { value: "Winter2026!" } });
  fireEvent.click(screen.getByRole("button", { name: "Save a found secret" }));
  await waitFor(() => expect(sent()[0]).toMatchObject({ action: "add", host: "a.example", secret: "Winter2026!" }));
  await waitFor(() => expect(screen.getByLabelText("Password or key")).toHaveValue(""));
});

it("changes the evidence date within limits, and takes no secrets once ended", async () => {
  data = { ...base, ended: true, approval: { ...base.approval, approvedBy: "second@example.test", approvedAt: "2026-12-01T00:00:00Z" } };
  show();
  const days = await screen.findByLabelText("Days to keep evidence");
  expect(screen.queryByRole("button", { name: "Save a found secret" })).not.toBeInTheDocument();
  expect(screen.getByText(/Authorised by second@example.test on 2026-12-01/)).toBeInTheDocument();
  const save = screen.getByRole("button", { name: "Save days" });
  fireEvent.change(days, { target: { value: "10" } });
  expect(save).toBeDisabled();
  fireEvent.change(days, { target: { value: "90" } });
  fireEvent.click(save);
  await waitFor(() => expect(sent()).toEqual([{ engagementId: "e1", action: "retention", days: 90 }]));
});
