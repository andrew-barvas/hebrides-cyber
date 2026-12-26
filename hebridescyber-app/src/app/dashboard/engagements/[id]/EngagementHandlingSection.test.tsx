import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementHandlingSection from "./EngagementHandlingSection";

const fetchMock = vi.fn();
let data: Record<string, unknown>;
let refuse: string | null;
beforeEach(() => {
  refuse = null;
  data = { secrets: [], canAdd: true, hosts: ["a.example"], evidence: { days: 365, deleteOn: null, deletedAt: null }, approval: null };
  fetchMock.mockReset().mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "POST" ? { ok: !refuse, json: async () => (refuse ? { error: refuse } : { id: "s1", username: "u", secret: "Winter2026!" }) } : { ok: true, json: async () => data }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const show = () => render(<EngagementHandlingSection engagementId="e1" accessToken="t" />);
const posted = () => fetchMock.mock.calls.filter((c) => c[1]?.method === "POST").map((c) => JSON.parse(String(c[1].body)));

it("hands over a sign-in, and forgets it from the form", async () => {
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Hand over a sign-in" }));
  fireEvent.change(screen.getByLabelText("System"), { target: { value: "a.example" } });
  fireEvent.change(screen.getByLabelText("What is it for?"), { target: { value: "Standard user" } });
  const value = screen.getByLabelText("Password or key");
  expect(value).toHaveAttribute("type", "password");
  fireEvent.change(value, { target: { value: "Winter2026!" } });
  refuse = "Choose a system that is in scope.";
  fireEvent.click(screen.getByRole("button", { name: "Save it encrypted" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(refuse);
  refuse = null;
  fireEvent.click(screen.getByRole("button", { name: "Save it encrypted" }));
  fireEvent.click(await screen.findByRole("button", { name: "Hand over a sign-in" }));
  expect(screen.getByLabelText("Password or key")).toHaveValue("");
  expect(posted()[1]).toEqual({ action: "add", host: "a.example", label: "Standard user", username: "", secret: "Winter2026!" });
});

it("opens only what we found, and erases on request", async () => {
  const entry = { id: "s1", kind: "found", host: "a.example", label: "Admin page", created_at: "2026-12-20T00:00:00Z", erased_at: null };
  data = { ...data, secrets: [entry, { ...entry, id: "s2", kind: "for_testing", label: "Standard user" }], approval: { at: "2026-12-01T00:00:00Z", secondPerson: true } };
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Show Admin page" }));
  expect(await screen.findByText("Winter2026!")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Show Standard user" })).not.toBeInTheDocument();
  expect(screen.getByText(/A second member of our team checked/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Erase Standard user" }));
  fireEvent.click(screen.getByRole("button", { name: "Yes, erase it" }));
  await waitFor(() => expect(posted().at(-1)).toEqual({ action: "erase", secretId: "s2" }));
});

it.each([
  [{ days: 90, deleteOn: null, deletedAt: null }, /deleted 90 days after/],
  [{ days: 90, deleteOn: "2027-03-01T00:00:00Z", deletedAt: null }, /will be deleted on 2027-03-01/],
  [{ days: 90, deleteOn: "2027-03-01T00:00:00Z", deletedAt: "2027-03-02T00:00:00Z" }, /were deleted on 2027-03-02/],
])("says what happens to evidence (%#)", async (evidence, words) => {
  data = { ...data, canAdd: false, evidence };
  show();
  expect(await screen.findByText(words)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Hand over a sign-in" })).not.toBeInTheDocument();
});

it("says when it can't load", async () => {
  fetchMock.mockResolvedValue({ ok: false });
  show();
  expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
});
