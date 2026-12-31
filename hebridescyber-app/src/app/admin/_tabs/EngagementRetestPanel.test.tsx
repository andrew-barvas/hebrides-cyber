import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementRetestPanel from "./EngagementRetestPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const RETEST = { id: "r1", status: "requested", customer_note: "Updated the server", authorised_by_name: "A Person", authorised_by_role: "Director", authorised_text: "I give permission", authorised_until: "2027-01-20T00:00:00Z", requested_at: "2026-12-21T00:00:00Z", tested_at: null, answer: "", answered_at: null, items: [{ item_id: "i1", result: null, note: "", host: "a.example", title: "Weak lock-out", severity: "high" }] };
let retests: object[];
let unproved: string[];
beforeEach(() => {
  retests = [RETEST];
  unproved = [];
  apiFetch.mockReset().mockImplementation(async (_u: string, _t: string, init?: RequestInit) => (init ? {} : { terms: { retests_included: 2, retest_days: 60 }, retests, unproved }));
});
const show = () => render(<EngagementRetestPanel engagementId="e1" token="t" />);
const sent = () => {
  const c = apiFetch.mock.calls.find((x) => x[2]);
  return c ? JSON.parse(String((c[2] as RequestInit).body)) : null;
};

it("shows the permission, and records only once every finding has a result, a note and a time", async () => {
  show();
  expect(await screen.findByText(/I give permission/)).toBeInTheDocument();
  const save = screen.getByRole("button", { name: "Record the results" });
  fireEvent.change(screen.getByLabelText("Result for Weak lock-out"), { target: { value: "fixed" } });
  fireEvent.change(screen.getByLabelText("When you tested"), { target: { value: "2026-12-22T10:00" } });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("What you saw for Weak lock-out"), { target: { value: "Locked" } });
  fireEvent.click(save);
  await waitFor(() => expect(sent()).toMatchObject({ action: "record", retestId: "r1", results: [{ itemId: "i1", result: "fixed", note: "Locked" }], testedAt: expect.stringMatching(/^2026-12-22T.*Z$/) }));
});

it("offers every answer a retest can have, and sets a date the customer is told", async () => {
  show();
  const pick = await screen.findByLabelText("Result for Weak lock-out");
  expect([...pick.querySelectorAll("option")].map((o) => o.textContent)).toEqual(["Choose a result", "Fixed (verified)", "Partly fixed", "Still present", "Couldn't be tested again"]);
  const set = screen.getByRole("button", { name: "Set the date" });
  expect(set).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Planned for"), { target: { value: "2027-01-10T09:30" } });
  fireEvent.click(set);
  await waitFor(() => expect(sent()).toMatchObject({ action: "plan", retestId: "r1", plannedFor: expect.stringMatching(/^2027-01-10T.*Z$/) }));
});

it("warns against testing a system the customer may no longer control", async () => {
  unproved = ["a.example"];
  show();
  expect(await screen.findByText(/Don't test a\.example/)).toBeInTheDocument();
});

it("declines only with a reason", async () => {
  show();
  expect(await screen.findByRole("button", { name: "Decline" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/Message to the customer/), { target: { value: "Site down" } });
  fireEvent.click(screen.getByRole("button", { name: "Decline" }));
  await waitFor(() => expect(sent()).toMatchObject({ action: "decline", answer: "Site down" }));
});

it("saves changed terms, and offers a correction on the latest one only", async () => {
  const done = { ...RETEST, status: "done", tested_at: "2026-12-22T00:00:00Z", items: [{ ...RETEST.items[0], result: "fixed", note: "Locked" }] };
  retests = [done, { ...done, id: "r0" }];
  show();
  expect(await screen.findAllByRole("button", { name: "Correct a mistake" })).toHaveLength(1);
  const save = screen.getByRole("button", { name: "Save terms" });
  expect(save).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Retests included"), { target: { value: "3" } });
  fireEvent.click(save);
  await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", action: "terms", retestsIncluded: 3, retestDays: 60 }));
});
