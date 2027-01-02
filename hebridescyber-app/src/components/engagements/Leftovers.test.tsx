import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Leftovers } from "./Leftovers";
import type { Leftover } from "@/lib/engagementLeftovers";

const one = (over: Partial<Leftover> = {}): Leftover => ({ id: "l1", host: "a.example", kind: "account", what: "test-1", how_to_remove: "", status: "there", status_at: "2027-01-03T10:00:00Z", created_at: "2027-01-02T10:00:00Z", ...over });
const fetchMock = vi.fn();
const reply = (ok: boolean, body: unknown) => Promise.resolve({ ok, json: async () => body } as Response);
const shows = (...leftovers: Leftover[]) => fetchMock.mockImplementation(() => reply(true, { leftovers }));
const sent = () => fetchMock.mock.calls.filter(([, init]) => init?.method === "POST").map(([url, init]) => [url, JSON.parse(init.body as string)]);

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
const customer = () => render(<Leftovers engagementId="e1" accessToken="t" as="customer" />);
const team = (as: "admin" | "tester", canAdd = true) => render(<Leftovers engagementId="e1" accessToken="t" as={as} canAdd={canAdd} hosts={["a.example", "b.example"]} />);

describe("for the customer", () => {
  it("offers a button only on what they were asked to remove, with how", async () => {
    shows(one(), one({ id: "l2", what: "order 7", kind: "data", status: "asked", how_to_remove: "Orders, then Cancel" }));
    customer();
    expect(await screen.findByText(/Orders, then Cancel/)).toBeInTheDocument();
    expect(screen.getByText(/Still there/)).toBeInTheDocument();
    expect(screen.getAllByRole("button")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "I've removed it: order 7 on a.example" }));
    await waitFor(() => expect(sent()).toEqual([["/api/engagements/e1/leftovers", { id: "l2" }]]));
  });

  it("says nothing was recorded, not that nothing was added, and owns up when it couldn't load", async () => {
    shows();
    const { unmount } = customer();
    expect(await screen.findByText("Nothing has been recorded.")).toBeInTheDocument();
    unmount();
    fetchMock.mockImplementation(() => reply(false, {}));
    customer();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    expect(screen.queryByText("Nothing has been recorded.")).toBeNull();
  });
});

describe("for our side", () => {
  it("records one on the chosen system, and keeps the form if it is refused", async () => {
    shows();
    team("tester");
    fireEvent.change(await screen.findByLabelText("On"), { target: { value: "b.example" } });
    fireEvent.change(screen.getByLabelText(/What was added/), { target: { value: "test-9" } });
    fetchMock.mockImplementation((_u: string, init?: RequestInit) => (init?.method === "POST" ? reply(false, { error: "No room" }) : reply(true, { leftovers: [] })));
    fireEvent.click(screen.getByRole("button", { name: "Record it" }));
    expect(await screen.findByText("No room")).toBeInTheDocument();
    expect(screen.getByLabelText(/What was added/)).toHaveValue("test-9");
    expect(sent()[0]).toEqual(["/api/admin/engagement-leftovers?engagementId=e1", { engagementId: "e1", action: "add", host: "b.example", kind: "account", what: "test-9", howToRemove: "" }]);
  });

  it("gives a tester only the button to clear one, and no form once it can't be added to", async () => {
    shows(one(), one({ id: "l2", status: "removed" }));
    team("tester", false);
    expect((await screen.findAllByRole("button")).map((b) => b.textContent)).toEqual(["We removed it"]);
  });

  it("lets an admin ask the customer, once they say how", async () => {
    shows(one());
    team("admin", false);
    fireEvent.click(await screen.findByRole("button", { name: /^Ask the customer to remove it/ }));
    const ask = screen.getByRole("button", { name: "Ask the customer" });
    expect(ask).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/How do they remove it/), { target: { value: "Users, then Delete" } });
    fireEvent.click(ask);
    await waitFor(() => expect(sent()).toEqual([[expect.any(String), { engagementId: "e1", action: "ask_customer", id: "l1", howToRemove: "Users, then Delete" }]]));
  });
});
