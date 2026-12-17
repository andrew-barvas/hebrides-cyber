import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const push = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));

import { AccountPicker } from "./AccountPicker";

const OWN = { ownerId: "me", email: "me@example.test", own: true };
const fetchMock = vi.fn();

beforeEach(() => {
  push.mockReset();
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AccountPicker", () => {
  it("offers each team account, by email or else by id, and goes to the one picked", async () => {
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({ accounts: [OWN, { ownerId: "team-1", email: "boss@example.test", own: false }, { ownerId: "team 2", email: null, own: false }] }) });
    const { rerender } = render(<AccountPicker token="t" account="" path="/dashboard/threats" />);
    const select = await screen.findByLabelText("Account");
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(["Yours", "boss@example.test", "team 2"]);

    await userEvent.selectOptions(select, "team 2");
    expect(push).toHaveBeenLastCalledWith("/dashboard/threats?account=team%202");

    rerender(<AccountPicker token="t" account="team 2" path="/dashboard/threats" />);
    await userEvent.selectOptions(select, "");
    expect(push).toHaveBeenLastCalledWith("/dashboard/threats");
  });

  it.each([
    ["you're on no teams", () => Promise.resolve({ ok: true, json: async () => ({ accounts: [OWN] }) })],
    ["the list is refused", () => Promise.resolve({ ok: false, json: async () => ({ error: "x" }) })],
    ["the request fails", () => Promise.reject(new Error("offline"))],
  ])("stays out of the way when %s", async (_name, answer) => {
    fetchMock.mockImplementation(answer);
    const { container } = render(<AccountPicker token="t" account="" path="/dashboard/threats" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));
    expect(container).toBeEmptyDOMElement();
  });
});
