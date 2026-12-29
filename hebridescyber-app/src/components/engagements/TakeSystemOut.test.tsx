import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TakeSystemOut } from "./TakeSystemOut";

const answer = (ok: boolean, body: object) => vi.fn(async () => ({ ok, json: async () => body }) as Response);
const onDone = vi.fn();
const open = () => {
  render(<TakeSystemOut engagementId="e1" host="a.example" accessToken="t" onDone={onDone} />);
  fireEvent.click(screen.getByRole("button", { name: "Take a.example out of the test" }));
};

afterEach(() => {
  vi.unstubAllGlobals();
  onDone.mockReset();
});

describe("taking one system out", () => {
  it("says what will happen first, and sends nothing until it is confirmed", async () => {
    const fetched = answer(true, {});
    vi.stubGlobal("fetch", fetched);
    open();
    expect(screen.getByText(/Putting it back needs a new signature/)).toBeInTheDocument();
    expect(fetched).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(fetched).not.toHaveBeenCalled();
  });

  it("sends the system and the reason, then says it is out", async () => {
    const fetched = answer(true, {});
    vi.stubGlobal("fetch", fetched);
    open();
    fireEvent.change(screen.getByLabelText("Reason (optional)"), { target: { value: " Busy week " } });
    fireEvent.click(screen.getByRole("button", { name: "Yes, take it out" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(expect.stringContaining("a.example is out of the test")));
    const [url, init] = fetched.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/engagements/e1/take-out");
    expect(JSON.parse(init.body as string)).toEqual({ host: "a.example", reason: "Busy week" });
  });

  it("never suggests it worked when it didn't", async () => {
    vi.stubGlobal("fetch", answer(false, { error: "Not now." }));
    open();
    fireEvent.click(screen.getByRole("button", { name: "Yes, take it out" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not now. a.example may still be tested. Try again, or stop all testing.");
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("offline"))));
    fireEvent.click(screen.getByRole("button", { name: "Yes, take it out" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("It didn't go through. a.example may still be tested"));
    expect(onDone).not.toHaveBeenCalled();
  });
});
