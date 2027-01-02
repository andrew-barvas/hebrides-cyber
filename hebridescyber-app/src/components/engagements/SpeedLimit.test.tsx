import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { toolsUnderALimit } from "@/lib/checkGaps";
import { SpeedLimit } from "./SpeedLimit";

const answer = (ok: boolean, body: object) => vi.fn(async () => ({ ok, json: async () => body }) as Response);
const onDone = vi.fn();
const show = (over: Partial<Parameters<typeof SpeedLimit>[0]> = {}) => render(<SpeedLimit engagementId="e1" state="in_window" perSecond={5} accessToken="t" onDone={onDone} {...over} />);
const type = (value: string) => fireEvent.change(screen.getByLabelText("Requests a second, 1 to 50"), { target: { value } });
const save = () => screen.getByRole("button", { name: "Save speed limit" });

afterEach(() => {
  vi.unstubAllGlobals();
  onDone.mockReset();
});

describe("the speed limit", () => {
  it("shows what was agreed, and says what it doesn't cover", () => {
    show();
    expect(screen.getByText("No more than 5 requests a second to each system.")).toBeInTheDocument();
    expect(screen.getByText(/can't hold back what a person sends by hand/)).toBeInTheDocument();
    const { run, not } = toolsUnderALimit(5);
    if (run.length === 0) expect(screen.getByText(/At the moment that is all of our attack tools/)).toBeInTheDocument();
    else expect(screen.getByText(/^Attack tools that can run at this speed:/)).toHaveTextContent(run.join(", "));
    expect(screen.getByText(/^Don't run with a limit this low, or at all:/)).toHaveTextContent(not.join(", "));
  });

  it("says before one is set that a low limit takes longer and may leave checks unfinished", () => {
    show({ perSecond: null });
    expect(screen.getByText(/A low limit makes the test slower, and may leave some checks unfinished/)).toBeInTheDocument();
  });

  it("lets the customer lower it while testing runs, and warns that a run will stop", async () => {
    const fetched = answer(true, { perSecond: 2 });
    vi.stubGlobal("fetch", fetched);
    show();
    expect(screen.getByText(/You can lower it at any time/)).toBeInTheDocument();
    type("2");
    fireEvent.click(save());
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("The speed limit is now 2 requests a second. An automated run in progress stops within about half a minute, and has to be started again."));
    const [url, init] = fetched.mock.calls[0] as unknown as [string, RequestInit];
    expect([url, init.method, init.body]).toEqual(["/api/engagements/e1/speed-limit", "PUT", '{"perSecond":2}']);
  });

  it("won't send one that is higher, out of range or not a whole number", () => {
    show();
    for (const v of ["5", "6", "0", "1.5", ""]) {
      type(v);
      expect(save()).toBeDisabled();
    }
  });

  it("lets a customer bring one in", async () => {
    vi.stubGlobal("fetch", answer(true, {}));
    show({ perSecond: null, state: "scoped" });
    expect(screen.getByText("No speed limit is set.")).toBeInTheDocument();
    type("50");
    fireEvent.click(save());
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("The speed limit is now 50 requests a second."));
  });

  it("lets the team raise or remove it before the test is authorised, and not after", async () => {
    const fetched = answer(true, {});
    vi.stubGlobal("fetch", fetched);
    const { unmount } = show({ asTeam: true, state: "scoped" });
    type("9");
    expect(save()).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Remove the limit" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("There is no speed limit now."));
    expect((fetched.mock.calls[0] as unknown as [string, RequestInit])[1].body).toBe('{"perSecond":null}');
    unmount();
    show({ asTeam: true, state: "authorised" });
    type("9");
    expect(save()).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Remove the limit" })).not.toBeInTheDocument();
  });

  it("can't be changed once the test is over", () => {
    show({ state: "reported" });
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("never suggests it was lowered when it wasn't", async () => {
    vi.stubGlobal("fetch", answer(false, { error: "Not now." }));
    show();
    type("2");
    fireEvent.click(save());
    expect(await screen.findByRole("alert")).toHaveTextContent("Not now. The limit hasn't changed. Try again, or stop all testing.");
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("offline"))));
    fireEvent.click(save());
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("It didn't go through. The limit hasn't changed."));
    expect(onDone).not.toHaveBeenCalled();
  });
});
