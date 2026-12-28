import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { CancelScan } from "./CancelScan";

afterEach(() => vi.unstubAllGlobals());
const answer = (status: number, body: unknown) => {
  const f = vi.fn(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", f);
  return f;
};

describe("CancelScan", () => {
  it("asks first, then cancels", async () => {
    const f = answer(202, { state: "stopping" });
    render(<CancelScan scanId="s" token="t" />);
    await userEvent.click(screen.getByRole("button", { name: "Cancel scan" }));
    expect(f).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Yes, cancel it" }));
    expect(f).toHaveBeenCalledWith("/api/scans/s/cancel", expect.objectContaining({ method: "POST" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/stopping/i);
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("can be backed out of", async () => {
    const f = answer(200, {});
    render(<CancelScan scanId="s" token="t" />);
    await userEvent.click(screen.getByRole("button", { name: "Cancel scan" }));
    await userEvent.click(screen.getByRole("button", { name: "Keep scanning" }));
    expect(screen.getByRole("button", { name: "Cancel scan" })).toBeInTheDocument();
    expect(f).not.toHaveBeenCalled();
  });

  it("says why it couldn't", async () => {
    answer(409, { error: "This scan has already finished." });
    render(<CancelScan scanId="s" token="t" />);
    await userEvent.click(screen.getByRole("button", { name: "Cancel scan" }));
    await userEvent.click(screen.getByRole("button", { name: "Yes, cancel it" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already finished");
  });
});
