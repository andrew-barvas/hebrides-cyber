import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import TrialCard from "./TrialCard";

const fetchMock = vi.fn();
const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const onStarted = vi.fn();
const show = (over = {}) => render(<TrialCard token="t" plan="none" trialEndsOn={null} onStarted={onStarted} {...over} />);

beforeEach(() => {
  fetchMock.mockReset();
  onStarted.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("TrialCard", () => {
  it("starts the trial for the site they choose, having said what it is", async () => {
    fetchMock.mockResolvedValueOnce(answer({ available: true, days: 14, sites: ["a.example", "b.example"] })).mockResolvedValueOnce(answer({ endsOn: "2027-01-24", monitored: true }));
    show();
    expect(await screen.findByText(/No card/)).toHaveTextContent(/stops by itself/);
    fireEvent.change(screen.getByLabelText("Website"), { target: { value: "b.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Start free trial" }));
    await waitFor(() => expect(onStarted).toHaveBeenCalledTimes(1));
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ domain: "b.example" });
  });

  it("asks for a proof first when no site is proved", async () => {
    fetchMock.mockResolvedValue(answer({ available: true, days: 14, sites: [] }));
    show();
    expect(await screen.findByRole("link", { name: "Prove a site is yours" })).toHaveAttribute("href", "/dashboard/assets#domain-verification");
    expect(screen.queryByRole("button", { name: "Start free trial" })).toBeNull();
  });

  it("says why it couldn't start", async () => {
    fetchMock.mockResolvedValueOnce(answer({ available: true, days: 14, sites: ["a.example"] })).mockResolvedValueOnce(answer({ error: "This website has already had a free trial." }, 409));
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Start free trial" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already had a free trial");
    expect(onStarted).not.toHaveBeenCalled();
  });

  it("says when the scans didn't start", async () => {
    fetchMock.mockResolvedValueOnce(answer({ available: true, days: 14, sites: ["a.example"] })).mockResolvedValueOnce(answer({ endsOn: "2027-01-24", monitored: false }));
    const { rerender } = show();
    fireEvent.click(await screen.findByRole("button", { name: "Start free trial" }));
    await waitFor(() => expect(onStarted).toHaveBeenCalled());
    rerender(<TrialCard token="t" plan="pro" trialEndsOn="2027-01-24" onStarted={onStarted} />);
    expect(screen.getByRole("link", { name: "add your site under Assets" })).toHaveAttribute("href", "/dashboard/assets");
  });

  it.each([["nothing is on offer", () => answer({ available: false })], ["it can't tell", () => answer({ error: "x" }, 500)]])("shows nothing when %s", async (_n, res) => {
    fetchMock.mockResolvedValue(res());
    const { container } = show();
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 10));
    expect(container).toBeEmptyDOMElement();
  });

  it("asks nothing of an account with a plan, and tells one on a trial when it ends", () => {
    const { container, rerender } = show({ plan: "basic" });
    expect(container).toBeEmptyDOMElement();
    rerender(<TrialCard token="t" plan="pro" trialEndsOn="2027-01-24" onStarted={onStarted} />);
    expect(screen.getByText(/24 January 2027/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Choose a plan" })).toHaveAttribute("href", "/pricing");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
