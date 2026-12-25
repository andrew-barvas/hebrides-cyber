import { render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import EngagementComparisonSection from "./EngagementComparisonSection";

const answer = (status: number, body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));
const show = () => render(<EngagementComparisonSection engagementId="e" accessToken="t" />);
const f = (title: string, note: string) => ({ host: "a.example", title, severity: "high", note });
afterEach(() => vi.unstubAllGlobals());

describe("what changed since the last test", () => {
  it("lists each group with why, and never counts an unchecked finding as fixed", async () => {
    answer(200, { comparison: { previous: { id: "p", reference: "ENG-1" }, still: [f("Old header", "came_back")], new: [], gone: [f("Weak login", "fixed"), f("Open port", "not_in_scope"), f("Old page", "not_found")] } });
    show();
    expect(await screen.findByRole("heading", { name: "Since your last test (ENG-1)" })).toBeInTheDocument();
    const list = (name: string) => within(screen.getByRole("list", { name }));
    expect(list("Shown to be fixed: 1").getByText(/Weak login/)).toBeInTheDocument();
    expect(list("Not found or not checked this time: 2").getByText(/wasn't in this test, so we don't know/)).toBeInTheDocument();
    expect(list("Still there: 1").getByText(/is back/)).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: /^New/ })).toBeNull();
  });

  it("shows nothing when there was no test before, and says when it couldn't load", async () => {
    answer(200, { comparison: null });
    const { container, unmount } = show();
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    unmount();
    answer(500, {});
    show();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});
