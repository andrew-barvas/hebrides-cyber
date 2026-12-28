import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import TermsPrompt from "./TermsPrompt";

const fetchMock = vi.fn();
const answer = (body: unknown, status = 200) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });
const asked = { version: "2026-12-18", updated: "18 December 2026", accepted: false, before: false };

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("TermsPrompt", () => {
  it("stays away when the terms are accepted, or can't be read", async () => {
    answer({ ...asked, accepted: true });
    const { container, unmount } = render(<TermsPrompt token="t" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(container).toBeEmptyDOMElement();
    unmount();
    answer({}, 500);
    const second = render(<TermsPrompt token="t" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(second.container).toBeEmptyDOMElement();
  });

  it("links to the terms, sends the version shown, and goes once accepted", async () => {
    answer(asked);
    render(<TermsPrompt token="t" />);
    expect(await screen.findByText("Please accept our Terms of Service")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Terms of Service/ })).toHaveAttribute("href", "/terms");
    answer({ accepted: true });
    await userEvent.click(screen.getByRole("button", { name: "I accept the terms" }));
    await waitFor(() => expect(screen.queryByText("Please accept our Terms of Service")).not.toBeInTheDocument());
    const [url, init] = fetchMock.mock.calls[1];
    expect(url).toBe("/api/account/terms");
    expect(init).toMatchObject({ method: "POST", headers: { Authorization: "Bearer t" } });
    expect(JSON.parse(init.body)).toEqual({ version: "2026-12-18" });
  });

  it("says the terms have changed to someone who accepted an earlier version", async () => {
    answer({ ...asked, before: true });
    render(<TermsPrompt token="t" />);
    expect(await screen.findByText("Our Terms of Service have changed")).toBeInTheDocument();
  });

  it("keeps asking when it couldn't be saved", async () => {
    answer(asked);
    render(<TermsPrompt token="t" />);
    const button = await screen.findByRole("button", { name: "I accept the terms" });
    answer({ error: "We couldn't save that. Please try again." }, 500);
    await userEvent.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent("We couldn't save that. Please try again.");
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    await userEvent.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent("We couldn't reach the server. Please try again.");
    expect(button).toBeEnabled();
  });
});
