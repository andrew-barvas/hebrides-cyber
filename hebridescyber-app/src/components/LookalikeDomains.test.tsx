import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const { result } = vi.hoisted(() => ({ result: { current: { data: [] as unknown[] | null, error: null as unknown } } }));

vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    from: () => ({
      select: () => ({ order: () => ({ limit: () => Promise.resolve(result.current) }) }),
    }),
  },
}));

import LookalikeDomains from "./LookalikeDomains";

const row = { candidate_domain: "examp1e.com", target_domain: "example.com", technique: "substitution", first_seen_at: "2026-10-30T00:00:00Z", notified_at: "2026-11-02T00:00:00Z", case_status: "new", reported_to: [], reported_at: null, case_note: "", case_updated_at: null, reopened_at: null };

describe("LookalikeDomains", () => {
  beforeEach(() => {
    result.current = { data: [], error: null };
  });

  it("says when none have been found", async () => {
    render(<LookalikeDomains token="t" />);
    expect(await screen.findByText(/None found/)).toBeInTheDocument();
  });

  it("lists each lookalike with how it differs and when it was spotted, and opens the kit", async () => {
    result.current = { data: [row], error: null };
    render(<LookalikeDomains token="t" />);
    expect(await screen.findByText("examp1e.com")).toBeInTheDocument();
    expect(screen.getByText(/looks like example.com, a character swapped for a lookalike, spotted 2 Nov 2026/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("What to do"));
    expect(screen.getByText("Block it in your email.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Look up examp1e.com/ })).toHaveAttribute("href", "https://lookup.icann.org/en/lookup?name=examp1e.com");
    expect(screen.getByText(/Subject: Abuse report: examp1e.com may be impersonating example.com/)).toBeInTheDocument();
  });

  it("copies the report, and says so", async () => {
    result.current = { data: [row], error: null };
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<LookalikeDomains token="t" />);
    fireEvent.click(await screen.findByText("What to do"));
    fireEvent.click(screen.getByRole("button", { name: "Copy report" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Copied."));
    expect(writeText.mock.calls[0][0]).toMatch(/^Subject: Abuse report/);
  });

  it("says when copying fails, so the owner can select the text instead", async () => {
    result.current = { data: [{ ...row, notified_at: null }], error: null };
    Object.assign(navigator, { clipboard: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
    render(<LookalikeDomains token="t" />);
    expect(await screen.findByText(/spotted 30 Oct 2026/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("What to do"));
    fireEvent.click(screen.getByRole("button", { name: "Copy report" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Couldn't copy automatically"));
  });

  it("saves where a case stands and shows the new state", async () => {
    result.current = { data: [{ ...row, reopened_at: "2026-11-20T00:00:00Z" }], error: null };
    const next = { ...row, case_status: "reported", reported_to: ["registrar"], case_note: "Case 9" };
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ case: next }) });
    vi.stubGlobal("fetch", fetchMock);
    render(<LookalikeDomains token="t" />);
    expect(await screen.findByText("1 to look at, of 1 found.")).toBeInTheDocument();
    expect(screen.getByText(/after you marked it taken down \(20 Nov 2026\)/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Where it stands"), { target: { value: "reported" } });
    fireEvent.click(screen.getByLabelText("The registrar"));
    fireEvent.change(screen.getByLabelText("Note"), { target: { value: "Case 9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Saved.")).toBeInTheDocument();
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ domain: "examp1e.com", status: "reported", reportedTo: ["registrar"], note: "Case 9" });
    expect(screen.getByText("You've looked at all of them.")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("says when a case couldn't be saved, and leaves it as it was", async () => {
    result.current = { data: [row], error: null };
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("offline")));
    render(<LookalikeDomains token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be saved");
    expect(screen.getByText("1 to look at, of 1 found.")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("shows a quiet error rather than an empty list when loading fails", async () => {
    result.current = { data: null, error: { message: "relation does not exist" } };
    render(<LookalikeDomains token="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    expect(screen.queryByText(/None found/)).toBeNull();
  });
});
