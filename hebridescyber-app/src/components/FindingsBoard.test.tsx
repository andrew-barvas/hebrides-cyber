import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import FindingsBoard, { dropTarget } from "./FindingsBoard";
import type { BoardCard } from "@/lib/findingBoard";

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const okJson = (body: unknown, status = 200) => ({ ok: status < 400, status, json: async () => body });

const card = (checkId: string, overrides: Partial<BoardCard> = {}): BoardCard => ({
  key: `shop.example ${checkId}`, host: "shop.example", checkId, title: `Title ${checkId}`, severity: "high", status: "open",
  statusSince: null, stillDetected: false, previous: null, reason: null, expiresAt: null, firstSeenAt: "2026-11-01T00:00:00Z",
  assigneeEmail: null, knownExploited: false, scanId: "s1", commentCount: 0, ...overrides,
});

function board(overrides: Record<string, unknown> = {}, cards: Partial<Record<string, BoardCard[]>> = {}) {
  const ids = ["open", "in_progress", "mitigated", "awaiting_validation", "closed", "resolved"];
  const labels = ["Open", "In progress", "Mitigated", "Awaiting validation", "Closed without a fix", "Resolved by a scan"];
  return {
    available: true, workAvailable: true, canAct: true, truncated: false, resolvedWindowDays: 30,
    columns: ids.map((id, i) => ({ id, label: labels[i], total: cards[id]?.length ?? 0, cards: cards[id] ?? [] })),
    ...overrides,
  };
}

const column = (name: string) => screen.getByRole("region", { name: new RegExp(`^${name}`) });

describe("dropTarget", () => {
  it("moves straight to a work status or open, and asks for the rest", () => {
    expect(dropTarget("in_progress")).toBe("in_progress");
    expect(dropTarget("open")).toBe("open");
    expect(dropTarget("closed")).toBeNull();
    expect(dropTarget("resolved")).toBeNull();
  });
});

describe("FindingsBoard", () => {
  it("renders the columns with their cards and counts", async () => {
    fetchMock.mockResolvedValue(
      okJson(
        board({}, {
          open: [card("a", { knownExploited: true, assigneeEmail: "dev@x.test", commentCount: 3 })],
          awaiting_validation: [card("b", { status: "awaiting_validation", stillDetected: true })],
          closed: [card("c", { status: "not_applicable", reason: "Internal only", expiresAt: "2027-01-01T00:00:00Z" })],
          resolved: [card("d", { status: "resolved", statusSince: "2026-12-10T00:00:00Z", previous: "awaiting_validation" })],
        })
      )
    );
    render(<FindingsBoard token="tok" account="acct" />);
    expect(await screen.findByRole("heading", { name: /^Open/ })).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/findings/board?account=acct");
    expect(within(column("Open")).getByText("Known exploited")).toBeInTheDocument();
    expect(within(column("Open")).getByRole("button", { name: /^Comments \(3\)/ })).toBeInTheDocument();
    expect(within(column("Awaiting validation")).getByText(/fix may not have worked/)).toBeInTheDocument();
    expect(within(column("Closed without a fix")).getByText("Not applicable")).toBeInTheDocument();
    expect(within(column("Closed without a fix")).getByText(/Reason: Internal only/)).toBeInTheDocument();
    const resolved = column("Resolved by a scan");
    expect(within(resolved).getByText(/was Awaiting validation/)).toBeInTheDocument();
    expect(within(resolved).queryByRole("button", { name: /^Move to…/ })).not.toBeInTheDocument();
    expect(within(column("Mitigated")).getByText("Nothing here.")).toBeInTheDocument();
  });

  it("moves a card with the keyboard-operable form, announces it and refocuses the card", async () => {
    let current = board({}, { open: [card("a")] });
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => {
      if (init?.method === "PUT") {
        current = board({}, { in_progress: [card("a", { status: "in_progress" })] });
        return okJson({ item: { status: "in_progress", since: "t", stillDetected: false } });
      }
      return okJson(current);
    });
    render(<FindingsBoard token="tok" />);
    const move = await screen.findByRole("button", { name: /^Move to…/ });
    expect(move).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(move);
    expect(move).toHaveAttribute("aria-expanded", "true");
    fireEvent.change(screen.getByLabelText("Move to"), { target: { value: "in_progress" } });
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    await waitFor(() => expect(within(column("In progress")).getByText("Title a")).toBeInTheDocument());
    expect(screen.getByText("Title a on shop.example: moved to In progress.")).toBeInTheDocument();
    await waitFor(() => expect(within(column("In progress")).getByRole("button", { name: /^Move to…/ })).toHaveFocus());
  });

  it("moves a dropped card straight to a work status", async () => {
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === "PUT" ? okJson({ item: { status: "mitigated" } }) : okJson(board({}, { open: [card("a")] }))
    );
    render(<FindingsBoard token="tok" />);
    const article = (await screen.findByText("Title a")).closest("article")!;
    expect(article).toHaveAttribute("draggable", "true");
    const data = { setData: vi.fn(), effectAllowed: "", dropEffect: "" };
    fireEvent.dragStart(article, { dataTransfer: data });
    fireEvent.dragOver(column("Mitigated"), { dataTransfer: data });
    await act(async () => {
      fireEvent.drop(column("Mitigated"), { dataTransfer: data });
    });
    await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => (init as RequestInit | undefined)?.method === "PUT")).toBe(true));
    const put = fetchMock.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === "PUT")!;
    expect(JSON.parse((put[1] as RequestInit).body as string)).toEqual({ targetHost: "shop.example", checkId: "a", status: "mitigated", from: "open" });
  });

  it("opens the form when a card is dropped on Closed without a fix, and ignores a drop on Resolved", async () => {
    fetchMock.mockResolvedValue(okJson(board({}, { open: [card("a")] })));
    render(<FindingsBoard token="tok" />);
    const article = (await screen.findByText("Title a")).closest("article")!;
    const data = { setData: vi.fn(), effectAllowed: "", dropEffect: "" };
    fireEvent.dragStart(article, { dataTransfer: data });
    fireEvent.drop(column("Resolved by a scan"), { dataTransfer: data });
    expect(screen.queryByLabelText("Move to")).not.toBeInTheDocument();
    fireEvent.dragStart(article, { dataTransfer: data });
    fireEvent.drop(column("Closed without a fix"), { dataTransfer: data });
    expect(await screen.findByLabelText("Move to")).toBeInTheDocument();
    fireEvent.dragEnd(article);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("announces a failed drop", async () => {
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === "PUT" ? okJson({ error: "This finding's status changed since you loaded it." }, 409) : okJson(board({}, { open: [card("a")] }))
    );
    render(<FindingsBoard token="tok" />);
    const article = (await screen.findByText("Title a")).closest("article")!;
    const data = { setData: vi.fn(), effectAllowed: "", dropEffect: "" };
    fireEvent.dragStart(article, { dataTransfer: data });
    fireEvent.drop(column("In progress"), { dataTransfer: data });
    expect(await screen.findByText(/changed since you loaded it/)).toBeInTheDocument();
  });

  it("is read-only without permission or before migration 091", async () => {
    fetchMock.mockResolvedValueOnce(okJson(board({ canAct: false }, { open: [card("a")] })));
    const { unmount } = render(<FindingsBoard token="tok" />);
    expect(await screen.findByText(/can read this board but not move cards/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Move to…/ })).not.toBeInTheDocument();
    expect(screen.getByText("Title a").closest("article")).toHaveAttribute("draggable", "false");
    unmount();
    fetchMock.mockResolvedValueOnce(okJson(board({ workAvailable: false, truncated: true }, { open: [card("a")] })));
    render(<FindingsBoard token="tok" />);
    expect(await screen.findByText(/aren't enabled on this server yet/)).toBeInTheDocument();
    expect(screen.getByText("Showing part of your findings")).toBeInTheDocument();
    expect(screen.getByText(/the least severe are left out/)).toBeInTheDocument();
  });

  it("says when a column holds more than it shows", async () => {
    const shown = [card("a")];
    const data = board({}, { open: shown });
    (data.columns[0] as { total: number }).total = 150;
    fetchMock.mockResolvedValue(okJson(data));
    render(<FindingsBoard token="tok" />);
    expect(await screen.findByText(/Showing the 1 most urgent of 150/)).toBeInTheDocument();
  });

  it("handles a board that isn't available, a failed load and a retry", async () => {
    fetchMock.mockResolvedValueOnce(okJson({ available: false, workAvailable: false, canAct: false, truncated: false, resolvedWindowDays: 30, columns: [] }));
    const { unmount } = render(<FindingsBoard token="tok" />);
    expect(await screen.findByText(/isn't switched on yet/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(okJson({ error: "No such account on your teams." }, 404)).mockResolvedValueOnce(okJson(board()));
    render(<FindingsBoard token="tok" />);
    expect(await screen.findByText("No such account on your teams.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: /^Open/ })).toBeInTheDocument();
  });

  it("shows a loading state without a token", () => {
    render(<FindingsBoard token={null} />);
    expect(screen.getByRole("status", { name: "Loading the board" })).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
