import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { FindingComments, FindingHistory, FindingWorkPanel, SeverityBadge, StatusBadge, StatusMoveForm, formatWhen, putFindingStatus, stillDetectedText } from "./FindingWorkflow";

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const okJson = (body: unknown, status = 200) => ({ ok: status < 400, status, json: async () => body });
const finding = { host: "shop.example", checkId: "headers.csp-absent", title: "No CSP", status: "open" as const };
const sentBody = (call = 0) => JSON.parse((fetchMock.mock.calls[call][1] as RequestInit).body as string);

describe("helpers", () => {
  it("formats dates and passes through junk", () => {
    expect(formatWhen("2026-12-14T10:30:00Z")).toMatch(/14 Dec 2026/);
    expect(formatWhen("soon")).toBe("soon");
  });

  it("words a still-detected warning for the status", () => {
    expect(stillDetectedText("awaiting_validation")).toMatch(/fix may not have worked/);
    expect(stillDetectedText("mitigated")).toMatch(/still found the issue/);
  });

  it("renders the badges", () => {
    render(
      <>
        <StatusBadge status="awaiting_validation" />
        <SeverityBadge severity="high" />
      </>
    );
    expect(screen.getByText("Awaiting validation")).toBeInTheDocument();
    expect(screen.getByText("high")).toBeInTheDocument();
  });

  it("sends a status change and surfaces the server's error", async () => {
    fetchMock.mockResolvedValueOnce(okJson({ item: { status: "in_progress" } }));
    await expect(putFindingStatus("tok", { host: "h", checkId: "c", from: "open", to: "in_progress", account: "acc" })).resolves.toEqual({ status: "in_progress" });
    expect(sentBody()).toEqual({ targetHost: "h", checkId: "c", status: "in_progress", from: "open", account: "acc" });
    fetchMock.mockResolvedValueOnce(okJson({ error: "It is already In progress." }, 409));
    await expect(putFindingStatus("tok", { host: "h", checkId: "c", from: "open", to: "in_progress" })).rejects.toThrow("It is already In progress.");
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500, json: async () => Promise.reject(new Error("not json")) });
    await expect(putFindingStatus("tok", { host: "h", checkId: "c", from: "open", to: "open" })).rejects.toThrow("Could not change the status");
  });
});

describe("StatusMoveForm", () => {
  it("focuses the status choice and moves without a reason for a work status", async () => {
    const onMoved = vi.fn();
    fetchMock.mockResolvedValue(okJson({ item: { targetHost: "shop.example", checkId: "headers.csp-absent", status: "in_progress", since: "t", stillDetected: false } }));
    render(<StatusMoveForm token="tok" finding={finding} onMoved={onMoved} onCancel={() => {}} />);
    const select = screen.getByLabelText("Move to");
    expect(select).toHaveFocus();
    expect(within(select).queryByRole("option", { name: "Open" })).not.toBeInTheDocument();
    expect(within(select).queryByRole("option", { name: "Resolved by a scan" })).not.toBeInTheDocument();
    fireEvent.change(select, { target: { value: "in_progress" } });
    expect(screen.queryByLabelText(/Reason/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    await waitFor(() => expect(onMoved).toHaveBeenCalledWith(expect.objectContaining({ status: "in_progress" })));
    expect(sentBody()).toEqual({ targetHost: "shop.example", checkId: "headers.csp-absent", status: "in_progress", from: "open" });
  });

  it("needs a reason for a triage decision, and an expiry for a snooze", async () => {
    fetchMock.mockResolvedValue(okJson({ item: { status: "snoozed" } }));
    render(<StatusMoveForm token="tok" account="acct" finding={{ ...finding, status: "in_progress" }} initialTarget="snoozed" onMoved={() => {}} onCancel={() => {}} />);
    const move = screen.getByRole("button", { name: "Move" });
    expect(move).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Snooze for"), { target: { value: "7" } });
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Next sprint" } });
    fireEvent.click(move);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    const body = sentBody();
    expect(body).toMatchObject({ status: "snoozed", from: "in_progress", reason: "Next sprint", account: "acct" });
    const days = (Date.parse(body.expiresAt) - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(6.9);
    expect(days).toBeLessThan(7.1);
  });

  it("shows a refused move and lets you try again", async () => {
    fetchMock.mockResolvedValue(okJson({ error: "This finding's status changed since you loaded it." }, 409));
    render(<StatusMoveForm token="tok" finding={finding} initialTarget="mitigated" onMoved={() => {}} onCancel={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("changed since you loaded it");
    expect(screen.getByRole("button", { name: "Move" })).toBeEnabled();
  });

  it("closes on Escape or Cancel", () => {
    const onCancel = vi.fn();
    render(<StatusMoveForm token="tok" finding={finding} onMoved={() => {}} onCancel={onCancel} />);
    fireEvent.keyDown(screen.getByLabelText("Move to"), { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalledTimes(2);
  });

  it("explains that a resolved finding can't be moved", () => {
    render(<StatusMoveForm token="tok" finding={{ ...finding, status: "resolved" }} onMoved={() => {}} onCancel={() => {}} />);
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
    expect(screen.getByText(/reopens by itself/)).toBeInTheDocument();
  });
});

describe("FindingHistory", () => {
  const show = () => render(<FindingHistory token="tok" account="acct" host="shop.example" checkId="c" title="No CSP" version="open" />);

  it("loads when opened, and shows who did what and why", async () => {
    fetchMock.mockResolvedValue(okJson({ items: [{ at: "2026-12-02T10:00:00Z", text: "Marked Snoozed", by: "me@x.test", reason: "After the sale" }, { at: "2026-12-01T10:00:00Z", text: "First found by a scan", by: null }] }));
    show();
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /Show history of No CSP/ }));
    const [first, last] = await screen.findAllByRole("listitem");
    expect(first).toHaveTextContent("Marked Snoozed by me@x.test");
    expect(first).toHaveTextContent("After the sale");
    expect(last).not.toHaveTextContent(" by me");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/findings/history?host=shop.example&checkId=c&account=acct");
  });

  it("loads again when the finding changes, and says when it can't", async () => {
    fetchMock.mockResolvedValue(okJson({ items: [] }));
    const { rerender } = show();
    fireEvent.click(screen.getByRole("button", { name: /Show history/ }));
    expect(await screen.findByText("Nothing recorded yet.")).toBeInTheDocument();
    fetchMock.mockResolvedValue(okJson({ error: "Could not load the history" }, 500));
    rerender(<FindingHistory token="tok" account="acct" host="shop.example" checkId="c" title="No CSP" version="mitigated" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the history");
  });
});

describe("FindingComments", () => {
  const comments = [
    { id: "c1", body: "<b>Raised</b>\nwith IT", createdAt: "2026-12-01T10:00:00Z", authorEmail: "me@x.test", mine: true },
    { id: "c2", body: "Done", createdAt: "2026-12-02T10:00:00Z", authorEmail: null, mine: false },
  ];

  it("lists comments as plain text and deletes only your own", async () => {
    const onCountChange = vi.fn();
    fetchMock.mockResolvedValueOnce(okJson({ available: true, canAct: true, items: comments })).mockResolvedValueOnce(okJson({ deleted: 1 }));
    const { container } = render(<FindingComments token="tok" account="acct" host="shop.example" checkId="c" title="No CSP" onCountChange={onCountChange} />);
    expect(await screen.findByText("A former team member")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/findings/comments?host=shop.example&checkId=c&account=acct");
    // Markup in a comment stays text.
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByText(/<b>Raised<\/b>/)).toBeInTheDocument();
    const deletes = screen.getAllByRole("button", { name: /^Delete/ });
    expect(deletes).toHaveLength(1);
    fireEvent.click(deletes[0]);
    await waitFor(() => expect(screen.queryByText(/Raised/)).not.toBeInTheDocument());
    expect(fetchMock.mock.calls[1][0]).toBe("/api/findings/comments?id=c1&account=acct");
    expect((fetchMock.mock.calls[1][1] as RequestInit).method).toBe("DELETE");
    expect(onCountChange).toHaveBeenLastCalledWith(1);
    expect(screen.getByRole("status")).toHaveTextContent("Comment deleted.");
  });

  it("adds a comment", async () => {
    fetchMock
      .mockResolvedValueOnce(okJson({ available: true, canAct: true, items: [] }))
      .mockResolvedValueOnce(okJson({ item: { id: "c9", body: "Patched", createdAt: "2026-12-03T10:00:00Z", authorEmail: "me@x.test", mine: true } }, 201));
    render(<FindingComments token="tok" host="shop.example" checkId="c" title="No CSP" />);
    expect(await screen.findByText("No comments yet.")).toBeInTheDocument();
    const add = screen.getByRole("button", { name: "Add comment" });
    expect(add).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Add a comment"), { target: { value: "  Patched  " } });
    fireEvent.click(add);
    expect(await screen.findByText("Patched")).toBeInTheDocument();
    expect(sentBody(1)).toEqual({ targetHost: "shop.example", checkId: "c", body: "Patched" });
    await waitFor(() => expect(screen.getByLabelText("Add a comment")).toHaveValue(""));
  });

  it("shows a failed save, a failed delete and a failed load", async () => {
    fetchMock
      .mockResolvedValueOnce(okJson({ available: true, canAct: true, items: [comments[0]] }))
      .mockResolvedValueOnce(okJson({ error: "Could not save the comment" }, 500))
      .mockResolvedValueOnce(okJson({ error: "Only the person who wrote a comment can delete it." }, 403));
    render(<FindingComments token="tok" host="shop.example" checkId="c" title="No CSP" />);
    await screen.findByText(/Raised/);
    fireEvent.change(screen.getByLabelText("Add a comment"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Add comment" }));
    expect(await screen.findByText("Could not save the comment")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Delete/ }));
    expect(await screen.findByText(/Only the person who wrote/)).toBeInTheDocument();

    fetchMock.mockResolvedValueOnce(okJson({ error: "No such account on your teams." }, 404));
    render(<FindingComments token="tok" host="other.example" checkId="c" title="x" />);
    expect(await screen.findByText("No such account on your teams.")).toBeInTheDocument();
  });

  it("is read-only for a role that can't act, and says when comments are off", async () => {
    fetchMock.mockResolvedValueOnce(okJson({ available: true, canAct: false, items: [] }));
    const { unmount } = render(<FindingComments token="tok" host="shop.example" checkId="c" title="No CSP" />);
    expect(await screen.findByText(/can read comments here but not add them/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Add a comment")).not.toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(okJson({ available: false, canAct: false, items: [] }));
    render(<FindingComments token="tok" host="shop.example" checkId="c" title="No CSP" />);
    expect(await screen.findByText(/aren't enabled on this server yet/)).toBeInTheDocument();
  });
});

describe("FindingWorkPanel", () => {
  it("shows the status, warns when a scan still saw it, and moves it", async () => {
    const onMoved = vi.fn();
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "PUT") return okJson({ item: { status: "mitigated", since: "t", stillDetected: false } });
      return okJson({ available: true, canAct: true, items: [] });
    });
    render(
      <FindingWorkPanel
        id="p"
        token="tok"
        finding={{ ...finding, status: "awaiting_validation" }}
        since="2026-12-10T09:00:00Z"
        stillDetected
        canAct
        onMoved={onMoved}
      />
    );
    expect(screen.getByText("Awaiting validation")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent(/fix may not have worked/);
    fireEvent.click(screen.getByRole("button", { name: /^Move to…/ }));
    fireEvent.change(screen.getByLabelText("Move to"), { target: { value: "mitigated" } });
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    await waitFor(() => expect(onMoved).toHaveBeenCalledWith(expect.objectContaining({ status: "mitigated" })));
    expect(screen.queryByLabelText("Move to")).not.toBeInTheDocument();
  });

  it("offers no move to a read-only viewer, and cancels back to the button", async () => {
    fetchMock.mockResolvedValue(okJson({ available: true, canAct: false, items: [] }));
    const { rerender } = render(<FindingWorkPanel id="p" token="tok" finding={finding} since={null} stillDetected={false} canAct={false} onMoved={() => {}} />);
    expect(screen.queryByRole("button", { name: /^Move to…/ })).not.toBeInTheDocument();
    rerender(<FindingWorkPanel id="p" token="tok" finding={finding} since={null} stillDetected={false} canAct onMoved={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: /^Move to…/ }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: /^Move to…/ })).toBeInTheDocument();
    await screen.findByText(/can read comments here/);
  });
});
