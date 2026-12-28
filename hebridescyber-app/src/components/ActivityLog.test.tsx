// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ActivityLog } from "./ActivityLog";

const event = (n: number, over = {}) => ({ id: `e${n}`, created_at: "2026-12-20T12:00:00Z", action: "team_member.role_changed", area: "team", what: "Team role changed", who: `person${n}@example.test`, actor: null, actor_email: null, resource_type: null, resource_id: null, metadata: { email: "m@example.test", new_role: "auditor" }, ...over });
const fetchMock = vi.fn();
const reply = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers });
const urls = () => fetchMock.mock.calls.map((c) => String(c[0]));
let saved: Blob[];

beforeEach(() => {
  saved = [];
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  URL.createObjectURL = vi.fn((b: Blob) => (saved.push(b), "blob:x"));
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("ActivityLog", () => {
  it("says who did what, and shows more when asked", async () => {
    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: "c1" })).mockResolvedValueOnce(reply({ events: [event(2)], next_cursor: null }));
    render(<ActivityLog token="t" />);
    expect(await screen.findByText("person1@example.test")).toBeTruthy();
    expect(screen.getByText("email: m@example.test · to: auditor")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByText("person2@example.test")).toBeTruthy();
    expect(screen.getByText("person1@example.test")).toBeTruthy();
    expect(urls()[1]).toContain("cursor=c1");
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
  });

  it("says what the last check of the log found, and keeps saying it on later pages", async () => {
    const at = new Date(Date.now() - 6 * 3_600_000).toISOString();
    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: "c1", check: { checked_at: at, ok: true, explained: 0 } })).mockResolvedValueOnce(reply({ events: [event(2)], next_cursor: null }));
    const first = render(<ActivityLog token="t" />);
    expect(await screen.findByText(/they all matched/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await screen.findByText("person2@example.test");
    expect(screen.getByText(/they all matched/)).toBeTruthy();
    first.unmount();

    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null, check: { checked_at: at, ok: false, explained: 0 } }));
    const bad = render(<ActivityLog token="t" />);
    expect(await screen.findByText("Our check of the log found a problem")).toBeTruthy();
    expect(screen.queryByText(/they all matched/)).toBeNull();
    bad.unmount();

    // A check that stopped running must not go on reading as good news.
    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null, check: { checked_at: new Date(Date.now() - 72 * 3_600_000).toISOString(), ok: true, explained: 2 } }));
    const old = render(<ActivityLog token="t" />);
    expect(await screen.findByText(/hasn't been checked since/)).toBeTruthy();
    expect(screen.getByText(/apart from 2 days we've looked into/)).toBeTruthy();
    old.unmount();

    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null, check: "unknown" }));
    const unread = render(<ActivityLog token="t" />);
    expect(await screen.findByText(/couldn't read the last check/)).toBeTruthy();
    unread.unmount();

    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null, check: null }));
    render(<ActivityLog token="t" />);
    await screen.findByText("person1@example.test");
    expect(screen.queryByText(/they all matched|found a problem|couldn't read/)).toBeNull();
  });

  it("asks for one area of a team's account", async () => {
    fetchMock.mockImplementation(async () => reply({ events: [event(1)], next_cursor: null }));
    render(<ActivityLog token="t" account="acc" />);
    await screen.findByText("person1@example.test");
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "keys" } });
    await waitFor(() => expect(urls().at(-1)).toMatch(/area=keys&account=acc&from=/));
  });

  it("downloads every part as one CSV file, with one heading row", async () => {
    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null })).mockResolvedValueOnce(reply("head\r\na\r\n", 200, { "X-Next-Cursor": "p2" })).mockResolvedValueOnce(reply("head\r\nb\r\n"));
    render(<ActivityLog token="t" />);
    await screen.findByText("person1@example.test");
    fireEvent.click(screen.getByRole("button", { name: "Download CSV" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(await new Promise((done) => { const r = new FileReader(); r.onload = () => done(r.result); r.readAsText(saved[0]); })).toBe("head\r\na\r\nb\r\n");
    expect(urls()[2]).toContain("cursor=p2");
  });

  it("saves nothing when a part fails, and says so", async () => {
    fetchMock.mockResolvedValueOnce(reply({ events: [event(1)], next_cursor: null })).mockResolvedValueOnce(reply("head\r\na\r\n", 200, { "X-Next-Cursor": "p2" })).mockResolvedValueOnce(reply({ error: "Too many exports. Try again later." }, 429));
    render(<ActivityLog token="t" />);
    await screen.findByText("person1@example.test");
    fireEvent.click(screen.getByRole("button", { name: "Download CSV" }));
    expect(await screen.findByText("Too many exports. Try again later.")).toBeTruthy();
    expect(saved).toHaveLength(0);
  });

  it("never passes a failure off as an empty log", async () => {
    fetchMock.mockResolvedValue(reply({ error: "x" }, 500));
    render(<ActivityLog token="t" />);
    expect(await screen.findByText(/couldn't load the activity log/)).toBeTruthy();
    expect(screen.queryByText("Nothing recorded")).toBeNull();
    expect(screen.queryByText("Loading…")).toBeNull();
  });
});
