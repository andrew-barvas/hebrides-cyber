import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const { session } = vi.hoisted(() => ({ session: { accessToken: "tok", refreshNotices: vi.fn() } }));
vi.mock("@/components/app-shell/AppShell", () => ({ useAppSession: () => session }));
import NoticeList from "./NoticeList";

const fetchMock = vi.fn();
const DOWN = { id: "1", kind: "site-down", title: "shop.example is down", path: "/dashboard/integrations", created_at: "2026-12-20T10:00:00Z", read: false, account: null };
const TEAM = { id: "2", kind: "test-finding-assigned", title: "Assigned to you", path: null, created_at: "2026-12-19T10:00:00Z", read: true, account: "boss@example.test" };
const page = (over: object = {}) => ({ ok: true, json: async () => ({ notices: [DOWN, TEAM], unread: 1, more: false, as_of: "2026-12-20T11:00:00Z", ...over }) });
const FAILED = { ok: false, json: async () => ({}) };
const posted = () => fetchMock.mock.calls.filter(([, o]) => o.method === "POST").map(([, o]) => JSON.parse(o.body));

beforeEach(() => {
  session.refreshNotices.mockReset();
  fetchMock.mockReset().mockImplementation(async (_url, o) => (o.method === "POST" ? { ok: true } : page()));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("NoticeList", () => {
  it("shows what was sent, what about, and whose account", async () => {
    render(<NoticeList />);
    expect(await screen.findByRole("link", { name: DOWN.title })).toHaveAttribute("href", DOWN.path);
    expect(screen.getByText(/Changes to your sites and devices/, { selector: "p" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: TEAM.title })).not.toBeInTheDocument();
    expect(screen.getByText(/boss@example.test/)).toBeInTheDocument();
    expect(screen.getAllByText("Unread:")).toHaveLength(1);
  });

  it("marks one as read, and the menu's count follows", async () => {
    render(<NoticeList />);
    await userEvent.click(await screen.findByRole("button", { name: `Mark as read: ${DOWN.title}` }));
    await waitFor(() => expect(screen.queryByText("Unread:")).not.toBeInTheDocument());
    expect(posted()).toEqual([{ ids: ["1"] }]);
    expect(session.refreshNotices).toHaveBeenCalledOnce();
    expect(screen.queryByRole("button", { name: /Mark all/ })).not.toBeInTheDocument();
  });

  it("marks all up to when the list was read", async () => {
    render(<NoticeList />);
    await userEvent.click(await screen.findByRole("button", { name: "Mark all 1 as read" }));
    await waitFor(() => expect(posted()).toEqual([{ upTo: "2026-12-20T11:00:00Z" }]));
  });

  it("keeps it unread, and says so, when it wasn't saved", async () => {
    fetchMock.mockImplementation(async (_url, o) => (o.method === "POST" ? FAILED : page()));
    render(<NoticeList />);
    await userEvent.click(await screen.findByRole("button", { name: `Mark as read: ${DOWN.title}` }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't mark that as read");
    expect(screen.getByText("Unread:")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Mark all 1 as read" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't mark that as read");
  });

  it("filters, and says when nothing matches", async () => {
    render(<NoticeList />);
    await screen.findByText(TEAM.title);
    fetchMock.mockResolvedValue(page({ notices: [], unread: 0 }));
    await userEvent.click(screen.getByRole("button", { name: "Unread" }));
    await userEvent.selectOptions(screen.getByRole("combobox"), "Threats");
    expect(await screen.findByText("Nothing matches")).toBeInTheDocument();
    expect(fetchMock.mock.calls.at(-1)![0]).toBe("/api/notices?unread=1&area=Threats");
  });

  it("adds older ones to the end", async () => {
    fetchMock.mockResolvedValueOnce(page({ notices: [DOWN], more: true })).mockResolvedValueOnce(FAILED).mockResolvedValueOnce(page({ notices: [TEAM] }));
    render(<NoticeList />);
    const older = await screen.findByRole("button", { name: "Show older" });
    await userEvent.click(older);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't read any older notices");
    await userEvent.click(older);
    expect(await screen.findByText(TEAM.title)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: DOWN.title })).toBeInTheDocument();
    expect(fetchMock.mock.calls.at(-1)![0]).toContain(`before=${encodeURIComponent(DOWN.created_at)}`);
  });

  it("never reads a failure as none", async () => {
    fetchMock.mockResolvedValueOnce(FAILED);
    render(<NoticeList />);
    expect(await screen.findByText("We couldn't read your notices")).toBeInTheDocument();
    expect(screen.queryByText("No notices yet")).not.toBeInTheDocument();
    fetchMock.mockResolvedValueOnce(page({ notices: [], unread: 0 }));
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No notices yet")).toBeInTheDocument();
  });
});
