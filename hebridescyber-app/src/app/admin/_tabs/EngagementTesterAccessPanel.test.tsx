import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import EngagementTesterAccessPanel from "./EngagementTesterAccessPanel";

const T = { id: "t1", email: "tess@example.test", may_open_secrets: true, assigned_at: "2026-12-01T00:00:00Z", ends_at: "2099-01-01T00:00:00Z", removed_at: null };
let testers: unknown[];
const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => ({ ok: true, status: 200, json: async () => ({ testers }) }));
const sent = () => fetchMock.mock.calls.filter(([, i]) => i?.method === "POST").map(([, i]) => JSON.parse(String(i!.body)));

beforeEach(() => {
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  testers = [T, { ...T, id: "t2", email: null, removed_at: "2026-12-05T00:00:00Z" }];
});

it("assigns someone only once the agreement is ticked, with passwords off unless chosen", async () => {
  render(<EngagementTesterAccessPanel engagementId="e1" state="scoped" expiresAt="2098-01-01T00:00:00Z" token="tok" />);
  fireEvent.change(await screen.findByLabelText("Tester's account email"), { target: { value: "new@example.test" } });
  fireEvent.change(screen.getByLabelText("Last day of access"), { target: { value: "2099-02-01" } });
  const assign = screen.getByRole("button", { name: "Give access" }) as HTMLButtonElement;
  expect(assign.disabled).toBe(true);
  fireEvent.click(screen.getByLabelText(/They have signed our terms/));
  fireEvent.click(assign);
  await waitFor(() => expect(sent()).toEqual([{ engagementId: "e1", action: "assign", email: "new@example.test", endsAt: new Date("2099-02-01T23:59:59").toISOString(), mayOpenSecrets: false, agreed: true }]));
});

it("takes someone off, and keeps past ones on show", async () => {
  render(<EngagementTesterAccessPanel engagementId="e1" state="in_window" expiresAt="2098-01-01T00:00:00Z" token="tok" />);
  expect(await screen.findByText("Account deleted")).toBeTruthy();
  expect(screen.getAllByRole("button", { name: /^Take/ })).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Take tess@example.test off" }));
  await waitFor(() => expect(sent()).toEqual([{ engagementId: "e1", action: "remove", testerId: "t1" }]));
});

it("offers nothing once the engagement is over", async () => {
  render(<EngagementTesterAccessPanel engagementId="e1" state="closed" expiresAt="2098-01-01T00:00:00Z" token="tok" />);
  expect(await screen.findByText("Access has ended")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

it("says access ends with the engagement when that is sooner, and has ended once it expires", async () => {
  const { unmount } = render(<EngagementTesterAccessPanel engagementId="e1" state="in_window" expiresAt="2098-01-01T00:00:00Z" token="tok" />);
  expect(await screen.findByText(/Access until 1 Jan 2098.*may open passwords/)).toBeTruthy();
  unmount();
  render(<EngagementTesterAccessPanel engagementId="e1" state="in_window" expiresAt="2026-01-01T00:00:00Z" token="tok" />);
  expect(await screen.findByText("Access has ended")).toBeTruthy();
});
