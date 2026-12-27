import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const db = vi.hoisted(() => ({ answer: { data: [] as object[] | null, error: null as object | null } }));
vi.mock("@/lib/supabaseClient", () => {
  const from = () => {
    let past = false; // the page after the last row is empty
    const q: Record<string, unknown> = { select: () => q, order: () => q, limit: () => q, gt: () => ((past = true), q), then: (ok: (v: unknown) => void) => ok(past ? { data: [], error: null } : db.answer) };
    return q;
  };
  return { supabase: { from } };
});
import AssetInventory from "./AssetInventory";

const row = (id: string, hostname: string, review_state: string, kind = "subdomain") => ({ id, hostname, review_state, kind, target_url: "https://shop.example", cms_type: null, cloud_hints: [], last_seen_at: "2026-12-24T00:00:00Z" });
const fetchMock = vi.fn();
const sent = () => fetchMock.mock.calls.map((c) => JSON.parse(String((c[1] as RequestInit).body)));

beforeEach(() => {
  db.answer = { data: [row("1", "shop.example", "accepted", "domain"), row("2", "mail.shop.example", "accepted"), row("3", "new.shop.example", "candidate"), row("4", "dev.shop.example", "candidate"), row("5", "old.shop.example", "rejected")], error: null };
  fetchMock.mockReset().mockImplementation(async () => new Response("{}", { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

it("asks about each new host, and lists only accepted ones as assets", async () => {
  render(<AssetInventory token="tok" />);
  expect(await screen.findByRole("heading", { name: "Are these yours?" })).toBeInTheDocument();
  expect(screen.getByText("1 subdomain")).toBeInTheDocument();
  expect(screen.getByText("Rejected (1)")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Reject new.shop.example" }));
  await waitFor(() => expect(sent()).toEqual([{ ids: ["3"], decision: "rejected" }]));
  await waitFor(() => expect(screen.getByRole("button", { name: "Accept all 2" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Accept all 2" }));
  await waitFor(() => expect(sent().at(-1)).toEqual({ ids: ["3", "4"], decision: "accepted" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Accept old.shop.example after all" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Accept old.shop.example after all" }));
  await waitFor(() => expect(sent().at(-1)).toEqual({ ids: ["5"], decision: "accepted" }));
});

it("lets a supplier's host be marked, and lists those apart", async () => {
  db.answer = { data: [row("3", "new.shop.example", "candidate"), row("6", "pay.shop.example", "third_party")], error: null };
  render(<AssetInventory token="tok" />);
  expect(await screen.findByText("Someone else's (1)")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "new.shop.example is someone else's" }));
  await waitFor(() => expect(sent()).toEqual([{ ids: ["3"], decision: "third_party" }]));
});

it("says why a decision wasn't saved", async () => {
  fetchMock.mockImplementation(async () => new Response(JSON.stringify({ error: "Stop monitoring it first." }), { status: 409 }));
  render(<AssetInventory token="tok" />);
  fireEvent.click(await screen.findByRole("button", { name: "Reject new.shop.example" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Stop monitoring it first.");
});

it("tells an empty list from one that couldn't be loaded", async () => {
  db.answer = { data: [], error: null };
  const { unmount } = render(<AssetInventory token="tok" />);
  expect(await screen.findByText(/No assets discovered yet/)).toBeInTheDocument();
  unmount();
  db.answer = { data: null, error: { message: "down" } };
  render(<AssetInventory token="tok" />);
  expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
});
