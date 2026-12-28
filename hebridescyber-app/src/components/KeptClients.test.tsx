import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import KeptClients from "./KeptClients";

let kept: { id: string; name: string; hosts: string[] }[];
let status = 200;
const deleted: string[] = [];
beforeEach(() => {
  kept = [{ id: "c1", name: "Bakery", hosts: ["bakery.test"] }];
  status = 200;
  deleted.length = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    if (init.method === "DELETE") {
      deleted.push(url);
      kept = [];
    }
    return new Response(JSON.stringify(status === 200 ? { kept } : { error: "Could not load your clients. Try again." }), { status });
  }));
});
afterEach(() => vi.unstubAllGlobals());

it("lists the clients still held, and deletes one only after asking", async () => {
  render(<KeptClients token="t" />);
  expect(await screen.findByText("Bakery")).toBeInTheDocument();
  expect(screen.getByText("bakery.test")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Delete Bakery" }));
  expect(deleted).toEqual([]);
  fireEvent.click(screen.getByRole("button", { name: "Yes, delete Bakery" }));
  await waitFor(() => expect(screen.queryByText("Bakery")).toBeNull());
  expect(deleted).toEqual(["/api/clients/c1"]);
});

it("shows nothing when none are held", async () => {
  kept = [];
  const { container } = render(<KeptClients token="t" />);
  await waitFor(() => expect(fetch).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});

it("says when it couldn't look", async () => {
  status = 500;
  render(<KeptClients token="t" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load your clients");
});
