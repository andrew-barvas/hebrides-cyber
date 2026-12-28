import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import ScopePicker from "./ScopePicker";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));
beforeEach(() => {
  apiFetch.mockReset().mockResolvedValue({ choices: [{ host: "a.test", name: "Shop" }, { host: "b.test", name: null }, { host: "in.test", name: null }] });
});
const show = (onAdd = vi.fn(async () => true)) => {
  render(<ScopePicker engagementId="e1" token="t" listed={["in.test"]} busy={false} onAdd={onAdd} />);
  return onAdd;
};

it("adds the ticked sites, and leaves out those already listed", async () => {
  const onAdd = show();
  fireEvent.click(await screen.findByLabelText(/a\.test/));
  expect(screen.queryByLabelText(/in\.test/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Add 1 selected" }));
  expect(onAdd).toHaveBeenCalledExactlyOnceWith(["a.test"]);
});

it("says when no site is confirmed", async () => {
  apiFetch.mockResolvedValue({ choices: [] });
  show();
  expect(await screen.findByText(/hasn't proved it owns any other site/)).toBeInTheDocument();
});

it("says when the list can't be read, rather than showing none", async () => {
  apiFetch.mockRejectedValue(new Error("down"));
  show();
  expect(await screen.findByText(/Couldn't load the confirmed sites/)).toBeInTheDocument();
});
