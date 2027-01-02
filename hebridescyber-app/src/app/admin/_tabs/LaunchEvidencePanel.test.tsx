// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const apiFetch = vi.hoisted(() => vi.fn());
vi.mock("../_shared", () => ({ apiFetch }));
import LaunchEvidencePanel from "./LaunchEvidencePanel";

it("reads only when pressed, then says what is left to do", async () => {
  apiFetch.mockResolvedValue({ checks: [{ id: "scanned", label: "A proved site is scanned within a day", status: "todo", detail: "Not seen yet." }] });
  render(<LaunchEvidencePanel token="t" />);
  expect(apiFetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Check what has happened" }));
  expect(await screen.findByText("To do")).toBeInTheDocument();
  expect(screen.getByText("Not seen yet.")).toBeInTheDocument();
  expect(apiFetch).toHaveBeenCalledWith("/api/admin/launch-evidence", "t");
});

it("says when the check itself failed", async () => {
  apiFetch.mockRejectedValue(new Error("offline"));
  render(<LaunchEvidencePanel token="t" />);
  fireEvent.click(screen.getByRole("button", { name: "Check what has happened" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});
