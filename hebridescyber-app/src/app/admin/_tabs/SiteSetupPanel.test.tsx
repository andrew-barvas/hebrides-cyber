import { expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const apiFetch = vi.hoisted(() => vi.fn());
vi.mock("../_shared", () => ({ apiFetch }));
import SiteSetupPanel from "./SiteSetupPanel";

it("checks only when pressed, and says what is left or what went wrong", async () => {
  apiFetch.mockResolvedValueOnce({ checks: [{ id: "email", label: "Emails can be sent", status: "todo", detail: "Set RESEND_API_KEY." }] }).mockRejectedValueOnce(new Error("offline"));
  render(<SiteSetupPanel token="t" />);
  expect(apiFetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Check the site" }));
  expect(await screen.findByText("Set RESEND_API_KEY.")).toBeInTheDocument();
  expect(apiFetch).toHaveBeenCalledWith("/api/admin/site-setup", "t");
  fireEvent.click(screen.getByRole("button", { name: "Check the site" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});
