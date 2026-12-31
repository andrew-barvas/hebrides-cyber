// @vitest-environment jsdom
import { expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const apiFetch = vi.hoisted(() => vi.fn());
vi.mock("../_shared", () => ({ apiFetch }));
import StripeSetupPanel from "./StripeSetupPanel";

it("asks Stripe only when pressed, then says what is left to do", async () => {
  apiFetch.mockResolvedValue({ checks: [{ id: "events", label: "Stripe tells us what we need", status: "todo", detail: "Turn on customer.subscription.updated." }] });
  render(<StripeSetupPanel token="t" />);
  expect(apiFetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Check Stripe" }));
  expect(await screen.findByText("To do")).toBeInTheDocument();
  expect(screen.getByText("Turn on customer.subscription.updated.")).toBeInTheDocument();
  expect(apiFetch).toHaveBeenCalledWith("/api/admin/stripe-setup", "t");
});

it("says when the check itself failed", async () => {
  apiFetch.mockRejectedValue(new Error("offline"));
  render(<StripeSetupPanel token="t" />);
  fireEvent.click(screen.getByRole("button", { name: "Check Stripe" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("offline");
});
