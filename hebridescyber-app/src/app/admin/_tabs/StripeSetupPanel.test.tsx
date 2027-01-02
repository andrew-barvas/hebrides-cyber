// @vitest-environment jsdom
import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const apiFetch = vi.hoisted(() => vi.fn());
vi.mock("../_shared", () => ({ apiFetch }));
import StripeSetupPanel from "./StripeSetupPanel";

beforeEach(() => void apiFetch.mockReset());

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

it("offers to set up what is missing, asks first, then shows the settings to save", async () => {
  apiFetch.mockResolvedValueOnce({ checks: [{ id: "plan_x", label: "Lookout price", status: "todo", detail: "Not on sale." }] });
  render(<StripeSetupPanel token="t" />);
  expect(screen.queryByRole("button", { name: "Set up what's missing" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Check Stripe" }));
  fireEvent.click(await screen.findByRole("button", { name: "Set up what's missing" }));
  expect(apiFetch).toHaveBeenCalledTimes(1);
  apiFetch.mockResolvedValueOnce({ checks: [], made: ["Lookout Essentials, annual: £1,490"], settings: { STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL: "price_9" }, problems: ["The portal was refused"] });
  fireEvent.click(screen.getByRole("button", { name: "Yes, set it up" }));
  expect(await screen.findByText("Lookout Essentials, annual: £1,490")).toBeInTheDocument();
  expect(screen.getByText(/STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL=price_9/)).toBeInTheDocument();
  expect(screen.getByText("The portal was refused")).toBeInTheDocument();
  expect(apiFetch).toHaveBeenLastCalledWith("/api/admin/stripe-setup", "t", { method: "POST", body: JSON.stringify({ confirm: true }) });
});
