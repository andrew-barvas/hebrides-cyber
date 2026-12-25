import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import PaymentNotice from "./PaymentNotice";

const billing = (over = {}) => ({ open: vi.fn(), loading: false, error: null, ...over });

describe("PaymentNotice", () => {
  it("says nothing when the plan is paid", () => {
    const { container } = render(<PaymentNotice planStatus="active" graceUntil={null} billing={billing()} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("gives the day the plan pauses, and opens billing", async () => {
    const b = billing();
    render(<PaymentNotice planStatus="active" graceUntil="2027-01-01T10:00:00Z" billing={b} />);
    expect(screen.getByText(/carry on until 1 January 2027/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Update billing" }));
    expect(b.open).toHaveBeenCalled();
  });

  it("says it has paused once the time is up", () => {
    render(<PaymentNotice planStatus="past_due" graceUntil={null} billing={billing({ error: "No billing account" })} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Scheduled scans and paid features are paused");
    expect(screen.getByText("No billing account")).toBeInTheDocument();
  });
});
