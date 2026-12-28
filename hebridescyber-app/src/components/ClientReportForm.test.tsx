import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import ClientReportForm from "./ClientReportForm";

const REPORT = { frequency: "weekly" as const, recipients: ["ann@bakery.test"], lastSent: null, nextDue: null };
function setup(report: typeof REPORT | null, answer: string | null = null) {
  const call = vi.fn(async () => answer);
  const close = vi.fn();
  render(<ClientReportForm client={{ id: "c1", name: "Bakery", report }} call={call} close={close} />);
  return { call, close };
}
const people = () => screen.getByLabelText("Who gets it");

describe("ClientReportForm", () => {
  it("starts one, monthly unless told otherwise, however the addresses are separated", async () => {
    const { call, close } = setup(null);
    expect(screen.getByText(/first report goes out within a few hours/)).toBeInTheDocument();
    fireEvent.change(people(), { target: { value: "ann@bakery.test, bob@bakery.test\n\ncat@bakery.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Start sending" }));
    await waitFor(() => expect(close).toHaveBeenCalled());
    expect(call).toHaveBeenCalledWith("PUT", "/c1/report", { frequency: "monthly", recipients: ["ann@bakery.test", "bob@bakery.test", "cat@bakery.test"] });
  });

  it("changes one from what it is now", async () => {
    const { call } = setup(REPORT);
    expect(people()).toHaveValue("ann@bakery.test");
    expect(screen.getByRole("radio", { name: "Every week" })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: "Every month" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(call).toHaveBeenCalledWith("PUT", "/c1/report", { frequency: "monthly", recipients: ["ann@bakery.test"] }));
  });

  it("stops one", async () => {
    const { call, close } = setup(REPORT);
    fireEvent.click(screen.getByRole("button", { name: "Stop sending" }));
    await waitFor(() => expect(close).toHaveBeenCalled());
    expect(call).toHaveBeenCalledWith("DELETE", "/c1/report", undefined);
  });

  it("keeps what was typed when it couldn't be saved, and says why", async () => {
    const { close } = setup(null, "Invalid email");
    fireEvent.change(people(), { target: { value: "ann" } });
    fireEvent.click(screen.getByRole("button", { name: "Start sending" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email");
    expect(people()).toHaveValue("ann");
    expect(close).not.toHaveBeenCalled();
  });
});
