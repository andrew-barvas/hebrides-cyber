import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { dayAfter, type CustomerQuote } from "@/lib/engagementQuoteRules";
import QuoteCard from "./QuoteCard";

const { downloadFile } = vi.hoisted(() => ({ downloadFile: vi.fn() }));
vi.mock("@/lib/downloadFile", () => ({ downloadFile }));
const send = vi.fn();
const quote: CustomerQuote = { id: "q1", request_id: "r1", status: "sent", reference: "ENG-7", systems: ["a.example", "b.example"], includes: "Testing and a report", days: 3, price_pence: 400_000, vat: "extra", valid_until: dayAfter(5), sent_at: "2027-01-01T00:00:00Z", answered_at: null, accepted_name: null, decline_reason: "" };
const show = (over: Partial<CustomerQuote> = {}, open = true) => render(<QuoteCard quote={{ ...quote, ...over }} open={open} busy={false} accessToken="t" send={send} />);

beforeEach(() => {
  send.mockReset().mockResolvedValue(true);
  downloadFile.mockReset().mockResolvedValue(true);
});

it("says what accepting does before it can be done, and takes a name", () => {
  show();
  expect(screen.getByText("£4,000 plus VAT (£4,800 in all, at 20%)")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Accept this quote" }));
  expect(send).not.toHaveBeenCalled();
  expect(screen.getByText(/doesn't give us permission to test/)).toBeInTheDocument();
  const accept = screen.getByRole("button", { name: "Accept and book the test" });
  expect(accept).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Your full name"), { target: { value: "Sam Owner" } });
  fireEvent.click(accept);
  expect(send).toHaveBeenCalledExactlyOnceWith({ action: "accept_quote", quoteId: "q1", name: "Sam Owner" });
  fireEvent.click(screen.getByRole("button", { name: "Not yet" }));
  expect(screen.queryByLabelText("Your full name")).not.toBeInTheDocument();
});

it("can be turned down, with or without a reason", () => {
  show();
  fireEvent.click(screen.getByRole("button", { name: "Turn it down" }));
  fireEvent.click(screen.getByRole("button", { name: "Go back" }));
  fireEvent.click(screen.getByRole("button", { name: "Turn it down" }));
  fireEvent.change(screen.getByLabelText(/What would need to change/), { target: { value: "Fewer days" } });
  fireEvent.click(screen.getByRole("button", { name: "Turn down this quote" }));
  expect(send).toHaveBeenCalledExactlyOnceWith({ action: "decline_quote", quoteId: "q1", reason: "Fewer days" });
});

it.each([
  ["it ran out", { valid_until: dayAfter(-1) }, true, /ran out on/],
  ["it was accepted", { status: "accepted" as const, accepted_name: "Sam", answered_at: "2027-01-02T00:00:00Z" }, false, /Accepted by Sam on 2027-01-02/],
  ["it was turned down", { status: "declined" as const, answered_at: "2027-01-02T00:00:00Z" }, true, /You turned this down on 2027-01-02.*send you another/],
  ["the request is closed", {}, false, /Testing and a report/],
])("can't be accepted once %s", (_why, over, open, text) => {
  show(over, open);
  expect(screen.getByText(text)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Accept this quote" })).not.toBeInTheDocument();
});

it("downloads the PDF, and says when it can't", async () => {
  show();
  fireEvent.click(screen.getByRole("button", { name: "Download as PDF" }));
  await waitFor(() => expect(downloadFile).toHaveBeenCalledWith("/api/engagement-requests?pdf=q1", "t", "security-testing-quote.pdf"));
  downloadFile.mockResolvedValue(false);
  fireEvent.click(screen.getByRole("button", { name: "Download as PDF" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be made");
});
