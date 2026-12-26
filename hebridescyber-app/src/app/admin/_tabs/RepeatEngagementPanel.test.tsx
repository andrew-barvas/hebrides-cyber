import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => vi.fn());
vi.mock("../_shared", async (original) => ({ ...(await original<object>()), apiFetch: api }));
import RepeatEngagementPanel from "./RepeatEngagementPanel";

const onBooked = vi.fn();
const show = (state: "closed" | "in_window" = "closed") => render(<RepeatEngagementPanel token="t" engagement={{ id: "old", owner: "o", state, scan_profile: "safe" }} onBooked={onBooked} />);
const book = async () => {
  await userEvent.type(screen.getByLabelText("New reference"), "ENG-2");
  await userEvent.click(screen.getByRole("button", { name: "Book the repeat" }));
};
beforeEach(() => {
  api.mockReset();
  onBooked.mockReset();
});

describe("booking a repeat", () => {
  it("is offered only once testing has finished", () => {
    show("in_window");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("books it from this one, and says what still needs adding", async () => {
    api.mockResolvedValue({ engagement: { id: "new" }, notAdded: ["gone.example"], contactsCopied: true });
    show();
    expect(screen.getByText(/has to be signed and authorised again/)).toBeInTheDocument();
    await book();
    expect(JSON.parse(api.mock.calls[0][2].body)).toEqual({ owner: "o", reference: "ENG-2", scanProfile: "safe", previousEngagementId: "old" });
    expect(onBooked).toHaveBeenCalledWith("new", "Repeat booked. Not added, because we couldn't confirm the customer still owns them: gone.example.", false);
  });

  it("says when the systems or contacts couldn't be copied, or nothing was booked", async () => {
    api.mockResolvedValueOnce({ engagement: { id: "new" }, notAdded: null, contactsCopied: false });
    show();
    await book();
    expect(onBooked).toHaveBeenCalledWith("new", "Repeat booked. The systems couldn't all be copied, so check the list below and add the rest by hand. The contacts couldn't be copied, so add them by hand.", false);
    api.mockRejectedValueOnce(new Error("Reference already used"));
    await book();
    expect(await screen.findByText("Reference already used")).toBeInTheDocument();
    expect(onBooked).toHaveBeenCalledTimes(1);
  });
});
