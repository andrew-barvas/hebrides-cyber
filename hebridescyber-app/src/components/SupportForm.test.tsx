import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import SupportForm from "./SupportForm";

afterEach(() => {
  vi.unstubAllGlobals();
});

const box = () => screen.getByLabelText("What do you need help with?");
function send(answer: { ok: boolean; body: unknown }) {
  const fetchMock = vi.fn(async () => ({ ok: answer.ok, json: async () => answer.body }));
  vi.stubGlobal("fetch", fetchMock);
  render(<SupportForm token="t" email="sam@example.com" />);
  fireEvent.change(box(), { target: { value: "My scan stopped" } });
  fireEvent.click(screen.getByRole("button", { name: "Send message" }));
  return fetchMock;
}

it("shows the reference, when we'll reply and where to", async () => {
  const fetchMock = send({ ok: true, body: { ok: true, reference: "HC-1A2B3C4D" } });
  expect(await screen.findByText("HC-1A2B3C4D")).toBeInTheDocument();
  expect(screen.getByText(/within one working day, to sam@example.com/)).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith("/api/account/support", expect.objectContaining({ body: JSON.stringify({ message: "My scan stopped", url: "" }) }));
});

it("keeps what was written when it couldn't be sent", async () => {
  send({ ok: false, body: { error: "Please try again." } });
  expect(await screen.findByText("Please try again.")).toBeInTheDocument();
  expect(box()).toHaveValue("My scan stopped");
});
