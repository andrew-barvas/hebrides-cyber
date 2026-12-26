import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ScanFrequencyConfig } from "./ScanFrequencyConfig";

vi.mock("@/lib/auth", () => ({ getSession: vi.fn().mockResolvedValue({ access_token: "tok" }) }));
const fetchMock = vi.fn();
const onChange = vi.fn();
const show = (everyDays: number | null) => render(<ScanFrequencyConfig targetUrl="https://shop.test" everyDays={everyDays} onChange={onChange} />);

beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue({ ok: true });
  onChange.mockReset().mockResolvedValue(undefined);
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

it("shows the choice, and saves a new one or none", async () => {
  show(7);
  const select = screen.getByLabelText("Scanned: https://shop.test");
  expect(select).toHaveDisplayValue("Every week");
  fireEvent.change(select, { target: { value: "3" } });
  await waitFor(() => expect(onChange).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(select).toHaveAttribute("aria-busy", "false"));
  fireEvent.change(select, { target: { value: "" } });
  await waitFor(() => expect(onChange).toHaveBeenCalledTimes(2));
  expect(fetchMock.mock.calls.map((c) => JSON.parse(c[1].body).everyDays)).toEqual([3, null]);
});

it("says so when it couldn't save", async () => {
  fetchMock.mockResolvedValue({ ok: false });
  show(null);
  fireEvent.change(screen.getByLabelText(/^Scanned/), { target: { value: "7" } });
  expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save");
  expect(onChange).not.toHaveBeenCalled();
});
