import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ScanWindowConfig, type SavedScanWindow } from "./ScanWindowConfig";

vi.mock("@/lib/auth", () => ({ getSession: vi.fn().mockResolvedValue({ access_token: "tok" }) }));

const fetchMock = vi.fn();
const onChange = vi.fn();
const NONE: SavedScanWindow = { start: null, end: null, tz: "UTC" };
const NIGHT: SavedScanWindow = { start: "22:00:00", end: "06:00:00", tz: "Europe/London" };
const show = (current: SavedScanWindow) => render(<ScanWindowConfig targetUrl="https://shop.test" current={current} onChange={onChange} />);
const sent = () => JSON.parse(fetchMock.mock.calls[0][1].body as string);

beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue({ ok: true, status: 200, json: async () => ({ ok: true }) });
  onChange.mockReset().mockResolvedValue(undefined);
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ScanWindowConfig", () => {
  it("says when scans may run, without the database's seconds", () => {
    show(NIGHT);
    expect(screen.getByRole("button")).toHaveTextContent("22:00 to 06:00, Europe/London");
  });

  it("saves a window with its time zone", async () => {
    show(NONE);
    expect(screen.getByRole("button")).toHaveTextContent("Any time");
    fireEvent.click(screen.getByRole("button"));
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "20:00" } });
    fireEvent.change(screen.getByLabelText("Time zone"), { target: { value: "Europe/London" } });
    fireEvent.click(screen.getByRole("button", { name: "Save window" }));
    await waitFor(() => expect(onChange).toHaveBeenCalled());
    expect(sent()).toEqual({ targetUrl: "https://shop.test", scanWindowStart: "20:00", scanWindowEnd: "06:00", scanWindowTz: "Europe/London" });
  });

  it("explains a window that is too short, and sends nothing", () => {
    show(NONE);
    fireEvent.click(screen.getByRole("button"));
    fireEvent.change(screen.getByLabelText("Until"), { target: { value: "23:00" } });
    fireEvent.click(screen.getByRole("button", { name: "Save window" }));
    expect(screen.getByRole("alert")).toHaveTextContent("at least 4 hours");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("clears a window", async () => {
    show(NIGHT);
    fireEvent.click(screen.getByRole("button"));
    fireEvent.click(screen.getByRole("button", { name: "Allow any time" }));
    await waitFor(() => expect(onChange).toHaveBeenCalled());
    expect(sent()).toMatchObject({ scanWindowStart: null, scanWindowEnd: null });
  });

  it("stays open and says so when it couldn't save", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 500, json: async () => ({ error: "x" }) });
    show(NIGHT);
    fireEvent.click(screen.getByRole("button"));
    fireEvent.click(screen.getByRole("button", { name: "Save window" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save");
    expect(onChange).not.toHaveBeenCalled();
  });
});
