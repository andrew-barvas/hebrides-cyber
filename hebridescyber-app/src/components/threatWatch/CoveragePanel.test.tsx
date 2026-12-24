import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { CoveragePanel } from "./CoveragePanel";

const fetchMock = vi.fn();
let reply: { status: number; body: unknown };
beforeEach(() => {
  fetchMock.mockReset().mockImplementation(async () => ({ ok: reply.status < 400, status: reply.status, json: async () => reply.body }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

const gap = (kind: string, total: number | null, items: unknown[] = []) => ({ kind, total, items });

describe("CoveragePanel", () => {
  it("lists each gap with what to do about it, and leaves out what has none", async () => {
    reply = { status: 200, body: { complete: true, gaps: [gap("sites", 6, [{ label: "old.example", lastSeenAt: "2026-11-01T00:00:00Z" }, { label: "never.example", lastSeenAt: null }]), gap("devices", 1, [{ label: "Laptop", lastSeenAt: null }]), gap("kit", 0), gap("errors", 2, [{ label: "broken.example", lastSeenAt: null }])] } };
    render(<CoveragePanel token="tok" />);
    expect(await screen.findByText("6 websites with no scan in 14 days")).toBeInTheDocument();
    expect(screen.getByText("And 4 more.")).toBeInTheDocument();
    expect(screen.getByText("1 device not heard from in 7 days")).toBeInTheDocument();
    expect(screen.queryByText(/office kit with no version/)).toBeNull();
    expect(screen.getByRole("link", { name: "See which", hidden: true })).toHaveAttribute("href", "/dashboard/threats/exposures?verdict=error&sort=asset");
  });

  it("says no gaps only when every list was read", async () => {
    reply = { status: 200, body: { complete: true, gaps: ["sites", "devices", "kit", "errors"].map((k) => gap(k, 0)) } };
    const { unmount } = render(<CoveragePanel token="tok" />);
    expect(await screen.findByText(/No gaps in the sites, devices and office kit on your account/)).toBeInTheDocument();
    unmount();
    reply = { status: 200, body: { complete: false, gaps: [gap("sites", 0), gap("devices", null), gap("kit", 0), gap("errors", 0)] } };
    render(<CoveragePanel token="tok" account="o1" />);
    expect(await screen.findByText("We couldn't check when your devices last reported.")).toBeInTheDocument();
    expect(screen.queryByText(/No gaps/)).toBeNull();
    expect(String(fetchMock.mock.calls.at(-1)![0])).toBe("/api/threats/coverage?account=o1");
  });

  it("says when it couldn't check, and stays out of the way on Basic", async () => {
    reply = { status: 500, body: {} };
    const { unmount } = render(<CoveragePanel token="tok" />);
    expect(await screen.findByText(/We couldn't check for gaps just now/)).toBeInTheDocument();
    unmount();
    reply = { status: 403, body: { code: "plan_required" } };
    const { container } = render(<CoveragePanel token="tok" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
