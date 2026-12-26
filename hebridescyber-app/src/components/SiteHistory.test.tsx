import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import SiteHistory from "./SiteHistory";

const change = (site: string, kind: string, text: string) => ({ site, kind, text, at: "2026-12-20T10:00:00Z" });
const HISTORY = {
  since: "2026-12-01T00:00:00Z",
  truncated: false,
  changes: [change("shop.test", "port", "Port 22 (SSH) now answers"), change("blog.test", "software", "WordPress seen for the first time")],
  gaps: [{ site: "shop.test", at: "2026-12-19T10:00:00Z", kinds: ["port", "dns"] }],
};
const answer = (body: unknown, ok = true) => (fetch as ReturnType<typeof vi.fn>).mockResolvedValue({ ok, json: async () => body });

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("SiteHistory", () => {
  it("lists changes and the scans that couldn't check something, and filters both", async () => {
    answer(HISTORY);
    render(<SiteHistory token="t" />);
    expect(await screen.findByText("Port 22 (SSH) now answers")).toBeInTheDocument();
    expect(screen.getByText(/shop.test: ports, DNS not checked/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Type of change"), { target: { value: "software" } });
    expect(screen.queryByText("Port 22 (SSH) now answers")).not.toBeInTheDocument();
    expect(screen.getByText("WordPress seen for the first time")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Site"), { target: { value: "shop" } });
    expect(screen.getByText("No changes match.")).toBeInTheDocument();
  });

  it("never shows a failed load as no changes", async () => {
    answer({}, false);
    render(<SiteHistory token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the history");
    expect(screen.queryByText(/No changes/)).not.toBeInTheDocument();
  });

  it("shows 50 at a time, says when older scans are left out, and reloads for another window", async () => {
    answer({ ...HISTORY, truncated: true, gaps: [], changes: Array.from({ length: 60 }, (_, i) => change("shop.test", "port", `Port ${i} (x) now answers`)) });
    render(<SiteHistory token="t" />);
    expect(await screen.findByText(/only goes back to 1 Dec 2026/)).toBeInTheDocument();
    expect(screen.getAllByRole("listitem")).toHaveLength(50);
    fireEvent.click(screen.getByText("Show more (10 left)"));
    expect(screen.getAllByRole("listitem")).toHaveLength(60);
    fireEvent.click(screen.getByText("90 days"));
    expect(fetch).toHaveBeenLastCalledWith("/api/estate/history?days=90", expect.anything());
  });
});
