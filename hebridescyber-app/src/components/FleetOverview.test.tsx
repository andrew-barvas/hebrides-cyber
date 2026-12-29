import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import FleetOverview from "./FleetOverview";

const { fromMock, state } = vi.hoisted(() => ({
  fromMock: vi.fn(),
  state: {
    targets: [] as Array<{ id: string; target_url: string }>,
    error: null as { message: string } | null,
    /** What asking for one site's own scans finds. */
    older: [] as Array<{ id: string; target_url: string; created_at: string; scan_results: { score: number | null; results: { findings?: { severity: string }[] } | null }[] }>,
    olderError: null as { message: string } | null,
    scans: [] as Array<{
      id: string;
      target_url: string;
      created_at: string;
      scan_results: { score: number | null; results: { findings?: { severity: string }[] } | null }[];
    }>,
  },
}));

vi.mock("@/lib/supabaseClient", () => ({
  supabase: { from: fromMock },
}));

beforeEach(() => {
  state.targets = [];
  state.error = null;
  state.scans = [];
  state.older = [];
  state.olderError = null;
  fromMock.mockImplementation((table: string) => {
    if (table === "monitored_targets") {
      return { select: () => ({ order: () => Promise.resolve({ data: state.targets, error: null }) }) };
    }
    if (table === "scans") {
      return {
        select: () => ({
          eq: () => ({
            ilike: (_column: string, pattern: string) => ({
              order: () => ({ limit: () => Promise.resolve(state.olderError ? { data: null, error: state.olderError } : { data: state.older.filter((s) => s.target_url.includes(pattern.replace(/%/g, ""))), error: null }) }),
            }),
            order: () => ({
              limit: () => Promise.resolve({ data: state.error ? null : state.scans, error: state.error }),
            }),
          }),
        }),
      };
    }
    throw new Error(`unexpected table in test: ${table}`);
  });
});

describe("FleetOverview", () => {
  it("renders nothing for zero monitored targets", () => {
    const { container } = render(<FleetOverview />);
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing for a single monitored target (Security Overview already covers that case)", async () => {
    state.targets = [{ id: "t1", target_url: "https://example.com" }];
    const { container } = render(<FleetOverview />);

    await waitFor(() => expect(fromMock).toHaveBeenCalledWith("monitored_targets"));
    expect(container).toBeEmptyDOMElement();
  });

  it("shows a row per target, matched to its latest scan by hostname", async () => {
    state.targets = [
      { id: "t1", target_url: "https://example.com" },
      { id: "t2", target_url: "https://other.com/" },
    ];
    state.scans = [
      {
        id: "s1",
        target_url: "https://example.com/",
        created_at: new Date().toISOString(),
        scan_results: [{ score: 92, results: { findings: [{ severity: "low" }, { severity: "info" }] } }],
      },
      {
        id: "s2",
        target_url: "https://other.com",
        created_at: new Date().toISOString(),
        scan_results: [{ score: 40, results: { findings: [{ severity: "critical" }] } }],
      },
    ];

    render(<FleetOverview />);

    expect(await screen.findByText("https://example.com")).toBeInTheDocument();
    expect(screen.getByText("https://other.com/")).toBeInTheDocument();
    expect(screen.getByText("92/100")).toBeInTheDocument();
    expect(screen.getByText("40/100")).toBeInTheDocument();
    // example.com has 1 non-info finding (the "info" one is excluded); other.com has 1.
    expect(screen.getAllByText("1")).toHaveLength(2);
  });

  it("finds the last scan of a site the busier ones have pushed down the list", async () => {
    state.targets = [
      { id: "t1", target_url: "https://busy.com" },
      { id: "t2", target_url: "https://quiet.com" },
    ];
    state.scans = [{ id: "s1", target_url: "https://busy.com", created_at: new Date().toISOString(), scan_results: [{ score: 92, results: { findings: [] } }] }];
    state.older = [
      { id: "s2", target_url: "https://quiet.com/", created_at: "2026-10-01T00:00:00Z", scan_results: [{ score: 55, results: { findings: [] } }] },
      { id: "s3", target_url: "https://notquiet.com/", created_at: "2026-11-01T00:00:00Z", scan_results: [{ score: 11, results: { findings: [] } }] },
    ];
    render(<FleetOverview />);
    expect(await screen.findByText("55/100")).toBeInTheDocument();
    expect(screen.queryByText("11/100")).toBeNull();
  });

  it("doesn't call a site never scanned when that couldn't be read", async () => {
    vi.spyOn(console, "error").mockImplementationOnce(() => {});
    state.targets = [
      { id: "t1", target_url: "https://busy.com" },
      { id: "t2", target_url: "https://quiet.com" },
    ];
    state.olderError = { message: "timeout" };
    render(<FleetOverview />);
    expect(await screen.findByText(/couldn't load your sites' scores/)).toBeInTheDocument();
  });

  it("says it couldn't load, rather than showing every site as never scanned", async () => {
    vi.spyOn(console, "error").mockImplementationOnce(() => {});
    state.targets = [
      { id: "t1", target_url: "https://example.com" },
      { id: "t2", target_url: "https://other.com/" },
    ];
    state.error = { message: "timeout" };
    render(<FleetOverview />);
    expect(await screen.findByText(/couldn't load your sites' scores/)).toBeInTheDocument();
    expect(screen.queryByText("https://example.com")).toBeNull();
  });

  it("sorts worst score first", async () => {
    state.targets = [
      { id: "t1", target_url: "https://good.com" },
      { id: "t2", target_url: "https://bad.com" },
    ];
    state.scans = [
      { id: "s1", target_url: "https://good.com", created_at: new Date().toISOString(), scan_results: [{ score: 95, results: { findings: [] } }] },
      { id: "s2", target_url: "https://bad.com", created_at: new Date().toISOString(), scan_results: [{ score: 20, results: { findings: [] } }] },
    ];

    render(<FleetOverview />);
    await screen.findByText("https://bad.com");

    const rows = screen.getAllByRole("row").slice(1); // drop header row
    expect(rows[0]).toHaveTextContent("bad.com");
    expect(rows[1]).toHaveTextContent("good.com");
  });

  it("shows 'Never scanned' and dashes for a target with no matching scan", async () => {
    state.targets = [
      { id: "t1", target_url: "https://scanned.com" },
      { id: "t2", target_url: "https://unscanned.com" },
    ];
    state.scans = [
      { id: "s1", target_url: "https://scanned.com", created_at: new Date().toISOString(), scan_results: [{ score: 70, results: { findings: [] } }] },
    ];

    render(<FleetOverview />);

    expect(await screen.findByText("Never scanned")).toBeInTheDocument();
  });
});
