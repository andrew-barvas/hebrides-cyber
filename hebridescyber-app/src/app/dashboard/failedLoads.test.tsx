// What a customer sees when a dashboard page's own read fails: never the words
// for an account with nothing in it, and never "all fixed".
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const db = vi.hoisted(() => ({ current: null as unknown as MemoryDb }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { from: (table: string) => db.current.client.from(table) } }));
vi.mock("next/navigation", () => ({ useParams: () => ({ id: "s2" }), useSearchParams: () => null }));
vi.mock("@/components/app-shell/AppShell", () => ({ useAppSession: () => ({ plan: "pro", planStatus: "active", graceUntil: null, slackWebhookUrl: "", teamsWebhookUrl: "", userId: "me" }) }));
vi.mock("@/lib/useSessionToken", () => ({ useSessionToken: () => null }));

import DiffView from "@/components/DiffView";
import { memoryDb } from "@/lib/threatWatch/testDb";
import DashboardPage from "./page";
import ScanDiffPage from "./scans/[id]/diff/page";
import ScoreHistoryPage from "./scans/history/page";

const SITE = "https://shop.example/";
const results = { target_url: SITE, findings: [{ checkId: "tls.old", severity: "high", title: "Old certificate", detail: "d" }] };
const scan = (id: string, at: string) => ({ id, owner: "me", target_url: SITE, status: "completed", created_at: at, scan_results: [{ score: 70, created_at: at, results }] });

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  db.current = memoryDb({
    monitored_targets: [{ id: "m1", owner: "me", target_url: SITE, created_at: "2026-12-01" }],
    scans: [scan("s1", "2026-12-01T03:00:00Z"), scan("s2", "2026-12-02T03:00:00Z")],
    scan_results: [
      { id: "r1", scan_id: "s1", created_at: "2026-12-01T03:00:00Z", results },
      { id: "r2", scan_id: "s2", created_at: "2026-12-02T03:00:00Z", results: { ...results, findings: [] } },
    ],
  });
});

describe("Overview", () => {
  it("doesn't invite a customer to run their first scan, and can be tried again", async () => {
    db.current.fail({ table: "scans", op: "select", message: "timeout", once: true });
    render(<DashboardPage />);
    expect(await screen.findByText("We couldn't load your latest scan")).toBeInTheDocument();
    expect(screen.queryByText("No completed scans yet")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect((await screen.findAllByText("Security score")).length).toBeGreaterThan(0);
  });
});

describe("Trends", () => {
  it("doesn't say there are no monitored sites", async () => {
    db.current.fail({ table: "monitored_targets", op: "select", message: "timeout" });
    render(<ScoreHistoryPage />);
    expect(await screen.findByText("We couldn't load your sites")).toBeInTheDocument();
    expect(screen.queryByText("No monitored sites yet")).toBeNull();
  });

  it("doesn't draw an empty history", async () => {
    db.current.fail({ table: "scans", op: "select", message: "timeout" });
    render(<ScoreHistoryPage />);
    expect(await screen.findByText("We couldn't load this site's history")).toBeInTheDocument();
  });
});

describe("Compare scans", () => {
  it("doesn't call the scan deleted, or load for ever", async () => {
    db.current.fail({ table: "scan_results", op: "select", message: "timeout" });
    render(<ScanDiffPage />);
    expect(await screen.findByText("We couldn't load these scans")).toBeInTheDocument();
  });

  it("doesn't show every finding as fixed when the later scan can't be read", async () => {
    const scans = [{ id: "s2", createdAt: "2026-12-02T03:00:00Z", score: 70 }, { id: "s1", createdAt: "2026-12-01T03:00:00Z", score: 70 }];
    const { unmount } = render(<DiffView scans={scans} initialScanId="s2" />);
    expect(await screen.findByText("Fixed (1)")).toBeInTheDocument();
    unmount();

    db.current.tables.scan_results = db.current.tables.scan_results.slice(0, 1);
    render(<DiffView scans={scans} initialScanId="s2" />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/nothing to compare/);
    expect(screen.queryByText(/^Fixed/)).toBeNull();
  });
});
