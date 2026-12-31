import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ThreatCandidate } from "@/lib/engagementThreats";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", () => ({ apiFetch }));
import ThreatLeads from "./ThreatLeads";

const lead = (over: Partial<ThreatCandidate> = {}): ThreatCandidate => ({ exposureId: "x1", host: "a.example", asset: "a.example", threat: { name: "Widget flaw", slug: "widget-flaw", severity: "high", exploited: true, cves: ["CVE-2026-1111"] }, verdict: "exposed", verdictLabel: "Exposed", statusLabel: "Open", seen: "We saw Widget 1.2.", lastCheckedAt: "2026-12-05T10:00:00Z", fix: "Update it", listed: false, ...over });
const show = (onAdd = vi.fn(async () => true)) => (render(<ThreatLeads engagementId="e1" token="t" disabled={false} onAdd={onAdd} />), onAdd);

beforeEach(() => apiFetch.mockReset());

describe("ThreatLeads", () => {
  it("adds a lead as a draft that says it isn't confirmed, once", async () => {
    apiFetch.mockResolvedValue({ leads: [lead()] });
    const onAdd = show();
    fireEvent.click(await screen.findByRole("button", { name: "Add Widget flaw on a.example as a draft" }));
    await waitFor(() => expect(screen.getByText("Already in the findings")).toBeInTheDocument());
    expect(onAdd).toHaveBeenCalledExactlyOnceWith({ host: "a.example", title: "Widget flaw", severity: "high", cves: ["CVE-2026-1111"], evidence: "From Threat Watch, 2026-12-05, not yet confirmed by testing. We saw Widget 1.2.", remediation: "Update it" });
  });
  it("can be tried again when adding fails", async () => {
    apiFetch.mockResolvedValue({ leads: [lead()] });
    show(vi.fn(async () => false));
    const add = await screen.findByRole("button", { name: /as a draft/ });
    fireEvent.click(add);
    await waitFor(() => expect(add).toBeInTheDocument());
    expect(screen.queryByText("Already in the findings")).toBeNull();
  });
  it("tells an empty list from one that couldn't be read", async () => {
    apiFetch.mockResolvedValueOnce({ leads: [] });
    show();
    expect(await screen.findByText(/That isn't proof/)).toBeInTheDocument();
    apiFetch.mockRejectedValueOnce(new Error("down"));
    show();
    expect(await screen.findByText(/Couldn't load what Threat Watch knows: down/)).toBeInTheDocument();
  });
});
