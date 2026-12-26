import { describe, it, expect, vi, beforeEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const m = vi.hoisted(() => ({
  view: vi.fn(),
  targets: vi.fn(),
  drift: vi.fn(),
  lookalikes: vi.fn(),
  breaches: vi.fn(),
  threats: vi.fn(),
}));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./estatePriority", async (o) => ({ ...(await o<typeof import("./estatePriority")>()), loadTargetContexts: m.targets }));
vi.mock("./estateDrift", async (o) => ({ ...(await o<typeof import("./estateDrift")>()), loadEstateDrift: m.drift }));
vi.mock("./lookoutLookalikes", async (o) => ({ ...(await o<typeof import("./lookoutLookalikes")>()), loadReportLookalikes: m.lookalikes }));
vi.mock("./lookoutBreaches", async (o) => ({ ...(await o<typeof import("./lookoutBreaches")>()), loadReportBreaches: m.breaches }));
vi.mock("./threatWatch/fixReport", () => ({ loadFixReport: m.threats }));

import { loadDraftInputs } from "./lookoutReports";

const db = {} as SupabaseClient;

describe("loadDraftInputs", () => {
  beforeEach(() => {
    m.view.mockReset().mockResolvedValue({ ok: true, data: { rows: [], detailByHost: new Map() } });
    m.targets.mockReset().mockResolvedValue({ contexts: new Map() });
    m.drift.mockReset().mockResolvedValue({ ok: true, available: true, drift: { opened: { total: 1 }, fixed: { total: 2 }, openNow: { total: 3 }, newHosts: [] } });
    m.lookalikes.mockReset().mockResolvedValue({ available: true, newInPeriod: [{ domain: "exmple.com" }], totalKnown: 1 });
    m.breaches.mockReset().mockResolvedValue({ available: false, sites: [] });
    m.threats.mockReset().mockResolvedValue(null);
  });

  it("joins the drift and lookalike sentences into the draft summary for the period", async () => {
    const out = await loadDraftInputs(db, "c1", 30);
    expect(out.items).toEqual([]);
    expect(out.summary).toContain("1 new issue appeared and 2 were fixed; 3 remain open.");
    expect(out.summary).toContain("exmple.com");
    const [, , start, end] = m.lookalikes.mock.calls[0];
    expect((Date.parse(end) - Date.parse(start)) / 86_400_000).toBe(30);
  });

  it("makes no draft when the findings can't be read: an empty one says nothing needs fixing", async () => {
    m.view.mockResolvedValue({ ok: false, error: "timeout" });
    await expect(loadDraftInputs(db, "c1", 7)).rejects.toThrow(/findings: timeout/);
  });

  it("still drafts when the drift can't be read", async () => {
    m.drift.mockResolvedValue({ ok: false });
    m.lookalikes.mockResolvedValue({ available: true, newInPeriod: [], totalKnown: 0 });
    expect(await loadDraftInputs(db, "c1", 7)).toEqual({ items: [], summary: "", threats: null });
  });

  const threat = (n: number) => ({ ok: true, threats: [{ name: "Leaky Box", severity: "critical", cves: [], dates: {}, assets: Array.from({ length: n }, (_, i) => ({ exposureId: `x${i}`, label: "a.test", verdict: "exposed", timeline: { state: "open", openedAt: new Date().toISOString(), verifiedAt: null } })) }] });

  it("offers open threats after the findings, for the same dates as the report", async () => {
    m.view.mockResolvedValue({ ok: true, data: { rows: [], detailByHost: new Map() } });
    m.threats.mockResolvedValue(threat(22));
    const out = await loadDraftInputs(db, "c1", 30);
    expect(out.items).toHaveLength(20);
    expect(out.items[0]).toMatchObject({ check_id: "threat:x0", included: false, priority: 1 });
    expect(out.threats).toEqual({ ok: true, open: 22, offered: 20 });
    expect(out.summary).toContain("22 are still open");
    const [, , start, end] = m.lookalikes.mock.calls[0];
    expect(m.threats).toHaveBeenCalledWith(db, "c1", expect.objectContaining({ period: { start, end } }));
  });

  it("tells the analyst when Threat Watch couldn't be read, without writing it in the customer's summary", async () => {
    m.threats.mockResolvedValue({ ok: false });
    const out = await loadDraftInputs(db, "c1", 30);
    expect(out.threats).toEqual({ ok: false });
    expect(out.summary).not.toMatch(/threat/i);
  });
});
