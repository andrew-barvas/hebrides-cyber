import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import { isBackAfterTakedown, isDismissedLookalike } from "./lookalikeCases";
import { sendLookalikeDomainAlerts } from "./lookalikeDomainMonitor";
import { lookalikesForPeriod } from "./lookoutLookalikes";

describe("isBackAfterTakedown", () => {
  it("needs a certificate issued after the owner said it was down, reading its time as UTC", () => {
    const down = "2026-12-10T12:00:00.000Z";
    expect(isBackAfterTakedown("2026-12-10T12:00:01", down)).toBe(true);
    expect(isBackAfterTakedown("2026-12-10T11:59:59", down)).toBe(false);
    expect(isBackAfterTakedown(null, down)).toBe(false);
    expect(isBackAfterTakedown("2026-12-11T00:00:00", null)).toBe(false);
  });
});

describe("a domain that comes back", () => {
  const NOW = new Date("2026-12-20T00:00:00.000Z");
  const row = (candidate_domain: string, case_status: string) => ({
    owner: "o1", candidate_domain, target_domain: "example.com", technique: "omission", first_seen_at: "2026-01-01T00:00:00.000Z",
    notified_at: "2026-11-01T00:00:00.000Z", case_status, case_updated_at: "2026-12-10T00:00:00.000Z", reopened_at: null,
  });
  const run = async (latestSeen: string) => {
    const db = fakeDb({
      subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
      users: [{ id: "o1", email: "o@example.test", is_admin: false }],
      lookalike_domain_sweeps: [],
      lookalike_domains: [row("xample.com", "down"), row("eample.com", "unrelated"), row("exmple.com", "reported")],
    });
    await sendLookalikeDomainAlerts(db as unknown as SupabaseClient, "o1", "https://example.com", {
      now: NOW,
      checkCandidate: async (d) => (["xample.com", "eample.com", "exmple.com"].includes(d) ? { status: "exists", firstSeen: "2026-01-01T00:00:00", latestSeen } : { status: "not_found" }),
    });
    return Object.fromEntries(db.tables.lookalike_domains.map((r) => [r.candidate_domain, r]));
  };
  beforeEach(() => {
    sendEmailMock.mockReset();
    sendEmailMock.mockResolvedValue({ ok: true });
  });

  it("goes back on the list and is told about again, and only that one", async () => {
    const rows = await run("2026-12-15T00:00:00");
    expect(rows["xample.com"]).toMatchObject({ case_status: "new", reopened_at: NOW.toISOString(), notified_at: NOW.toISOString() });
    expect(rows["eample.com"].case_status).toBe("unrelated");
    expect(rows["exmple.com"].case_status).toBe("reported");
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    const sent = JSON.stringify(sendEmailMock.mock.calls[0]);
    expect(sent).toContain("back with a new certificate after you marked it taken down");
    expect(sent).not.toContain("eample.com (");
  });

  it("stays closed when the only certificates are older", async () => {
    expect((await run("2026-12-09T00:00:00"))["xample.com"].case_status).toBe("down");
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
});

describe("a Lookout report", () => {
  it("leaves out one the customer said is theirs, or not a concern", () => {
    const row = (d: string, case_status?: string) => ({ candidate_domain: d, target_domain: "example.com", technique: "omission", first_seen_at: "2026-11-02T00:00:00Z", notified_at: "2026-11-02T00:00:00Z", case_status });
    const s = lookalikesForPeriod([row("a.com", "ours"), row("b.com", "unrelated"), row("c.com", "down"), row("d.com")], "2026-11-01", "2026-11-30");
    expect(s.newInPeriod.map((l) => l.domain).sort()).toEqual(["c.com", "d.com"]);
    expect(s.totalKnown).toBe(2);
    expect(isDismissedLookalike(null)).toBe(false);
  });
});
