import { describe, expect, it } from "vitest";
import { resolveToolConfig } from "../scanProfiles";
import { RECHECK_TIMEOUT_HOURS, alertDecision, isRecheckOverdue, needsRecheck, recheckScanConfig } from "./plan";

const NOW = new Date("2026-12-14T12:00:00Z");

describe("recheckScanConfig", () => {
  it("is the non-intrusive exposure profile narrowed to the port and service-version checks", () => {
    const config = recheckScanConfig();
    expect(config.profile).toBe("exposure");
    const tools = Object.entries(resolveToolConfig(config.profile, config.toolOverrides))
      .filter(([, on]) => on)
      .map(([name]) => name)
      .sort();
    expect(tools).toEqual(["networkExposure", "nmap"]);
  });
});

describe("needsRecheck", () => {
  const match = { scannedAt: "2026-12-14T03:00:00Z" };

  it("queues a first match that has not been alerted or rechecked", () => {
    expect(needsRecheck(null, match)).toBe(true);
    expect(needsRecheck({ recheck_status: null, notified_at: null, rechecked_at: null }, match)).toBe(true);
  });

  it("never re-queues a match already being rechecked, confirmed or unverified", () => {
    for (const s of ["queued", "confirmed", "unverified"] as const) {
      expect(needsRecheck({ recheck_status: s, notified_at: null, rechecked_at: "2026-12-14T04:00:00Z" }, match)).toBe(false);
    }
  });

  it("leaves a row alerted before rechecks existed alone", () => {
    expect(needsRecheck({ recheck_status: null, notified_at: "2026-12-13T00:00:00Z", rechecked_at: null }, match)).toBe(false);
  });

  it("re-queues a cleared host only when a newer scan shows it affected again", () => {
    const cleared = { recheck_status: "cleared" as const, notified_at: null, rechecked_at: "2026-12-14T04:00:00Z" };
    expect(needsRecheck(cleared, { scannedAt: "2026-12-14T04:00:00Z" })).toBe(false);
    expect(needsRecheck(cleared, { scannedAt: "2026-12-14T09:00:00Z" })).toBe(true);
  });
});

describe("isRecheckOverdue", () => {
  it(`gives a queued recheck ${RECHECK_TIMEOUT_HOURS} hours before alerting on the last scan instead`, () => {
    const at = (h: number) => new Date(NOW.getTime() - h * 3600_000).toISOString();
    expect(isRecheckOverdue({ requested_at: at(RECHECK_TIMEOUT_HOURS - 1) }, NOW)).toBe(false);
    expect(isRecheckOverdue({ requested_at: at(RECHECK_TIMEOUT_HOURS) }, NOW)).toBe(true);
    expect(isRecheckOverdue({ requested_at: "not a date" }, NOW)).toBe(true);
  });
});

describe("alertDecision", () => {
  const row = (host: string, recheck_status: "queued" | "confirmed" | "cleared" | "unverified" | null) => ({ target_host: host, recheck_status });

  it("waits while any of the account's hosts for this CVE is still being rechecked", () => {
    expect(alertDecision([row("a.test", "confirmed"), row("b.test", "queued")])).toEqual({ send: false, reason: "waiting" });
  });

  it("sends once, naming every host still affected or that could not be rechecked", () => {
    expect(alertDecision([row("a.test", "confirmed"), row("b.test", "cleared"), row("c.test", "unverified")])).toEqual({ send: true, hosts: ["a.test", "c.test"] });
  });

  it("sends nothing when every host was fixed by the time of the recheck", () => {
    expect(alertDecision([row("a.test", "cleared"), row("b.test", "cleared")])).toEqual({ send: false, reason: "all_cleared" });
  });

  it("ignores rows outside the recheck flow", () => {
    expect(alertDecision([row("a.test", null)])).toEqual({ send: false, reason: "nothing_rechecked" });
    expect(alertDecision([])).toEqual({ send: false, reason: "nothing_rechecked" });
  });
});
