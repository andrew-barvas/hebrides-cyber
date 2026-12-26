import { describe, expect, it } from "vitest";
import { timelineCsv } from "./engagementTimeline";
import type { ActivityEntry } from "./engagementProgress";

const entry = (over: Partial<ActivityEntry> = {}): ActivityEntry => ({
  id: "a1", host: "shop.example", area: "ATHN", kind: "manual", description: "Checked sign-in, twice", source_ip: "192.0.2.10",
  started_at: "2026-12-02T09:00:00+00:00", ended_at: null, shared_at: "2026-12-05T00:00:00Z", response: null, noticed_at: null, response_note: "", responded_at: null, ...over,
});

describe("timelineCsv", () => {
  it("gives each entry its UTC times, source, system and the customer's answer", () => {
    const [header, first, second] = timelineCsv([entry(), entry({ kind: "automated", area: null, source_ip: null, ended_at: "2026-12-02T10:30:00Z", response: "alerted", noticed_at: "2026-12-02T09:20:00Z", response_note: "SIEM" })]).split("\r\n");
    expect(header.startsWith("\ufeffstarted_utc,")).toBe(true);
    expect(header.split(",")).toHaveLength(10);
    expect(first).toMatch(/^2026-12-02 09:00:00,not recorded,shop\.example,192\.0\.2\.10,manual,.+,"Checked sign-in, twice",,,$/);
    expect(second).toBe('2026-12-02 09:00:00,2026-12-02 10:30:00,shop.example,not recorded,automated,,"Checked sign-in, twice",Raised an alert,2026-12-02 09:20:00,SIEM');
  });

  it("never lets a cell run as a spreadsheet formula", () => {
    expect(timelineCsv([entry({ response_note: "=1+1", description: "-x" })])).toContain(",'-x,,,'=1+1");
  });
});
