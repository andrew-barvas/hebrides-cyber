import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it, vi } from "vitest";
import { countPhoneUse, loadPhoneUse, phoneShare, phoneSummary, phoneUseHtml, type PhoneWeek } from "./phoneUse";

const week = (over: Partial<PhoneWeek> = {}): PhoneWeek => ({ countedOn: "2027-01-04", people: 12, onPhone: 3, notKnown: 2, phoneAlerts: 1, ...over });

describe("phoneShare", () => {
  it("leaves out people whose device we couldn't tell, and is null when that's everyone", () => {
    expect(phoneShare(week())).toBe(30);
    expect(phoneShare(week({ people: 2, onPhone: 0 }))).toBeNull();
    expect(phoneShare(week({ people: 0, onPhone: 0, notKnown: 0 }))).toBeNull();
  });
});

describe("phoneSummary", () => {
  it("says when it's too early to decide, then what the figures say", () => {
    expect(phoneSummary([week()])).toContain("1 of 13 weeks counted");
    expect(phoneSummary(Array.from({ length: 13 }, () => week()))).toBe("30% or more on a phone in 13 of the last 13 weeks counted. A native app also needs three customers to name something the web app can't do.");
    expect(phoneSummary(Array.from({ length: 13 }, (_, i) => week({ onPhone: i < 2 ? 3 : 1 })))).toContain("in 2 of the last 13 weeks");
    expect(phoneSummary([])).toBe("Not counted yet. The first count is on Monday.");
  });
});

describe("phoneUseHtml", () => {
  it("gives totals, and says so when they couldn't be counted", () => {
    expect(phoneUseHtml([week()])).toContain("3 of 12 people used it on a phone (30% of those we could tell). 1 has phone alerts on.");
    expect(phoneUseHtml([week({ people: 1, onPhone: 0, notKnown: 1, phoneAlerts: 0 })])).toContain("0 of 1 person used it on a phone (we couldn't tell for anyone). 0 have phone alerts on.");
    expect(phoneUseHtml(null)).toContain("couldn't be counted");
    expect(phoneUseHtml([])).toContain("Not counted yet");
  });
});

describe("the database", () => {
  const db = (answer: unknown) => {
    const limit = vi.fn(async () => answer);
    const order = vi.fn(() => ({ limit }));
    return { sb: { from: vi.fn(() => ({ select: () => ({ order }) })) } as unknown as SupabaseClient, order, limit };
  };

  it("reads the newest 13 counts", async () => {
    const d = db({ data: [{ counted_on: "2027-01-04", people: 12, on_phone: 3, not_known: 2, phone_alerts: 1 }], error: null });
    expect(await loadPhoneUse(d.sb)).toEqual([week()]);
    expect(d.order).toHaveBeenCalledWith("counted_on", { ascending: false });
    expect(d.limit).toHaveBeenCalledWith(13);
  });

  it("throws rather than say nobody did", async () => {
    await expect(loadPhoneUse(db({ data: null, error: { message: "down" } }).sb)).rejects.toThrow("down");
    await expect(countPhoneUse({ rpc: async () => ({ error: { message: "missing" } }) } as unknown as SupabaseClient)).rejects.toThrow("missing");
  });
});
