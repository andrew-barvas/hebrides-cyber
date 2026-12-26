import { describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { addMonths, dueReportsEmail, dueWording, loadDueReports, nextReportDue, type DueReport } from "./lookoutReportDue";

type Row = Record<string, unknown> & { id: string };
/** Enough of Supabase for paged reads: eq, in, gt, order, limit. */
function db(tables: Record<string, Row[]>, failing?: string) {
  const from = (table: string) => {
    let rows = tables[table] ?? [];
    const q = {
      select: () => q,
      eq: (c: string, v: unknown) => ((rows = rows.filter((r) => r[c] === v)), q),
      in: (c: string, v: unknown[]) => ((rows = rows.filter((r) => v.includes(r[c]))), q),
      gt: (c: string, v: string) => ((rows = rows.filter((r) => String(r[c]) > v)), q),
      order: () => q,
      limit: () => q,
      then: (done: (v: unknown) => void) => done(table === failing ? { data: null, error: { message: "down" } } : { data: rows, error: null }),
    };
    return q;
  };
  return { from } as unknown as SupabaseClient;
}
const sub = (id: string, plan: string, created_at: string, status = "active") => ({ id, owner: `u-${id}`, plan, created_at, status });
const report = (id: string, customer: string, status: string, period_end: string) => ({ id, customer, status, period_end });
const NOW = new Date("2026-12-24T09:00:00Z");

describe("when a Lookout report is due", () => {
  it("is a month after the last one on Assured and a quarter on Essentials", () => {
    expect(nextReportDue("lookout_assured", "2026-01-05", "2026-11-30", "2026-12-24")).toEqual({ dueOn: "2026-12-30", daysLeft: 6 });
    expect(nextReportDue("lookout_essentials", "2026-12-01T10:00:00Z", null, "2026-12-24").dueOn).toBe("2027-03-01");
  });

  it("uses the month's last day when the date doesn't exist", () => {
    expect([addMonths("2026-01-31", 1), addMonths("2026-11-30", 3), addMonths("2027-12-31", 2)]).toEqual(["2026-02-28", "2027-02-28", "2028-02-29"]);
  });

  it("says it plainly", () => {
    expect([-1, 0, 12].map(dueWording)).toEqual(["1 day late", "due today", "due in 12 days"]);
  });
});

describe("loadDueReports", () => {
  it("lists active Lookout customers, latest first, and only a published report counts", async () => {
    const got = await loadDueReports(
      db({
        subscriptions: [sub("a", "lookout_assured", "2026-06-01"), sub("b", "lookout_essentials", "2026-12-01"), sub("c", "pro", "2026-01-01"), sub("d", "lookout_assured", "2026-01-01", "cancelled")],
        lookout_reports: [report("1", "u-a", "acknowledged", "2026-10-20"), report("2", "u-a", "published", "2026-11-20"), report("3", "u-a", "draft", "2026-12-20")],
        users: [{ id: "u-a", email: "a@example.test" }],
      }),
      NOW
    );
    expect(got).toEqual([
      { customer: "u-a", email: "a@example.test", plan: "lookout_assured", dueOn: "2026-12-20", daysLeft: -4, draftStarted: true, firstReport: false },
      { customer: "u-b", email: null, plan: "lookout_essentials", dueOn: "2027-03-01", daysLeft: 67, draftStarted: false, firstReport: true },
    ]);
  });

  it.each(["subscriptions", "lookout_reports"])("fails when %s can't be read, never saying nothing is due", async (table) => {
    await expect(loadDueReports(db({ subscriptions: [sub("a", "lookout_assured", "2026-06-01")] }, table), NOW)).rejects.toThrow("down");
  });
});

describe("the weekly email", () => {
  const due = (daysLeft: number, over: Partial<DueReport> = {}): DueReport => ({ customer: "u", email: "<b>@example.test", plan: "lookout_assured", dueOn: "2026-12-20", daysLeft, draftStarted: false, firstReport: false, ...over });

  it("isn't sent when nothing is late or due soon", () => {
    expect(dueReportsEmail([due(11)], "https://x.test/admin")).toBeNull();
  });

  it("names who is owed one, and escapes what it prints", () => {
    const mail = dueReportsEmail([due(-4), due(10, { draftStarted: true }), due(40)], "https://x.test/admin")!;
    expect(mail.subject).toBe("2 Lookout reports to write, 1 late");
    expect(mail.html).toContain("&lt;b&gt;@example.test (Lookout Assured): 4 days late, 2026-12-20. No draft yet.");
    expect(mail.html).toContain("due in 10 days, 2026-12-20. A draft is started.");
    expect(mail.html).not.toContain("due in 40 days");
  });
});
