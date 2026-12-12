// Campaign results (design §4 step 4, §6.6). Pure.
//
// The headline is the reporting rate; clicks are secondary (§3.1). Results
// are aggregates: a department appears only when it has enough people that
// nobody can be singled out (⚑ D6).

export type EventType = "scanned" | "clicked" | "submitted" | "reported";

export type RecipientRow = { id: string; department: string | null; delivery_status: string };
export type EventRow = { recipient_id: string; type: EventType };

export const MIN_GROUP_SIZE = 5;

export type GroupCounts = { delivered: number; reported: number; clicked: number; submitted: number };

export type CampaignSummary = GroupCounts & {
  recipients: number;
  failed: number;
  scanned: number;
  /** Clicked, then reported anyway: the behaviour we want after a slip. */
  clickedThenReported: number;
  reportRate: number | null;
  clickRate: number | null;
  submitRate: number | null;
  byDepartment: Array<GroupCounts & { department: string }>;
  /** Departments left out because they were too small to show without identifying anyone. */
  hiddenDepartments: number;
};

const pct = (n: number, d: number): number | null => (d > 0 ? Math.round((n / d) * 1000) / 10 : null);

export function summariseCampaign(recipients: readonly RecipientRow[], events: readonly EventRow[], minGroupSize = MIN_GROUP_SIZE): CampaignSummary {
  const byRecipient = new Map<string, Set<EventType>>();
  for (const e of events) {
    const s = byRecipient.get(e.recipient_id) ?? new Set<EventType>();
    s.add(e.type);
    byRecipient.set(e.recipient_id, s);
  }
  const total: GroupCounts = { delivered: 0, reported: 0, clicked: 0, submitted: 0 };
  const depts = new Map<string, GroupCounts>();
  let failed = 0;
  let scanned = 0;
  let clickedThenReported = 0;
  for (const r of recipients) {
    if (r.delivery_status === "failed") failed++;
    if (r.delivery_status !== "sent") continue;
    const ev = byRecipient.get(r.id) ?? new Set<EventType>();
    const clicked = ev.has("clicked") || ev.has("submitted");
    const row: GroupCounts = { delivered: 1, reported: ev.has("reported") ? 1 : 0, clicked: clicked ? 1 : 0, submitted: ev.has("submitted") ? 1 : 0 };
    if (ev.has("scanned") && !clicked) scanned++;
    if (clicked && ev.has("reported")) clickedThenReported++;
    for (const k of Object.keys(total) as Array<keyof GroupCounts>) total[k] += row[k];
    const dept = r.department?.trim();
    if (dept) {
      const g = depts.get(dept) ?? { delivered: 0, reported: 0, clicked: 0, submitted: 0 };
      for (const k of Object.keys(g) as Array<keyof GroupCounts>) g[k] += row[k];
      depts.set(dept, g);
    }
  }
  const shown = [...depts.entries()].filter(([, g]) => g.delivered >= minGroupSize);
  return {
    recipients: recipients.length,
    failed,
    scanned,
    clickedThenReported,
    ...total,
    reportRate: pct(total.reported, total.delivered),
    clickRate: pct(total.clicked, total.delivered),
    submitRate: pct(total.submitted, total.delivered),
    byDepartment: shown.map(([department, g]) => ({ department, ...g })).sort((a, b) => a.department.localeCompare(b.department)),
    hiddenDepartments: depts.size - shown.length,
  };
}

export type Trend = { reportRate: number | null; clickRate: number | null };

/** Change in percentage points against the previous campaign (positive reporting is good, negative clicking is good). */
export function campaignTrend(current: Pick<CampaignSummary, "reportRate" | "clickRate">, previous: Pick<CampaignSummary, "reportRate" | "clickRate"> | null): Trend {
  const diff = (a: number | null, b: number | null | undefined) => (a === null || b === null || b === undefined ? null : Math.round((a - b) * 10) / 10);
  return { reportRate: diff(current.reportRate, previous?.reportRate), clickRate: diff(current.clickRate, previous?.clickRate) };
}

/** One or two plain recommendations for the report, supportive in tone. */
export function recommendations(s: Pick<CampaignSummary, "delivered" | "reportRate" | "clickRate">): string[] {
  if (s.delivered === 0) return [];
  const out: string[] = [];
  if (s.reportRate !== null && s.reportRate < 30) {
    out.push("Make reporting easy and thank people for it: remind staff of the report address, and that a report which turns out to be nothing is still a good report.");
  } else if (s.reportRate !== null) {
    out.push("Reporting is healthy. Keep thanking people who report; it's the habit that protects everyone.");
  }
  if (s.clickRate !== null && s.clickRate >= 20) {
    out.push("A short refresher for everyone, framed as support, will help more than singling anyone out.");
  }
  return out.slice(0, 2);
}
