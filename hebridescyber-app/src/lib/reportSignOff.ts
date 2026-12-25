// A second person checks a report before it goes to a customer (migration 124):
// Lookout reports and Exploit engagement reports alike. With
// REPORT_SECOND_REVIEWER=true, whoever last changed a report can't publish it, and
// the person who does must have the current version open. Off by default: a
// business with one admin couldn't publish anything. Either way the audit log
// says whether a second person published it. Pure.

type EditedReport = { last_edited_by?: string | null; updated_at?: string | null; save_started_at?: string | null };

export const secondReviewerRequired = (env: Record<string, string | undefined> = process.env): boolean => env.REPORT_SECOND_REVIEWER === "true";

/** True when somebody other than the last editor is publishing. An unknown editor doesn't count. */
export const isSecondPerson = (report: EditedReport, adminId: string): boolean => Boolean(report.last_edited_by) && report.last_edited_by !== adminId;

/** What the admin screen needs to explain a publish button that won't work. */
export type SignOffState = { required: boolean; blocked: "yours" | "unknown" | null };

export function signOffState(report: EditedReport, adminId: string, env?: Record<string, string | undefined>): SignOffState {
  const required = secondReviewerRequired(env);
  if (!required || isSecondPerson(report, adminId)) return { required, blocked: null };
  return { required, blocked: report.last_edited_by ? "yours" : "unknown" };
}

export const SIGN_OFF_BLOCKED = {
  yours: "You were the last to change this report, so someone else has to publish it. Ask another admin to read it and publish it.",
  unknown: "Who last changed this report is not recorded. Save it once, then ask another admin to publish it.",
} as const;

/** Why this change isn't allowed without a second person, or null when it is. */
export function signOffProblem(o: {
  required: boolean;
  report: EditedReport;
  adminId: string;
  /** The status is changing, to `status`. */
  moving: boolean;
  status?: "published" | "draft";
  current?: string;
  editing: boolean;
  /** `updated_at` of the version the reviewer had open. */
  seen?: string;
}): string | null {
  if (!o.required) return null;
  if (o.moving && o.status === "published") {
    if (o.editing) return "Save your changes first. Then someone else can read the report and publish it.";
    if (o.report.save_started_at) return "The last save of this report didn't finish. Check it and save it again, then ask another admin to publish it.";
    if (!o.report.last_edited_by) return SIGN_OFF_BLOCKED.unknown;
    if (o.report.last_edited_by === o.adminId) return SIGN_OFF_BLOCKED.yours;
    if (!o.seen || o.seen !== o.report.updated_at) return "The report has changed since you opened it. Reload, read it again and then publish it.";
    return null;
  }
  if (!o.moving && o.current === "published" && o.editing) return "A published report can't be changed without a second person. Take it back to draft, correct it, and ask someone else to publish it.";
  return null;
}
