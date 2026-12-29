// A second person checks a report before it goes to a customer (migration 125):
// Lookout reports and Exploit engagement reports alike. With
// REPORT_SECOND_REVIEWER=true, nobody who has changed a report since it was last
// published can publish it (migration 176 keeps the list, which includes changes to
// the test areas an engagement report lists), and the person who does must have the current version open. Off by default: a
// business with one admin couldn't publish anything. Either way the audit log
// says whether a second person published it. Pure.

type EditedReport = { last_edited_by?: string | null; editors?: string[] | null; updated_at?: string | null; save_started_at?: string | null };

export const secondReviewerRequired = (env: Record<string, string | undefined> = process.env): boolean => env.REPORT_SECOND_REVIEWER === "true";

/** Everyone who has changed it since it was last published. Null when that isn't recorded. */
function editorsOf(report: EditedReport): string[] | null {
  if (!report.editors) return null;
  const all = report.last_edited_by ? [...report.editors, report.last_edited_by] : report.editors;
  return all.length > 0 ? all : null;
}

/** True when somebody who hasn't changed it is publishing. Unknown editors don't count. */
export function isSecondPerson(report: EditedReport, adminId: string): boolean {
  const editors = editorsOf(report);
  return editors !== null && !editors.includes(adminId);
}

/** What the admin screen needs to explain a publish button that won't work. */
export type SignOffState = { required: boolean; blocked: "yours" | "unknown" | null };

export function signOffState(report: EditedReport, adminId: string, env?: Record<string, string | undefined>): SignOffState {
  const required = secondReviewerRequired(env);
  if (!required || isSecondPerson(report, adminId)) return { required, blocked: null };
  return { required, blocked: editorsOf(report) ? "yours" : "unknown" };
}

export const SIGN_OFF_BLOCKED = {
  yours: "You changed this report, so someone else has to publish it. Ask an admin who hasn't changed it to read it and publish it.",
  unknown: "Who changed this report is not recorded. Save it once, then ask another admin to publish it.",
} as const;

/** Shown beside a draft while the check is off, so nobody takes one person's work as checked by two. */
export const SIGN_OFF_NOT_REQUIRED = "The two-person check is off, so whoever writes this report can also publish it. To turn it on, set REPORT_SECOND_REVIEWER to true on the server.";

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
    const editors = editorsOf(o.report);
    if (!editors) return SIGN_OFF_BLOCKED.unknown;
    if (editors.includes(o.adminId)) return SIGN_OFF_BLOCKED.yours;
    if (!o.seen || o.seen !== o.report.updated_at) return "The report has changed since you opened it. Reload, read it again and then publish it.";
    return null;
  }
  if (!o.moving && o.current === "published" && o.editing) return "A published report can't be changed without a second person. Take it back to draft, correct it, and ask someone else to publish it.";
  return null;
}
