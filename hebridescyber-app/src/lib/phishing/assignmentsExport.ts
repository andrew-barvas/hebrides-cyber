// Training completion export (design §6.8): CSV, and an HTML page the
// no-Chromium renderer (src/lib/htmlPdf.ts) turns into a PDF. For the
// account owner and the compliance contact, as evidence for an auditor or
// insurer. Pure.
import { csvCell } from "../csv";
import { escapeHtml } from "../email";
import { REPORT_MUTED, REPORT_TEXT } from "../executiveReport";
import { courseById } from "./courses";
import { ASSIGNMENT_STATUS_LABELS, assignmentStatus, completionStats } from "./trainingSchedule";
import type { AssignmentRow } from "./trainingStore";

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "");
const courseTitle = (id: string) => courseById(id)?.title ?? id;

export function assignmentsCsv(rows: readonly AssignmentRow[], now: Date): string {
  const header = ["Name", "Email", "Course", "Required", "Assigned", "Due", "Status", "Completed", "Score", "Waived", "Waiver reason"];
  const lines = rows.map((r) =>
    [
      r.recipient_name ?? "",
      r.recipient_email,
      courseTitle(r.course_id),
      r.required ? "Yes" : "No",
      day(r.assigned_at),
      day(r.due_at),
      ASSIGNMENT_STATUS_LABELS[assignmentStatus(r, now)],
      day(r.completed_at),
      r.score === null ? "" : String(r.score),
      day(r.waived_at),
      r.waived_reason ?? "",
    ]
      .map(csvCell)
      .join(","),
  );
  return [header.join(","), ...lines].join("\r\n") + "\r\n";
}

export function exportFileName(kind: "csv" | "pdf", now: Date): string {
  return `phishing-awareness-training-${now.toISOString().slice(0, 10)}.${kind}`;
}

export function assignmentsReportHtml(input: { company: string | null; rows: readonly AssignmentRow[]; now: Date }): string {
  const e = escapeHtml;
  const stats = completionStats(input.rows, input.now);
  const body = [...input.rows]
    .sort((a, b) => a.recipient_email.localeCompare(b.recipient_email) || a.assigned_at.localeCompare(b.assigned_at))
    .map((r) => {
      const status = ASSIGNMENT_STATUS_LABELS[assignmentStatus(r, input.now)];
      return `<tr><td>${e(r.recipient_name ?? r.recipient_email)}${r.recipient_name ? `<br><span class="muted">${e(r.recipient_email)}</span>` : ""}</td><td>${e(courseTitle(r.course_id))}${r.required ? "" : ' <span class="muted">(optional)</span>'}</td><td>${e(day(r.assigned_at))}</td><td>${e(day(r.due_at)) || "–"}</td><td>${e(status)}${r.completed_at ? ` ${e(day(r.completed_at))}${r.score === null ? "" : ` (${r.score}%)`}` : ""}${r.waived_reason ? `<br><span class="muted">${e(r.waived_reason)}</span>` : ""}</td></tr>`;
    })
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Phishing awareness training ${e(input.now.toISOString().slice(0, 10))}</title>
<style>
  @page { size: A4; margin: 18mm 16mm; }
  body { font-family: Arial, Helvetica, sans-serif; color: ${REPORT_TEXT}; font-size: 11px; line-height: 1.4; }
  h1 { font-size: 20px; margin: 0; color: #0b3d5b; } h2 { font-size: 14px; margin: 18px 0 6px; color: #0b3d5b; }
  .head { border-bottom: 3px solid #0b3d5b; padding-bottom: 10px; } .muted { color: ${REPORT_MUTED}; }
  table { width: 100%; border-collapse: collapse; } th, td { text-align: left; padding: 5px; border-bottom: 1px solid #e4e9ee; vertical-align: top; }
  th { font-size: 9px; text-transform: uppercase; color: ${REPORT_MUTED}; } tr { page-break-inside: avoid; }
  .foot { margin-top: 22px; border-top: 1px solid #d5dde5; padding-top: 8px; font-size: 9px; color: ${REPORT_MUTED}; }
</style></head>
<body>
  <div class="head"><h1>Phishing awareness training</h1>
    <div class="muted">${input.company ? `${e(input.company)} · ` : ""}generated ${e(input.now.toISOString().slice(0, 10))}</div>
  </div>
  <h2>Summary</h2>
  <p>${stats.assigned} assigned · ${stats.completed} completed · ${stats.open} still to do${stats.overdue ? ` (${stats.overdue} past the due date)` : ""} · ${stats.waived} waived. Completion rate ${stats.rate === null ? "n/a" : `${stats.rate}%`} (waived courses not counted).</p>
  <h2>Each course</h2>
  ${body ? `<table><thead><tr><th>Person</th><th>Course</th><th>Assigned</th><th>Due</th><th>Status</th></tr></thead><tbody>${body}</tbody></table>` : '<p class="muted">No training has been assigned yet.</p>'}
  <div class="foot">Exported from Hebrides Cyber. Training is there to help people spot phishing; these records show it was offered and completed, not how anyone did in a practice email.</div>
</body></html>`;
}
