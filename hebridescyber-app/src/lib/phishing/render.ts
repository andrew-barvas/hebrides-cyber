// Rendering a stored (already sanitised) template for one recipient, and the
// preview email a test send delivers. Pure.
import { escapeAttr, escapeText } from "./sanitise";
import { renderMergeFields, type MergeValues } from "./mergeFields";

export type StoredTemplate = {
  subject: string;
  sender_name: string;
  sender_local_part: string;
  body_html: string;
  body_text: string;
};

export type RenderedEmail = { subject: string; html: string; text: string };

/** Subjects are a single header line. */
function oneLine(s: string): string {
  return s.replace(/[\r\n\u2028\u2029]+/g, " ").trim().slice(0, 200);
}

export function renderSimulation(t: StoredTemplate, values: MergeValues): RenderedEmail {
  const body = renderMergeFields(t.body_html, values, "html");
  return {
    subject: oneLine(renderMergeFields(t.subject, values, "text")),
    html: `<!DOCTYPE html><html><body style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1f2937">${body}</body></html>`,
    text: renderMergeFields(t.body_text, values, "text"),
  };
}

/**
 * A test send is a preview to its author, never a simulation: our own
 * transactional sender, a clear banner, and the rendered email inside a
 * frame, with the sender it would come from written out.
 */
export function renderTestPreview(t: StoredTemplate, values: MergeValues, sendingDomain: string | null): RenderedEmail {
  const sim = renderSimulation(t, values);
  const from = `${t.sender_name} <${t.sender_local_part}@${sendingDomain ?? "(simulation domain)"}>`;
  const inner = renderMergeFields(t.body_html, values, "html");
  const html = `<!DOCTYPE html><html><body style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;background:#f8fafc;padding:16px">
<div style="max-width:640px;margin:0 auto">
<p style="background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;padding:12px;margin:0 0 16px">
<strong>Test preview, sent only to you.</strong> This is how the practice email will look to staff. It isn't counted in any results, and its link shows the lesson without recording anything.
</p>
<table role="presentation" style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:8px">
<tr><td style="color:#64748b;padding:2px 8px 2px 0;width:70px">From</td><td>${escapeText(from)}</td></tr>
<tr><td style="color:#64748b;padding:2px 8px 2px 0">Subject</td><td>${escapeText(sim.subject)}</td></tr>
</table>
<div style="background:#ffffff;border:1px solid #cbd5e1;border-radius:6px;padding:16px">${inner}</div>
<p style="color:#64748b;font-size:12px;margin-top:16px">Link in this preview: <a href="${escapeAttr(values.link)}">${escapeText(values.link)}</a></p>
</div></body></html>`;
  return {
    subject: `[Test preview] ${sim.subject}`.slice(0, 200),
    html,
    text: `TEST PREVIEW, sent only to you. Not counted.\n\nFrom: ${from}\nSubject: ${sim.subject}\n\n${sim.text}`,
  };
}
