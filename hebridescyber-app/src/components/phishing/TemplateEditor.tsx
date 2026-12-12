"use client";

// The simulation template editor (design §6.7), shared by our engineers'
// admin tab and the customer's own page. Saving runs every check on the
// server; the results come back here, so the author sees exactly why a
// template can't be approved yet. The preview is the server's sanitised body.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { CLUE_SUGGESTIONS } from "@/lib/phishing/lesson";
import { MERGE_FIELD_LABELS, MERGE_FIELDS } from "@/lib/phishing/mergeFields";
import { TEMPLATE_STATUS_LABELS, type TemplateStatus } from "@/lib/phishing/approval";

export type EditorFields = {
  name: string;
  subject: string;
  senderName: string;
  senderLocalPart: string;
  bodyHtml: string;
  lessonClues: string[];
  difficulty: "easy" | "medium" | "hard";
  landing: "lesson" | "form";
};

export type EditorTemplate = {
  id: string;
  status: TemplateStatus;
  version: number;
  check_results: { blocking?: string[]; notes?: string[]; passed?: boolean } | Record<string, never>;
  sole_approver?: boolean;
  approved_by?: string | null;
  reviewed_by?: string | null;
};

export const EMPTY_FIELDS: EditorFields = {
  name: "",
  subject: "",
  senderName: "",
  senderLocalPart: "",
  bodyHtml: '<p>Hi {{first_name}},</p>\n<p><a href="#">Open it here</a></p>',
  lessonClues: [],
  difficulty: "medium",
  landing: "lesson",
};

export function fieldsFromTemplate(t: { name: string; subject: string; sender_name: string; sender_local_part: string; body_html: string; lesson_clues: string[]; difficulty: EditorFields["difficulty"]; landing: EditorFields["landing"] }): EditorFields {
  return { name: t.name, subject: t.subject, senderName: t.sender_name, senderLocalPart: t.sender_local_part, bodyHtml: t.body_html, lessonClues: t.lesson_clues, difficulty: t.difficulty, landing: t.landing };
}

const input = "mt-1 w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext";

type Props = {
  initial: EditorFields;
  template: EditorTemplate | null;
  previewHtml: string | null;
  busy: boolean;
  onSave: (fields: EditorFields) => void;
  onApprove?: () => void;
  onRetire?: () => void;
  onTest?: () => void;
  approveLabel?: string;
};

export function TemplateEditor({ initial, template, previewHtml, busy, onSave, onApprove, onRetire, onTest, approveLabel = "Approve" }: Props) {
  const [f, setF] = useState<EditorFields>(initial);
  const set = <K extends keyof EditorFields>(k: K, v: EditorFields[K]) => setF((x) => ({ ...x, [k]: v }));
  const results = template?.check_results ?? {};
  const blocking = (results as { blocking?: string[] }).blocking ?? [];
  const notes = (results as { notes?: string[] }).notes ?? [];
  const setClue = (i: number, v: string) => set("lessonClues", f.lessonClues.map((c, j) => (j === i ? v : c)));
  const editable = !template || template.status === "draft";

  return (
    <div className="space-y-5">
      {template && (
        <p className="text-sm text-cybermuted">
          Version {template.version} · <span className="text-cybertext">{TEMPLATE_STATUS_LABELS[template.status]}</span>
          {template.sole_approver ? " · approved by its only possible approver" : ""}
          {!editable && " · saving changes makes a new draft version, so past campaigns keep the text they sent"}
        </p>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block text-sm">
          <span className="text-cybermuted">Template name (only you see this)</span>
          <input aria-label="Template name" value={f.name} onChange={(e) => set("name", e.target.value)} maxLength={120} className={input} />
        </label>
        <label className="block text-sm">
          <span className="text-cybermuted">Subject</span>
          <input aria-label="Subject" value={f.subject} onChange={(e) => set("subject", e.target.value)} maxLength={200} className={input} />
        </label>
        <label className="block text-sm">
          <span className="text-cybermuted">Sender name</span>
          <input aria-label="Sender name" value={f.senderName} onChange={(e) => set("senderName", e.target.value)} maxLength={80} className={input} />
        </label>
        <label className="block text-sm">
          <span className="text-cybermuted">Sender address, before the @</span>
          <span className="mt-1 flex items-center gap-1">
            <input aria-label="Sender address" value={f.senderLocalPart} onChange={(e) => set("senderLocalPart", e.target.value.toLowerCase())} maxLength={64} className={input} />
            <span className="mt-1 whitespace-nowrap font-mono text-xs text-cybermuted">@ one of our practice domains</span>
          </span>
        </label>
        <label className="block text-sm">
          <span className="text-cybermuted">Difficulty</span>
          <select aria-label="Difficulty" value={f.difficulty} onChange={(e) => set("difficulty", e.target.value as EditorFields["difficulty"])} className={input}>
            <option value="easy">Easy</option>
            <option value="medium">Medium</option>
            <option value="hard">Hard</option>
          </select>
        </label>
        <label className="block text-sm">
          <span className="text-cybermuted">After the click</span>
          <select aria-label="After the click" value={f.landing} onChange={(e) => set("landing", e.target.value as EditorFields["landing"])} className={input}>
            <option value="lesson">Show the lesson straight away</option>
            <option value="form">Show a sign-in box first (records only that it was used, never what was typed)</option>
          </select>
        </label>
      </div>

      <label className="block text-sm">
        <span className="text-cybermuted">Email body (simple formatting only; every link goes to our lesson page)</span>
        <textarea aria-label="Email body" value={f.bodyHtml} onChange={(e) => set("bodyHtml", e.target.value)} rows={10} className={`${input} font-mono text-xs`} />
      </label>
      <p className="text-xs text-cybermuted">
        Merge fields: {MERGE_FIELDS.map((m) => (
          <code key={m} title={MERGE_FIELD_LABELS[m]} className="mr-2">{`{{${m}}}`}</code>
        ))}
      </p>

      <fieldset className="space-y-2">
        <legend className="text-sm text-cybermuted">The lesson: two or three clues staff should have spotted</legend>
        {f.lessonClues.map((c, i) => (
          <div key={i} className="flex gap-2">
            <input aria-label={`Clue ${i + 1}`} value={c} onChange={(e) => setClue(i, e.target.value)} maxLength={300} className={input} />
            <Button type="button" variant="ghost" size="sm" onClick={() => set("lessonClues", f.lessonClues.filter((_, j) => j !== i))}>
              Remove
            </Button>
          </div>
        ))}
        {f.lessonClues.length < 5 && (
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => set("lessonClues", [...f.lessonClues, ""])}>
              Add a clue
            </Button>
            <select
              aria-label="Add a suggested clue"
              value=""
              onChange={(e) => e.target.value && set("lessonClues", [...f.lessonClues, e.target.value])}
              className="rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-xs text-cybertext"
            >
              <option value="">Pick a suggested clue…</option>
              {CLUE_SUGGESTIONS.filter((s) => !f.lessonClues.includes(s)).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
        )}
      </fieldset>

      {template && blocking.length > 0 && (
        <Alert variant="warning" title="Before this can be approved">
          <ul className="list-disc space-y-1 pl-5">
            {blocking.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </Alert>
      )}
      {template && blocking.length === 0 && (results as { passed?: boolean }).passed && <Alert variant="success" title="Every check passed" />}
      {notes.map((n) => (
        <p key={n} className="text-xs text-cybermuted">
          {n}
        </p>
      ))}

      <div className="flex flex-wrap gap-2">
        <Button type="button" disabled={busy} onClick={() => onSave(f)}>
          {template ? (editable ? "Save and check" : "Save as a new version") : "Create draft"}
        </Button>
        {template && onTest && (
          <Button type="button" variant="secondary" disabled={busy} onClick={onTest}>
            Send a test to myself
          </Button>
        )}
        {template && onApprove && (template.status === "draft" || template.status === "in_review") && (
          <Button type="button" variant="secondary" disabled={busy || blocking.length > 0} onClick={onApprove}>
            {approveLabel}
          </Button>
        )}
        {template && onRetire && template.status !== "retired" && (
          <Button type="button" variant="danger" disabled={busy} onClick={onRetire}>
            Retire
          </Button>
        )}
      </div>

      {previewHtml && (
        <section aria-label="Preview" className="rounded-xl border border-cyberborder bg-cybertext/5 p-4">
          <p className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">Preview (sample details)</p>
          {/* The body as stored: already run through our allowlist sanitiser on the server. */}
          <div className="prose-sm max-w-none rounded-md bg-cyberbg p-4 text-sm text-cybertext" dangerouslySetInnerHTML={{ __html: previewHtml }} />
        </section>
      )}
    </div>
  );
}
