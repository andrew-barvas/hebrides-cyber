"use client";

// Acting on a selection of exposures (docs/THREAT-WATCH.md §3.8). The server
// runs the single-row action once per row and answers for each, so this shows
// which rows were refused and why, and keeps those selected.

import { useId, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { MAX_ACCEPTANCE_DAYS } from "@/lib/threatWatch/transitions";
import { callApi, SELECT_CLASS, withAccount, type Options } from "./api";
import type { Selection } from "./ExposureRows";

export const BULK_MAX = 100;
export const BULK_RECHECK_MAX = 25;
const DAY_MS = 24 * 60 * 60 * 1000;
const isoDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);

type Form = "assign" | "tag" | "risk";
type Answer = { results: Array<{ id: string; ok: boolean; changed?: boolean; error?: string }>; changed: number; failed: number };
type Outcome = { text: string; failures: Array<{ id: string; label: string; error: string }> };

export function BulkBar({ token, account, options, selection, onKeep, onDone }: { token: string; account?: string; options: Options; selection: Selection; /** Keep only these selected. */ onKeep: (ids: string[]) => void; onDone: () => void }) {
  const ids = useId();
  const [form, setForm] = useState<Form | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [assignee, setAssignee] = useState("");
  const [tag, setTag] = useState("");
  const [reason, setReason] = useState("");
  const [bounds] = useState(() => {
    const now = Date.now();
    return { min: isoDay(now + DAY_MS), max: isoDay(now + (MAX_ACCEPTANCE_DAYS - 1) * DAY_MS), start: isoDay(now + 30 * DAY_MS) };
  });
  const [until, setUntil] = useState(bounds.start);
  const count = selection.size;
  if (count === 0 && !outcome) return null;

  const tooMany = count > BULK_MAX;
  const off = busy || count === 0 || tooMany;
  const run = async (body: Record<string, unknown>, done: (changed: number) => string) => {
    setBusy(true);
    setProblem(null);
    setOutcome(null);
    const picked = new Map(selection);
    const r = await callApi<Answer>(token, withAccount("/api/threats/exposures/bulk", account), "POST", { ...body, ids: [...picked.keys()] });
    setBusy(false);
    if (!r.ok) return setProblem(r.error);
    const failures = r.body.results.flatMap((x) => {
      const row = picked.get(x.id);
      return x.ok ? [] : [{ id: x.id, label: row ? `${row.threat.name} on ${row.asset.label}` : "An exposure", error: x.error ?? "Something went wrong." }];
    });
    const same = r.body.results.length - r.body.changed - r.body.failed;
    setOutcome({ text: [done(r.body.changed), same > 0 && `${same} needed no change.`, r.body.failed > 0 && `${r.body.failed} didn't go through.`].filter(Boolean).join(" "), failures });
    setForm(null);
    onKeep(failures.map((f) => f.id));
    onDone();
  };
  const toggle = (f: Form) => setForm(form === f ? null : f);

  return (
    <section aria-label="Bulk actions" className="sticky bottom-0 z-10 space-y-3 rounded-lg border border-neon/40 bg-cyberpanel p-3 shadow-lg">
      {count > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <p className="mr-2 text-sm font-medium text-cybertext" aria-live="polite">
            {count} selected
          </p>
          {options.rights.act ? (
            <>
              <Button size="sm" variant="secondary" disabled={off || !options.people} aria-expanded={form === "assign"} onClick={() => toggle("assign")}>
                Assign
              </Button>
              <Button size="sm" variant="secondary" disabled={off || !options.rights.tag || !options.tags} aria-expanded={form === "tag"} onClick={() => toggle("tag")}>
                Tag
              </Button>
              <Button size="sm" variant="secondary" disabled={off} aria-expanded={form === "risk"} onClick={() => toggle("risk")}>
                Accept risk
              </Button>
              <Button size="sm" variant="secondary" disabled={off || count > BULK_RECHECK_MAX} onClick={() => void run({ action: "recheck" }, (n) => `${n} queued to check. It usually takes a few minutes.`)}>
                Check it&apos;s fixed
              </Button>
            </>
          ) : (
            <p className="text-sm text-cybermuted">Your team role can read these but not change them.</p>
          )}
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => onKeep([])}>
            Clear selection
          </Button>
        </div>
      )}
      {tooMany && <p className="text-sm text-warning">Choose at most {BULK_MAX} at a time.</p>}
      {options.rights.act && count > BULK_RECHECK_MAX && !tooMany && <p className="text-xs text-cybermuted">&quot;Check it&apos;s fixed&quot; takes at most {BULK_RECHECK_MAX} at a time.</p>}

      {count > 0 && form === "assign" && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run({ action: "assign", assignee: assignee || null }, (n) => (assignee ? `${n} assigned.` : `${n} unassigned.`));
          }}
        >
          <div className="min-w-48">
            <Label htmlFor={`${ids}-who`}>Who&apos;s fixing them</Label>
            <select id={`${ids}-who`} value={assignee} onChange={(e) => setAssignee(e.target.value)} className={`mt-1 ${SELECT_CLASS}`}>
              <option value="">Nobody</option>
              {(options.people ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.email ?? p.role}
                </option>
              ))}
            </select>
          </div>
          <Button type="submit" size="sm" disabled={off}>
            {assignee ? `Assign ${count}` : `Unassign ${count}`}
          </Button>
        </form>
      )}
      {count > 0 && form === "tag" && (
        <div className="flex flex-wrap items-end gap-2">
          {(options.tags ?? []).length === 0 ? (
            <p className="text-sm text-cybermuted">There are no tags yet. {options.rights.manageTags ? "Make one under Tags, above the list." : "The account owner or a team admin can make one."}</p>
          ) : (
            <>
              <div className="min-w-48">
                <Label htmlFor={`${ids}-tag`}>Tag</Label>
                <select id={`${ids}-tag`} value={tag} onChange={(e) => setTag(e.target.value)} className={`mt-1 ${SELECT_CLASS}`}>
                  <option value="">Choose a tag</option>
                  {(options.tags ?? []).map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <Button size="sm" disabled={off || !tag} onClick={() => void run({ action: "tag_add", tag }, (n) => `Tag added to ${n}.`)}>
                Add tag
              </Button>
              <Button size="sm" variant="secondary" disabled={off || !tag} onClick={() => void run({ action: "tag_remove", tag }, (n) => `Tag removed from ${n}.`)}>
                Remove tag
              </Button>
            </>
          )}
        </div>
      )}
      {count > 0 && form === "risk" && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run({ action: "request_risk", reason: reason.trim(), until: `${until}T12:00:00.000Z` }, (n) => `Asked for ${n}. Each one needs approving before it counts as accepted.`);
          }}
        >
          <p className="text-xs text-cybermuted">This asks for approval. An accepted risk isn&apos;t a fix, and never counts as patched for Cyber Essentials.</p>
          <div>
            <Label htmlFor={`${ids}-reason`}>Why these can&apos;t be fixed yet, and what you&apos;re doing meanwhile</Label>
            <Textarea id={`${ids}-reason`} value={reason} minLength={10} maxLength={1000} required onChange={(e) => setReason(e.target.value)} className="mt-1" />
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <div>
              <Label htmlFor={`${ids}-until`}>Until ({MAX_ACCEPTANCE_DAYS} days at most)</Label>
              <Input id={`${ids}-until`} type="date" value={until} min={bounds.min} max={bounds.max} required onChange={(e) => setUntil(e.target.value)} className="mt-1 h-9 max-md:h-11 max-w-48" />
            </div>
            <Button type="submit" size="sm" disabled={off || reason.trim().length < 10 || !until}>
              Ask for approval
            </Button>
          </div>
        </form>
      )}

      {busy && <p className="text-sm text-cybermuted">Working on it…</p>}
      <div role="status" className="text-sm text-cybertext">
        {outcome?.text}
      </div>
      {outcome && outcome.failures.length > 0 && (
        <ul aria-label="What didn't go through" className="max-h-40 space-y-1 overflow-y-auto text-sm text-cybertext">
          {outcome.failures.map((f) => (
            <li key={f.id}>
              <span className="font-medium">{f.label}:</span> {f.error}
            </li>
          ))}
        </ul>
      )}
      {problem && (
        <Alert variant="danger" title="Nothing was changed">
          {problem}
        </Alert>
      )}
      {count === 0 && outcome && (
        <Button size="sm" variant="ghost" onClick={() => setOutcome(null)}>
          Dismiss
        </Button>
      )}
    </section>
  );
}
