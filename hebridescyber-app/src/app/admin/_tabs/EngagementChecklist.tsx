"use client";

// The individual tests under each area of an engagement, below the areas in the
// admin Progress panel (/api/admin/engagement-checklist, migration 167). Changes
// wait here until they are saved together. Using it is optional for each area:
// once one test has been given a result, the area can't be done until all have.
import { useCallback, useEffect, useState } from "react";
import { ChevronRight } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { TEST_LABEL, TEST_STATUSES, areaOfTest, needsReason, testsIn, testsLeft, type ChecklistTest, type TestStatus } from "@/lib/engagementChecklist";
import type { StoredTest } from "@/lib/engagementChecklistStore";
import type { CoverageEntry } from "@/lib/engagementCoverage";
import { formatWhen } from "@/lib/engagementStatus";
import { cn } from "@/lib/utils";
import { apiFetch } from "../_shared";

const URL = "/api/admin/engagement-checklist";
const SELECT = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext sm:w-56";

type Result = { status: TestStatus; reason: string; note: string };
const NOTHING: Result = { status: "not_started", reason: "", note: "" };
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
const complete = (r: Result) => !needsReason(r.status) || r.reason.trim() !== "";

export default function EngagementChecklist({ engagementId, token, coverage }: { engagementId: string; token: string; coverage: CoverageEntry[] }) {
  const [stored, setStored] = useState<StoredTest[] | null>(null);
  /** Changes not saved yet, by test. */
  const [drafts, setDrafts] = useState<Record<string, Result>>({});
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [bulk, setBulk] = useState<{ status: TestStatus; reason: string }>({ status: "passed", reason: "" });
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [onlyLeft, setOnlyLeft] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);

  const read = useCallback(async () => (await apiFetch<{ tests: StoredTest[] }>(`${URL}?engagementId=${engagementId}`, token)).tests, [engagementId, token]);

  useEffect(() => {
    read().then(setStored, (e: Error) => setNotice({ variant: "danger", text: `Couldn't load the checklist: ${e.message}` }));
  }, [read]);

  if (!stored) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;

  const saved = (id: string): Result => {
    const s = stored.find((r) => r.test_id === id);
    return s ? { status: s.status, reason: s.reason, note: s.note } : NOTHING;
  };
  const result = (id: string): Result => drafts[id] ?? saved(id);
  const edit = (ids: readonly string[], change: Partial<Result>) =>
    setDrafts((now) => {
      const next = { ...now };
      for (const id of ids) {
        const was = saved(id);
        const r = { ...(now[id] ?? was), ...change };
        if (!needsReason(r.status)) r.reason = "";
        if (r.status === was.status && r.reason === was.reason && r.note === was.note) delete next[id];
        else next[id] = r;
      }
      return next;
    });
  const areas = coverage
    .filter((c) => !onlyLeft || c.status !== "not_applicable")
    .map((c) => ({ ...c, all: testsIn(c.area).length, left: testsLeft(c.area, stored) }))
    .map((c) => ({ ...c, shown: onlyLeft ? c.left : testsIn(c.area) }))
    .filter((c) => c.shown.length > 0);
  // Only what is in view: a test hidden by the filter must not change unseen.
  const chosen = areas.flatMap((a) => a.shown).filter((t) => picked.has(t.id)).map((t) => t.id);
  // Without any for a list that has since been turned off.
  const changed = Object.entries(drafts).filter(([id]) => coverage.some((c) => c.area === areaOfTest(id)));
  const pick = (ids: readonly string[], on: boolean) => setPicked((now) => new Set(on ? [...now, ...ids] : [...now].filter((id) => !ids.includes(id))));

  const save = async () => {
    setBusy(true);
    setNotice(null);
    try {
      await apiFetch(URL, token, { method: "POST", body: JSON.stringify({ engagementId, tests: changed.map(([id, r]) => ({ id, ...r, reason: r.reason.trim(), note: r.note.trim() })) }) });
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      return setBusy(false);
    }
    try {
      setStored(await read());
      setDrafts({});
      setNotice({ variant: "success", text: "Checklist saved." });
    } catch (e) {
      // The changes stay on screen: showing the old results would look as if they were lost.
      setNotice({ variant: "danger", text: `Saved, but the checklist couldn't be loaded again: ${(e as Error).message}` });
    }
    setBusy(false);
  };

  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Tests in each area</CardTitle>
      <p className="text-sm text-cybermuted">
        A working checklist, not a certification. Once you give any test in an area a result, that area can&apos;t be marked done until every test in it has one. The customer sees how many tests were done and why any weren&apos;t tested, never your notes.
      </p>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" className="accent-neon" checked={onlyLeft} onChange={() => setOnlyLeft(!onlyLeft)} />
        Show only what&apos;s left
      </label>

      {chosen.length > 0 && (
        <div className="flex flex-wrap items-end gap-3 rounded-md border border-cyberborder p-3">
          <div className="w-full space-y-1 sm:w-auto">
            <Label htmlFor="checklist-bulk-status" className="block">Result for the selected tests</Label>
            <select id="checklist-bulk-status" className={SELECT} value={bulk.status} disabled={busy} onChange={(e) => setBulk({ ...bulk, status: e.target.value as TestStatus })}>
              <StatusOptions />
            </select>
          </div>
          {needsReason(bulk.status) && (
            <div className="w-full max-w-sm space-y-1">
              <Label htmlFor="checklist-bulk-reason">Reason for the selected tests</Label>
              <Input id="checklist-bulk-reason" value={bulk.reason} maxLength={500} disabled={busy} placeholder={reasonHint(bulk.status)} onChange={(e) => setBulk({ ...bulk, reason: e.target.value })} />
            </div>
          )}
          <Button
            variant="secondary"
            disabled={busy || !complete({ ...bulk, note: "" })}
            onClick={() => {
              edit(chosen, bulk);
              setPicked(new Set());
            }}
          >
            Set {plural(chosen.length, "test")}
          </Button>
        </div>
      )}

      {areas.length === 0 && <p className="text-sm text-cybermuted">Nothing left: every test has a result.</p>}
      {areas.map((a) => {
        const ids = a.shown.map((t) => t.id);
        return (
          <div key={a.area} className="rounded-md border border-cyberborder p-3">
            <button type="button" className="flex w-full flex-wrap items-center gap-x-2 text-left text-sm" aria-expanded={open.has(a.area)} onClick={() => setOpen((now) => new Set(now.has(a.area) ? [...now].filter((x) => x !== a.area) : [...now, a.area]))}>
              <ChevronRight aria-hidden="true" className={cn("size-4 shrink-0 transition-transform", open.has(a.area) && "rotate-90")} />
              <span className="font-medium">{a.name}</span>
              <span className="text-cybermuted">
                {a.all - a.left.length} of {a.all} have a result{a.status === "not_applicable" ? " · area doesn't apply" : ""}
              </span>
            </button>
            {/* Drawn only when open: there can be over 150 rows. */}
            {open.has(a.area) && (
              <>
                <label className="mt-3 flex items-center gap-2 text-sm text-cybermuted">
                  <input type="checkbox" className="accent-neon" aria-label={`Select every test shown in ${a.name}`} checked={ids.every((id) => picked.has(id))} disabled={busy} onChange={(e) => pick(ids, e.target.checked)} />
                  Select all
                </label>
                <ul className="mt-2 divide-y divide-cyberborder">
                  {a.shown.map((t) => (
                    <TestRow key={t.id} test={t} result={result(t.id)} stored={stored.find((s) => s.test_id === t.id)} unsaved={t.id in drafts} picked={picked.has(t.id)} disabled={busy} onPick={(on) => pick([t.id], on)} onChange={(change) => edit([t.id], change)} />
                  ))}
                </ul>
              </>
            )}
          </div>
        );
      })}

      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <Button variant="secondary" disabled={busy || changed.length === 0 || !changed.every(([, r]) => complete(r))} onClick={() => void save()}>
        {changed.length === 0 ? "Save checklist" : `Save ${plural(changed.length, "change")}`}
      </Button>
      {changed.some(([, r]) => !complete(r)) && <p className="text-sm text-warning">Say why each test marked &quot;Doesn&apos;t apply&quot; or &quot;Not tested&quot; is left out.</p>}
    </section>
  );
}

const reasonHint = (status: TestStatus) => (status === "not_tested" ? "Why it wasn't tested (the customer sees this)" : "Why it doesn't apply (only we see this)");

function StatusOptions() {
  return TEST_STATUSES.map((s) => (
    <option key={s} value={s}>
      {TEST_LABEL[s]}
    </option>
  ));
}

type RowProps = { test: ChecklistTest; result: Result; stored: StoredTest | undefined; unsaved: boolean; picked: boolean; disabled: boolean; onPick: (on: boolean) => void; onChange: (change: Partial<Result>) => void };

function TestRow({ test, result, stored, unsaved, picked, disabled, onPick, onChange }: RowProps) {
  return (
    <li className="space-y-2 py-3 text-sm">
      <label className="flex items-start gap-2">
        <input type="checkbox" className="mt-1 accent-neon" checked={picked} disabled={disabled} onChange={(e) => onPick(e.target.checked)} />
        <span className="min-w-0">
          <span className="font-medium">{test.name}</span>
          <span className="block text-xs text-cybermuted">{test.reference}</span>
        </span>
      </label>
      <div className="flex flex-wrap items-center gap-2 sm:pl-6">
        <select className={cn(SELECT, unsaved && "border-warning")} value={result.status} disabled={disabled} aria-label={`${test.name} result`} onChange={(e) => onChange({ status: e.target.value as TestStatus })}>
          <StatusOptions />
        </select>
        {needsReason(result.status) && (
          <Input className="max-w-md" value={result.reason} maxLength={500} disabled={disabled} aria-label={`${test.name} reason`} placeholder={reasonHint(result.status)} onChange={(e) => onChange({ reason: e.target.value })} />
        )}
        <Input className="max-w-md" value={result.note} maxLength={1000} disabled={disabled} aria-label={`${test.name} note`} placeholder="Note (only we see this)" onChange={(e) => onChange({ note: e.target.value })} />
      </div>
      {(unsaved || stored) && (
        <p className="text-xs text-cybermuted sm:pl-6">{unsaved ? "Not saved yet" : `${stored!.updated_by ?? "Someone whose account is gone"} · ${formatWhen(stored!.updated_at)}`}</p>
      )}
    </li>
  );
}
