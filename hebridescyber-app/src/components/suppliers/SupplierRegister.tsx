"use client";

// The supplier register (/dashboard/suppliers, migration 217): the customer's own
// record of who they rely on. Nothing here is scored by us. Pro and above; the
// page shows it only then, and every route enforces it.

import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Handshake, Plus, X } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { SegmentedControl } from "@/components/ui/segmented-control";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { dueNow, IMPORTANCE_LABELS, IMPORTANCES, MAX_CERTIFICATES, REACH_LABELS, REACHES, REVIEW_MONTHS, written, type Importance, type Supplier } from "@/lib/suppliers/types";

const selectClass = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-neon";
type Draft = Omit<Supplier, "id" | "next_review_on">;
const BLANK: Draft = { name: "", service: null, reaches: [], importance: "medium", contract_terms: null, certificates: [], notes: null, last_reviewed_on: null, review_every_months: 12 };
const ORDER = new Map(IMPORTANCES.map((v, i) => [v, i]));
const today = () => new Date().toISOString().slice(0, 10);

async function call<T>(token: string, path: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(path, { method, headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  const answer = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) throw new Error(answer.error ?? `Request failed (${res.status}).`);
  return answer;
}

function SupplierForm({ start, busy, onSave, onCancel }: { start: Draft; busy: boolean; onSave: (d: Draft) => void; onCancel: () => void }) {
  const [d, setD] = useState<Draft>(start);
  const set = (change: Partial<Draft>) => setD((now) => ({ ...now, ...change }));
  const certificate = (i: number, change: Partial<Draft["certificates"][number]>) => set({ certificates: d.certificates.map((c, n) => (n === i ? { ...c, ...change } : c)) });
  const months = d.review_every_months;

  function submit(e: FormEvent) {
    e.preventDefault();
    onSave({ ...d, name: d.name.trim(), service: d.service?.trim() || null, notes: d.notes?.trim() || null, certificates: d.certificates.filter((c) => c.name.trim()) });
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="s-name">Name</Label>
          <Input id="s-name" required maxLength={120} value={d.name} onChange={(e) => set({ name: e.target.value })} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="s-service">What they do for you</Label>
          <Input id="s-service" maxLength={200} placeholder="Payroll" value={d.service ?? ""} onChange={(e) => set({ service: e.target.value })} />
        </div>
      </div>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium text-cybertext">What they hold or can reach</legend>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          {REACHES.map((r) => (
            <label key={r} className="flex items-center gap-2 text-sm text-cybertext">
              <input type="checkbox" className="size-4 accent-neon" checked={d.reaches.includes(r)} onChange={(e) => set({ reaches: e.target.checked ? [...d.reaches, r] : d.reaches.filter((x) => x !== r) })} />
              {REACH_LABELS[r]}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="s-importance">How much you depend on them</Label>
          <select id="s-importance" className={selectClass} value={d.importance} onChange={(e) => set({ importance: e.target.value as Importance })}>
            {IMPORTANCES.map((v) => (
              <option key={v} value={v}>{IMPORTANCE_LABELS[v]}</option>
            ))}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="s-terms">Does the contract cover security and data protection?</Label>
          <select id="s-terms" className={selectClass} value={d.contract_terms === null ? "" : d.contract_terms ? "yes" : "no"} onChange={(e) => set({ contract_terms: e.target.value === "" ? null : e.target.value === "yes" })}>
            <option value="">Not checked</option>
            <option value="yes">Yes</option>
            <option value="no">No</option>
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="s-reviewed">Last reviewed</Label>
          <Input id="s-reviewed" type="date" max={today()} value={d.last_reviewed_on ?? ""} onChange={(e) => set({ last_reviewed_on: e.target.value || null })} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="s-every">Review again</Label>
          <select id="s-every" className={selectClass} value={months ?? ""} onChange={(e) => set({ review_every_months: e.target.value ? Number(e.target.value) : null })}>
            <option value="">No reminder</option>
            {[...new Set([...REVIEW_MONTHS, ...(months ? [months] : [])])].sort((a, b) => a - b).map((m) => (
              <option key={m} value={m}>Every {m} months</option>
            ))}
          </select>
        </div>
      </div>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium text-cybertext">Certificates they&apos;ve given you</legend>
        {d.certificates.map((c, i) => (
          <div key={i} className="flex flex-wrap items-center gap-2">
            <Input className="min-w-40 flex-1" aria-label={`Certificate ${i + 1}`} maxLength={80} placeholder="ISO 27001" value={c.name} onChange={(e) => certificate(i, { name: e.target.value })} />
            <Input className="w-auto" type="date" aria-label={`Certificate ${i + 1} runs out`} value={c.expiresOn ?? ""} onChange={(e) => certificate(i, { expiresOn: e.target.value || null })} />
            <Button type="button" size="sm" variant="ghost" aria-label={`Remove certificate ${i + 1}`} onClick={() => set({ certificates: d.certificates.filter((_, n) => n !== i) })}>
              <X className="size-4" aria-hidden="true" />
            </Button>
          </div>
        ))}
        {d.certificates.length < MAX_CERTIFICATES && (
          <Button type="button" size="sm" variant="secondary" onClick={() => set({ certificates: [...d.certificates, { name: "", expiresOn: null }] })}>
            Add a certificate
          </Button>
        )}
      </fieldset>
      <div className="space-y-1">
        <Label htmlFor="s-notes">Notes</Label>
        <Textarea id="s-notes" maxLength={1000} value={d.notes ?? ""} onChange={(e) => set({ notes: e.target.value })} />
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>{busy ? "Saving…" : "Save"}</Button>
        <Button type="button" variant="ghost" disabled={busy} onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}

export default function SupplierRegister({ token }: { token: string | null }) {
  const [list, setList] = useState<Supplier[] | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | "new" | null>(null);
  const [show, setShow] = useState<"all" | "due">("all");

  useEffect(() => {
    if (!token) return;
    let live = true;
    call<{ suppliers: Supplier[]; enabled: boolean }>(token, "/api/suppliers")
      .then((r) => {
        if (!live) return;
        setList(r.suppliers);
        setEnabled(r.enabled);
      })
      .catch((err: Error) => live && setError(err.message));
    return () => {
      live = false;
    };
  }, [token]);

  const now = today();
  const sorted = useMemo(() => [...(list ?? [])].sort((a, b) => ORDER.get(a.importance)! - ORDER.get(b.importance)! || a.name.localeCompare(b.name)), [list]);
  const due = sorted.filter((s) => dueNow(s, now).length > 0);
  const shown = show === "due" ? due : sorted;

  async function act(work: (token: string) => Promise<void>) {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      await work(token);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const save = (id: string | null, body: Partial<Draft>) =>
    act(async (t) => {
      const { supplier } = await call<{ supplier: Supplier }>(t, id ? `/api/suppliers/${id}` : "/api/suppliers", id ? "PATCH" : "POST", body);
      setList((l) => [...(l ?? []).filter((s) => s.id !== supplier.id), supplier]);
      setEditing(null);
    });
  const remove = (s: Supplier) =>
    window.confirm(`Remove ${s.name} from your register? This can't be undone.`) &&
    act(async (t) => {
      await call(t, `/api/suppliers/${s.id}`, "DELETE");
      setList((l) => (l ?? []).filter((x) => x.id !== s.id));
    });

  if (!list) return error ? <Alert variant="danger">{error}</Alert> : <Skeleton className="h-48 w-full" />;
  if (!enabled) return <Alert variant="warning" title="Not available yet">The supplier register isn&apos;t enabled on this server yet.</Alert>;

  return (
    <div className="space-y-5">
      {error && <Alert variant="danger">{error}</Alert>}
      <div className="flex flex-wrap items-center justify-between gap-3">
        {list.length > 0 && (
          <SegmentedControl
            aria-label="Which suppliers to show"
            value={show}
            onChange={setShow}
            options={[
              { value: "all", label: `All (${list.length})` },
              { value: "due", label: `Needs a look (${due.length})` },
            ]}
          />
        )}
        {editing !== "new" && (
          <Button onClick={() => setEditing("new")}>
            <Plus className="size-4" aria-hidden="true" /> Add a supplier
          </Button>
        )}
      </div>

      {editing === "new" && (
        <Card className="space-y-4">
          <CardTitle>Add a supplier</CardTitle>
          <SupplierForm start={BLANK} busy={busy} onSave={(d) => void save(null, d)} onCancel={() => setEditing(null)} />
        </Card>
      )}

      {list.length === 0 && editing !== "new" && <EmptyState icon={<Handshake />} title="No suppliers yet" description="Start with the ones that hold your customers' data or can get into your systems: your IT provider, payroll, hosting and payments." />}
      {list.length > 0 && shown.length === 0 && <p className="text-sm text-cybermuted">Nothing needs a look today.</p>}

      <ul className="space-y-3">
        {shown.map((s) => (
          <li key={s.id} className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
            {editing === s.id ? (
              <SupplierForm start={s} busy={busy} onSave={(d) => void save(s.id, changed(s, d))} onCancel={() => setEditing(null)} />
            ) : (
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1 text-sm">
                  <h2 className="font-medium text-cybertext">{s.name}</h2>
                  <p className="text-cybermuted">{[s.service, `${s.importance[0].toUpperCase()}${s.importance.slice(1)} dependence`].filter(Boolean).join(" · ")}</p>
                  <p className="text-cybermuted">Reaches: {s.reaches.map((r) => REACH_LABELS[r]).join(", ") || "nothing recorded"}</p>
                  {s.certificates.length > 0 && <p className="text-cybermuted">Certificates: {s.certificates.map((c) => (c.expiresOn ? `${c.name} (to ${written(c.expiresOn)})` : c.name)).join(", ")}</p>}
                  <p className="text-cybermuted">
                    {s.last_reviewed_on ? `Last reviewed ${written(s.last_reviewed_on)}` : "Not reviewed yet"}
                    {s.next_review_on && s.next_review_on > now ? `, next due ${written(s.next_review_on)}` : ""}
                  </p>
                  {s.notes && <p className="whitespace-pre-wrap text-cybermuted">{s.notes}</p>}
                  {dueNow(s, now).map((d) => (
                    <p key={d.text} className="text-warning">{d.text}</p>
                  ))}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" disabled={busy} onClick={() => void save(s.id, { last_reviewed_on: now })}>Reviewed today</Button>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => setEditing(s.id)}>Edit</Button>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => void remove(s)}>Remove</Button>
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What the form changed. Never nothing: the name goes with it, so saving an untouched form is not an error. */
function changed(before: Supplier, after: Draft): Partial<Draft> {
  const keys = (Object.keys(BLANK) as Array<keyof Draft>).filter((k) => k === "name" || JSON.stringify(before[k]) !== JSON.stringify(after[k]));
  return Object.fromEntries(keys.map((k) => [k, after[k]]));
}
