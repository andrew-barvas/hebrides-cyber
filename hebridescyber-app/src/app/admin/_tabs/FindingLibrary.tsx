"use client";

// The library of finding wording (/api/admin/finding-library, migration 159):
// fill a finding from an entry or from ready-made wording, save a finding's wording with the customer taken
// out, and delete an entry. Never holds evidence.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { LibraryEntry } from "@/lib/findingLibrary";

export type Wording = { title: string; severity: string; area: string; cvssVector: string; businessImpact: string; remediation: string };
/** Sends one change to the library; true when it went through. */
export type LibraryAct = (body: Record<string, unknown>, done: string) => Promise<boolean>;

/** What we saved, and the wording that comes with the product. */
export type Library = { entries: LibraryEntry[]; ready: LibraryEntry[] };

export function LibraryPicker({ id, library, disabled, onPick }: { id: string; library: Library | null; disabled: boolean; onPick: (w: Wording) => void }) {
  const [fromReady, setFromReady] = useState(false);
  const groups = [
    { label: "Saved by us", entries: library?.entries ?? [] },
    { label: "Ready-made", entries: library?.ready ?? [] },
  ].filter((g) => g.entries.length > 0);
  if (groups.length === 0) return null;
  const pick = (chosen: string) => {
    const e = groups.flatMap((g) => g.entries).find((x) => x.id === chosen);
    if (!e) return;
    setFromReady(e.id.startsWith("ready:"));
    onPick({ title: e.title, severity: e.severity, area: e.area ?? "", cvssVector: e.cvss_vector ?? "", businessImpact: e.business_impact, remediation: e.remediation });
  };
  return (
    <div className="space-y-1">
      <Label htmlFor={`${id}-library`}>Fill from the library (evidence stays as it is)</Label>
      <select id={`${id}-library`} className="block h-10 w-full max-w-md rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext" value="" disabled={disabled} onChange={(e) => pick(e.target.value)}>
        <option value="">Choose one</option>
        {groups.map((g) => (
          <optgroup key={g.label} label={g.label}>
            {g.entries.map((e) => (
              <option key={e.id} value={e.id}>
                [{e.severity}] {e.title}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
      {fromReady && <p className="text-xs text-cybermuted">Ready-made wording is a starting point. Set the severity and score for this system, and change anything that doesn&apos;t fit.</p>}
    </div>
  );
}

export function SaveToLibrary({ id, engagementId, wording, hosts, disabled, act }: { id: string; engagementId: string; wording: Wording; hosts: string[]; disabled: boolean; act: LibraryAct }) {
  const [draft, setDraft] = useState<Wording | null>(null);
  const [read, setRead] = useState(false);
  const open = async () => {
    const { withoutCustomer } = await import("@/lib/findingLibrary");
    setRead(false);
    setDraft({ ...wording, title: withoutCustomer(wording.title, hosts), businessImpact: withoutCustomer(wording.businessImpact, hosts), remediation: withoutCustomer(wording.remediation, hosts) });
  };
  if (!draft) {
    return (
      <Button variant="ghost" disabled={disabled} onClick={() => void open()}>
        Save wording to the library
      </Button>
    );
  }
  const change = (c: Partial<Wording>) => {
    setRead(false);
    setDraft({ ...draft, ...c });
  };
  const save = async () => {
    const entry = { ...draft, area: draft.area || null, cvssVector: draft.cvssVector.trim() || null };
    if (await act({ action: "save", engagementId, entry }, "Saved to the library.")) setDraft(null);
  };
  return (
    <div className="w-full space-y-3 rounded-md border border-cyberborder p-3">
      <p className="text-sm text-cybermuted">Evidence isn&apos;t saved. This customer&apos;s systems and any email addresses have been taken out. Names of people and companies can&apos;t be spotted automatically, so read it through.</p>
      <div className="space-y-1">
        <Label htmlFor={`${id}-lib-title`}>Library title</Label>
        <Input id={`${id}-lib-title`} value={draft.title} maxLength={300} disabled={disabled} onChange={(e) => change({ title: e.target.value })} />
      </div>
      <div className="space-y-1">
        <Label htmlFor={`${id}-lib-impact`}>Library: why it matters</Label>
        <Textarea id={`${id}-lib-impact`} rows={3} value={draft.businessImpact} maxLength={2000} disabled={disabled} onChange={(e) => change({ businessImpact: e.target.value })} />
      </div>
      <div className="space-y-1">
        <Label htmlFor={`${id}-lib-fix`}>Library: how to fix it</Label>
        <Textarea id={`${id}-lib-fix`} rows={3} value={draft.remediation} maxLength={6000} disabled={disabled} onChange={(e) => change({ remediation: e.target.value })} />
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" className="accent-neon" checked={read} disabled={disabled} onChange={(e) => setRead(e.target.checked)} />
        I&apos;ve read this and it names no customer
      </label>
      <div className="flex gap-2">
        <Button disabled={disabled || !read || !draft.title.trim()} onClick={() => void save()}>
          Save to the library
        </Button>
        <Button variant="ghost" onClick={() => setDraft(null)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

export function LibraryList({ entries, disabled, act }: { entries: LibraryEntry[]; disabled: boolean; act: LibraryAct }) {
  if (entries.length === 0) return null;
  return (
    <details className="rounded-md border border-cyberborder p-3 text-sm">
      <summary className="cursor-pointer">Finding library ({entries.length})</summary>
      <ul className="mt-2 max-h-72 space-y-1 overflow-y-auto">
        {entries.map((e) => (
          <li key={e.id} className="flex flex-wrap items-center gap-x-3">
            <span>
              [{e.severity}] {e.title}
            </span>
            <Button variant="ghost" size="sm" disabled={disabled} aria-label={`Delete ${e.title} from the library`} onClick={() => void act({ action: "delete", id: e.id }, "Deleted from the library.")}>
              Delete
            </Button>
          </li>
        ))}
      </ul>
    </details>
  );
}
