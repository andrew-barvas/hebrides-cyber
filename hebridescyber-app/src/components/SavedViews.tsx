"use client";

// The view picker over a list: starter views, the person's own and the team's
// shared ones, and saving the list as it is now. Used by the exposures list
// (threatWatch/ExposureViews.tsx), the findings list (FindingsExplorer.tsx) and
// the asset register (assetRegister/AssetRegister.tsx).

import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { SavedViewBase } from "@/lib/savedViews";
import { callApi, SELECT_CLASS, withAccount } from "./threatWatch/api";

/** "saved:<id>", "starter:<key>" or "" for a list that isn't a view. */
export type ViewKey = string;
export const savedKey = (id: string): ViewKey => `saved:${id}`;

type Props<Spec, View> = {
  /** Where views are kept, e.g. /api/threats/views. */
  api: string;
  /** What the plain list is called, e.g. "All exposures". */
  allLabel: string;
  starters: ReadonlyArray<Spec & { key: string; name: string }>;
  /** Only what a view remembers, from a view or a list. */
  specOf: (from: Spec) => Spec;
  /** The list as it is now, with nothing filtered. */
  cleared: (spec: Spec) => Spec;
  token: string;
  account?: string;
  /** Null when they couldn't be read. */
  views: View[] | null;
  current: ViewKey;
  /** The list differs from the view it started from. */
  changed: boolean;
  spec: Spec;
  canShare: boolean;
  onOpen: (key: ViewKey, spec: Spec) => void;
  onViews: (views: View[]) => void;
};

export function SavedViews<Spec extends object, View extends SavedViewBase & Spec>({ api, allLabel, starters, specOf, cleared, token, account, views, current, changed, spec, canShare, onOpen, onViews }: Props<Spec, View>) {
  const ids = useId();
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState("");
  const [shared, setShared] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [confirming, setConfirming] = useState<string | null>(null);
  const list = views ?? [];
  const view = list.find((v) => savedKey(v.id) === current) ?? null;

  const replace = (v: View) => {
    // One default each: the server cleared the old one.
    const rest = list.filter((x) => x.id !== v.id).map((x) => (v.isDefault && x.mine ? { ...x, isDefault: false } : x));
    onViews([...rest, v].sort((a, b) => a.name.localeCompare(b.name)));
  };
  const change = async (method: "POST" | "PATCH", path: string, body: unknown, done: string): Promise<View | null> => {
    setBusy(true);
    setProblem(null);
    setNotice("");
    const r = await callApi<{ view: View }>(token, withAccount(path, account), method, body);
    setBusy(false);
    if (!r.ok) {
      setProblem(r.error);
      return null;
    }
    replace(r.body.view);
    setNotice(done);
    return r.body.view;
  };
  const update = (v: View, body: unknown, done: string) => change("PATCH", `${api}/${v.id}`, body, done);
  const remove = async (v: View) => {
    setBusy(true);
    setProblem(null);
    const r = await callApi(token, withAccount(`${api}/${v.id}`, account), "DELETE");
    setBusy(false);
    setConfirming(null);
    if (!r.ok) return setProblem(r.error);
    onViews(list.filter((x) => x.id !== v.id));
    onOpen("", spec);
    setNotice(`Deleted ${v.name}.`);
  };

  const group = (label: string, items: View[]) =>
    items.length > 0 && (
      <optgroup label={label}>
        {items.map((v) => (
          <option key={v.id} value={savedKey(v.id)} disabled={v.broken !== null}>
            {v.name}
            {v.isDefault ? " (default)" : ""}
            {v.broken ? " (needs updating)" : ""}
          </option>
        ))}
      </optgroup>
    );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-56 max-w-full">
          <Label htmlFor={`${ids}-view`}>View</Label>
          <select
            id={`${ids}-view`}
            value={current}
            className={`mt-1 ${SELECT_CLASS}`}
            onChange={(e) => {
              setProblem(null);
              setNotice("");
              setConfirming(null);
              const key = e.target.value;
              const starter = starters.find((s) => `starter:${s.key}` === key);
              const saved = list.find((v) => savedKey(v.id) === key);
              const next = starter ?? saved;
              onOpen(key, next ? specOf(next) : cleared(spec));
            }}
          >
            <option value="">{allLabel}</option>
            <optgroup label="Starter views">
              {starters.map((s) => (
                <option key={s.key} value={`starter:${s.key}`}>
                  {s.name}
                </option>
              ))}
            </optgroup>
            {group("Yours", list.filter((v) => v.mine))}
            {group("Shared with the team", list.filter((v) => !v.mine))}
          </select>
        </div>
        {view?.canEdit && changed && (
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void update(view, specOf(spec), `Saved the changes to ${view.name}.`).then((v) => v && onOpen(current, spec))}>
            Save changes
          </Button>
        )}
        <Button size="sm" variant="secondary" disabled={busy || views === null} aria-expanded={saving} onClick={() => setSaving((s) => !s)}>
          Save as a view
        </Button>
        {view?.mine && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void update(view, { is_default: !view.isDefault }, view.isDefault ? "This page opens on the plain list again." : `This page now opens on ${view.name}.`)}>
            {view.isDefault ? "Stop opening here" : "Open here by default"}
          </Button>
        )}
        {view?.mine && canShare && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void update(view, { shared: !view.shared }, view.shared ? "Only you can see this view now." : "Everyone on the account can use this view now.")}>
            {view.shared ? "Stop sharing" : "Share with the team"}
          </Button>
        )}
        {view?.canEdit &&
          (confirming === view.id ? (
            <>
              <Button size="sm" variant="danger" disabled={busy} onClick={() => void remove(view)}>
                Delete {view.name}
                {view.shared ? " for everyone" : ""}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setConfirming(null)}>
                Keep it
              </Button>
            </>
          ) : (
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setConfirming(view.id)}>
              Delete view
            </Button>
          ))}
      </div>
      {saving && (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void change("POST", api, { name: name.trim(), shared, ...specOf(spec) }, `Saved ${name.trim()}.`).then((v) => {
              if (!v) return;
              setSaving(false);
              setName("");
              setShared(false);
              onOpen(savedKey(v.id), spec);
            });
          }}
        >
          <div className="min-w-48">
            <Label htmlFor={`${ids}-name`}>Name</Label>
            <Input id={`${ids}-name`} value={name} maxLength={80} required autoComplete="off" onChange={(e) => setName(e.target.value)} className="mt-1 h-9 max-md:h-11" />
          </div>
          {canShare && (
            <label className="inline-flex min-h-9 items-center max-md:min-h-11 gap-2 text-sm text-cybertext">
              <input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} className="size-5 accent-neon" />
              Share with the team
            </label>
          )}
          <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
            Save
          </Button>
        </form>
      )}
      {views === null && <p className="text-xs text-warning">We couldn&apos;t load your saved views. Reload the page to see them.</p>}
      <p role="status" className={notice ? "text-sm text-cybertext" : "sr-only"}>
        {notice}
      </p>
      {problem && (
        <p role="alert" className="text-sm text-danger">
          {problem}
        </p>
      )}
    </div>
  );
}
