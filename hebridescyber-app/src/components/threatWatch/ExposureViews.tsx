"use client";

// Views of the exposures list (docs/THREAT-WATCH.md §3.8): the starter views,
// the person's own and the team's shared ones, and saving the list as it is
// now. Filters, sort, grouping and columns travel together.

import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { STARTER_VIEWS, type ViewSpec } from "@/lib/threatWatch/filters";
import type { SavedView } from "@/lib/threatWatch/views";
import { callApi, SELECT_CLASS, withAccount } from "./api";

/** "saved:<id>", "starter:<key>" or "" for a list that isn't a view. */
export type ViewKey = string;
export const savedKey = (id: string): ViewKey => `saved:${id}`;

export const viewBody = (s: ViewSpec) => ({ filters: s.filters, sort: s.sort, group: s.group, columns: s.columns });

type Props = {
  token: string;
  account?: string;
  /** Null when they couldn't be read. */
  views: SavedView[] | null;
  current: ViewKey;
  /** The list differs from the view it started from. */
  changed: boolean;
  spec: ViewSpec;
  canShare: boolean;
  onOpen: (key: ViewKey, spec: ViewSpec) => void;
  onViews: (views: SavedView[]) => void;
};

export function ExposureViews({ token, account, views, current, changed, spec, canShare, onOpen, onViews }: Props) {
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

  const replace = (v: SavedView) => {
    // One default each: the server cleared the old one.
    const rest = list.filter((x) => x.id !== v.id).map((x) => (v.isDefault && x.mine ? { ...x, isDefault: false } : x));
    onViews([...rest, v].sort((a, b) => a.name.localeCompare(b.name)));
  };
  const change = async (method: "POST" | "PATCH", path: string, body: unknown, done: string): Promise<SavedView | null> => {
    setBusy(true);
    setProblem(null);
    setNotice("");
    const r = await callApi<{ view: SavedView }>(token, withAccount(path, account), method, body);
    setBusy(false);
    if (!r.ok) {
      setProblem(r.error);
      return null;
    }
    replace(r.body.view);
    setNotice(done);
    return r.body.view;
  };
  const update = (v: SavedView, body: unknown, done: string) => change("PATCH", `/api/threats/views/${v.id}`, body, done);
  const remove = async (v: SavedView) => {
    setBusy(true);
    setProblem(null);
    const r = await callApi(token, withAccount(`/api/threats/views/${v.id}`, account), "DELETE");
    setBusy(false);
    setConfirming(null);
    if (!r.ok) return setProblem(r.error);
    onViews(list.filter((x) => x.id !== v.id));
    onOpen("", spec);
    setNotice(`Deleted ${v.name}.`);
  };

  const group = (label: string, items: SavedView[]) =>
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
              const starter = STARTER_VIEWS.find((s) => `starter:${s.key}` === key);
              const saved = list.find((v) => savedKey(v.id) === key);
              const next = starter ?? saved;
              onOpen(key, next ? { filters: next.filters, sort: next.sort, group: next.group, columns: next.columns } : { ...spec, filters: {}, group: null });
            }}
          >
            <option value="">All exposures</option>
            <optgroup label="Starter views">
              {STARTER_VIEWS.map((s) => (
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
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void update(view, viewBody(spec), `Saved the changes to ${view.name}.`)}>
            Save changes
          </Button>
        )}
        <Button size="sm" variant="secondary" disabled={busy || views === null} aria-expanded={saving} onClick={() => setSaving((s) => !s)}>
          Save as a view
        </Button>
        {view?.mine && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void update(view, { is_default: !view.isDefault }, view.isDefault ? "This page opens on all exposures again." : `This page now opens on ${view.name}.`)}>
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
            void change("POST", "/api/threats/views", { name: name.trim(), shared, ...viewBody(spec) }, `Saved ${name.trim()}.`).then((v) => {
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
