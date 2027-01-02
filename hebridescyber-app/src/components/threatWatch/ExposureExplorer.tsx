"use client";

// /dashboard/threats/exposures (docs/THREAT-WATCH.md §3.8): every exposure
// across every threat, with filters, views, sorting, grouping, columns and
// bulk actions. The address bar always holds what's on screen (ids and fixed
// values only), so a link to a list opens that list.

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { ChevronDown, ListFilter } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import type { GroupCount, ListedExposure } from "@/lib/threatWatch/exposureList";
import {
  activeFilterCount,
  COLUMN_LABELS,
  DEFAULT_COLUMNS,
  EXPOSURE_COLUMNS_ALL,
  EXPOSURE_GROUPS,
  EXPOSURE_SORTS,
  filtersToParams,
  GROUP_LABELS,
  parseExposureQuery,
  SORT_LABELS,
  type ExposureColumn,
  type ExposureFilterSet,
  type ExposureGroup,
  type ExposureSort,
  type FilterNames,
  type ViewSpec,
} from "@/lib/threatWatch/filters";
import type { SavedView } from "@/lib/threatWatch/views";
import { cn } from "@/lib/utils";
import { callApi, SELECT_CLASS, withAccount, type Options } from "./api";
import { BulkBar } from "./BulkBar";
import { FilterChips, FilterPanel } from "./ExposureFilters";
import { ExposureRows, type RowContext } from "./ExposureRows";
import { ExposureViews, savedKey, type ViewKey } from "./ExposureViews";

const PLAIN: ViewSpec = { filters: {}, sort: "priority", group: null, columns: DEFAULT_COLUMNS };

const specParams = (s: ViewSpec): URLSearchParams => {
  const p = filtersToParams(s.filters);
  if (s.sort !== "priority") p.set("sort", s.sort);
  if (s.group) p.set("group", s.group);
  if (s.columns.join() !== DEFAULT_COLUMNS.join()) p.set("columns", s.columns.join(","));
  return p;
};
const sameSpec = (a: ViewSpec, b: ViewSpec) => specParams(a).toString() === specParams(b).toString();

/** The list an address asks for. Null when it asks for nothing: then the person's default view opens. */
export function specFromQuery(search: string): { spec: ViewSpec; problem: string | null } | null {
  const params = new URLSearchParams(search);
  params.delete("account");
  const rawColumns = params.get("columns");
  params.delete("columns");
  if (rawColumns === null && [...params.keys()].length === 0) return null;
  const chosen = (rawColumns ?? "").split(",");
  const columns = EXPOSURE_COLUMNS_ALL.filter((c) => chosen.includes(c));
  const parsed = parseExposureQuery(
    // As Next hands a route its query: one value is a string, repeats are a list.
    Object.fromEntries([...new Set(params.keys())].map((k) => [k, params.getAll(k).length > 1 ? params.getAll(k) : (params.get(k) ?? "")]))
  );
  // A link we can't read shows everything and says so, never a filter quietly dropped.
  if (!parsed.ok) return { spec: PLAIN, problem: parsed.error };
  return { spec: { filters: parsed.filters, sort: parsed.sort, group: parsed.group, columns: columns.length > 0 ? columns : DEFAULT_COLUMNS }, problem: null };
}

/** The filter that shows one group's rows. */
function groupFilter(group: ExposureGroup, key: string | null): ExposureFilterSet {
  const k = key ?? "";
  if (group === "threat") return { threat: [k] };
  if (group === "asset") return { asset: k };
  if (group === "owner") return { assignee: k };
  return { tag: [k] };
}

export function ExposureExplorer({ token, account, initialQuery }: { token: string; account?: string; initialQuery: string }) {
  const ids = useId();
  const [start] = useState(() => specFromQuery(initialQuery));
  const [spec, setSpec] = useState<ViewSpec | null>(start?.spec ?? null);
  const [linkProblem, setLinkProblem] = useState<string | null>(start?.problem ?? null);
  const [current, setCurrent] = useState<ViewKey>("");
  const [opened, setOpened] = useState<ViewSpec>(start?.spec ?? PLAIN);
  const [options, setOptions] = useState<Options | null>(null);
  const [views, setViews] = useState<SavedView[] | null>([]);
  const [blocked, setBlocked] = useState<{ code?: string; error: string } | null>(null);
  const [panel, setPanel] = useState<"filters" | "columns" | "tags" | null>(null);
  const [selection, setSelection] = useState<ReadonlyMap<string, ListedExposure>>(new Map());
  const [reloadKey, setReloadKey] = useState(0);
  const [total, setTotal] = useState<number | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [optionsKey, setOptionsKey] = useState(0);

  /** The account whose default view has opened: once only, or renewing the sign-in would put back filters the person had changed. */
  const openedFor = useRef<string | null>(null);

  // What can be chosen, and the saved views, before the list: a default view decides what the list is.
  useEffect(() => {
    let cancelled = false;
    Promise.all([callApi<Options>(token, withAccount("/api/threats/exposures/options", account)), callApi<{ views: SavedView[] }>(token, withAccount("/api/threats/views", account))]).then(([o, v]) => {
      if (cancelled) return;
      if (!o.ok) return setBlocked(o);
      setOptions(o.body);
      setViews(v.ok ? v.body.views : null);
      const first = v.ok ? v.body.views.find((x) => x.isDefault && x.broken === null) : undefined;
      if (start === null && openedFor.current !== (account ?? "")) {
        openedFor.current = account ?? "";
        const next = first ? { filters: first.filters, sort: first.sort, group: first.group, columns: first.columns } : PLAIN;
        setSpec(next);
        setOpened(next);
        if (first) setCurrent(savedKey(first.id));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [token, account, start, attempt]);

  // Tags made or deleted here: read the choices again.
  useEffect(() => {
    if (optionsKey === 0) return;
    let cancelled = false;
    callApi<Options>(token, withAccount("/api/threats/exposures/options", account)).then((o) => {
      if (!cancelled && o.ok) setOptions(o.body);
    });
    return () => {
      cancelled = true;
    };
  }, [optionsKey, token, account]);

  // Keep the address in step, without a page load or a history entry per click.
  useEffect(() => {
    if (!spec) return;
    window.history.replaceState(window.history.state, "", withAccount(window.location.pathname, account, specParams(spec)));
  }, [spec, account]);

  const reload = useCallback(() => setReloadKey((k) => k + 1), []);
  const onSelect = useCallback((rows: ListedExposure[], on: boolean) => {
    setSelection((prev) => {
      const next = new Map(prev);
      for (const r of rows) {
        if (on) next.set(r.id, r);
        else next.delete(r.id);
      }
      return next;
    });
  }, []);
  const columns = spec?.columns ?? DEFAULT_COLUMNS;
  const ctx: RowContext = useMemo(() => ({ token, account, options, columns, selection, onSelect, onChanged: reload }), [token, account, options, columns, selection, onSelect, reload]);

  if (blocked) {
    return blocked.code === "plan_required" ? (
      <Alert title="The exposures list is on Pro">
        <p>
          {blocked.error} The board and your counts stay on every paid plan.{" "}
          <Link href="/pricing" className="text-neon hover:underline">
            Compare plans
          </Link>
        </p>
      </Alert>
    ) : (
      <Alert variant="danger" title="We couldn't load your exposures">
        <p>{blocked.error} Nothing about your systems has changed.</p>
        <Button variant="secondary" size="sm" className="mt-3" onClick={() => { setBlocked(null); setAttempt((a) => a + 1); }}>
          Try again
        </Button>
      </Alert>
    );
  }
  if (!spec) return <Skeleton className="h-64 w-full" aria-busy="true" aria-label="Loading your exposures" />;

  const open = (next: ViewSpec) => {
    setSpec(next);
    setLinkProblem(null);
    // A hidden row must never be acted on: a new list starts with nothing selected.
    if (filtersToParams(next.filters).toString() !== filtersToParams(spec.filters).toString()) setSelection(new Map());
  };
  const names: FilterNames = {
    threats: new Map((options?.threats ?? []).map((t) => [t.slug, t.name])),
    tags: new Map((options?.tags ?? []).map((t) => [t.id, t.name])),
    people: new Map((options?.people ?? []).map((p) => [p.id, p.email ?? p.role])),
    assets: new Map([...selection.values()].map((r) => [r.assetId, r.asset.label])),
  };
  const count = activeFilterCount(spec.filters);
  const toggle = (p: "filters" | "columns" | "tags") => setPanel(panel === p ? null : p);
  const listKey = `${filtersToParams(spec.filters).toString()}|${spec.sort}`;

  return (
    <Card className="space-y-4">
      <ExposureViews
        token={token}
        account={account}
        views={views}
        current={current}
        changed={!sameSpec(spec, opened)}
        spec={spec}
        canShare={options?.rights.act ?? false}
        onViews={setViews}
        onOpen={(key, next) => {
          setCurrent(key);
          setOpened(next);
          setPanel(null);
          open(next);
        }}
      />

      <div className="flex flex-wrap items-end gap-2">
        <Button size="sm" variant="secondary" aria-expanded={panel === "filters"} onClick={() => toggle("filters")}>
          <ListFilter aria-hidden="true" />
          Filters{count > 0 ? ` (${count})` : ""}
        </Button>
        <div>
          <Label htmlFor={`${ids}-sort`}>Sort by</Label>
          <select id={`${ids}-sort`} value={spec.sort} onChange={(e) => open({ ...spec, sort: e.target.value as ExposureSort })} className={`mt-1 ${SELECT_CLASS}`}>
            {EXPOSURE_SORTS.map((s) => (
              <option key={s} value={s}>
                {SORT_LABELS[s]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <Label htmlFor={`${ids}-group`}>Group by</Label>
          <select id={`${ids}-group`} value={spec.group ?? ""} onChange={(e) => open({ ...spec, group: (e.target.value || null) as ExposureGroup | null })} className={`mt-1 ${SELECT_CLASS}`}>
            <option value="">Nothing</option>
            {EXPOSURE_GROUPS.map((g) => (
              <option key={g} value={g}>
                {GROUP_LABELS[g]}
              </option>
            ))}
          </select>
        </div>
        <Button size="sm" variant="secondary" aria-expanded={panel === "columns"} onClick={() => toggle("columns")}>
          Columns
        </Button>
        {options?.rights.manageTags && options.tags && (
          <Button size="sm" variant="secondary" aria-expanded={panel === "tags"} onClick={() => toggle("tags")}>
            Tags
          </Button>
        )}
      </div>

      {panel === "filters" && (
        <FilterPanel
          key={`panel|${listKey}`}
          filters={spec.filters}
          options={options}
          onClose={() => setPanel(null)}
          onApply={(filters) => {
            setPanel(null);
            open({ ...spec, filters });
          }}
        />
      )}
      {panel === "columns" && (
        <fieldset className="rounded-lg border border-cyberborder bg-cyberbg/50 p-4">
          <legend className="sr-only">Columns to show</legend>
          <ul className="grid grid-cols-2 gap-1 sm:grid-cols-4">
            {EXPOSURE_COLUMNS_ALL.map((c) => {
              const on = spec.columns.includes(c);
              return (
                <li key={c}>
                  <label className="inline-flex min-h-7 items-center gap-2 text-sm max-md:min-h-11 text-cybertext">
                    <input
                      type="checkbox"
                      className="size-5 accent-neon"
                      checked={on}
                      // One column stays: a view has to show something.
                      disabled={on && spec.columns.length === 1}
                      onChange={() => {
                        const next = on ? spec.columns.filter((x) => x !== c) : [...spec.columns, c];
                        open({ ...spec, columns: EXPOSURE_COLUMNS_ALL.filter((x): x is ExposureColumn => next.includes(x)) });
                      }}
                    />
                    {COLUMN_LABELS[c]}
                  </label>
                </li>
              );
            })}
          </ul>
        </fieldset>
      )}
      {panel === "tags" && options?.tags && <TagManager token={token} account={account} tags={options.tags} onChanged={() => { setOptionsKey((k) => k + 1); reload(); }} />}

      <FilterChips filters={spec.filters} names={names} onChange={(filters) => open({ ...spec, filters })} />
      {linkProblem && (
        <Alert variant="warning" title="We couldn't read that link's filters">
          {linkProblem} So this is every exposure, not a filtered list.
        </Alert>
      )}
      <p aria-live="polite" className="text-sm text-cybermuted">
        {total === null ? "" : `${total} ${total === 1 ? "exposure" : "exposures"}${count > 0 ? " match" + (total === 1 ? "es" : "") : ""}`}
      </p>

      {spec.group ? (
        <Groups key={`groups|${listKey}|${spec.group}`} spec={spec} group={spec.group} ctx={ctx} names={names} reloadKey={reloadKey} onTotal={setTotal} />
      ) : (
        <ExposureRows key={`rows|${listKey}`} filters={spec.filters} sort={spec.sort} ctx={ctx} reloadKey={reloadKey} label="Your exposures" onTotal={setTotal} />
      )}

      {options && (
        <BulkBar
          token={token}
          account={account}
          options={options}
          selection={selection}
          onKeep={(keep) => setSelection((prev) => new Map([...prev].filter(([id]) => keep.includes(id))))}
          onDone={reload}
        />
      )}
    </Card>
  );
}

type GroupLoad = { state: "loading" } | { state: "ready"; groups: GroupCount[] } | { state: "error"; message: string };
const GROUP_LIMIT = 200;

/** The headings with their counts. A group's rows are read when it's opened. */
function Groups({ spec, group, ctx, names, reloadKey, onTotal }: { spec: ViewSpec; group: ExposureGroup; ctx: RowContext; names: FilterNames; reloadKey: number; onTotal: (n: number | null) => void }) {
  const ids = useId();
  const [load, setLoad] = useState<GroupLoad>({ state: "loading" });
  const [openKeys, setOpenKeys] = useState<ReadonlySet<string>>(new Set());
  const [attempt, setAttempt] = useState(0);
  const { token, account } = ctx;
  const query = filtersToParams(spec.filters).toString();
  useEffect(() => {
    let cancelled = false;
    const params = new URLSearchParams(query);
    params.set("group", group);
    params.set("limit", "1");
    callApi<{ groups: GroupCount[]; total: number | null }>(token, withAccount("/api/threats/exposures", account, params)).then((r) => {
      if (cancelled) return;
      setLoad(r.ok ? { state: "ready", groups: r.body.groups } : { state: "error", message: r.error });
      onTotal(r.ok ? r.body.total : null);
    });
    return () => {
      cancelled = true;
    };
  }, [query, group, token, account, reloadKey, attempt, onTotal]);

  if (load.state === "loading") return <Skeleton className="h-32 w-full" aria-busy="true" aria-label="Loading the groups" />;
  if (load.state === "error") {
    return (
      <Alert variant="danger" title="We couldn't load this list">
        <p>{load.message} Nothing about your systems has changed.</p>
        <Button variant="secondary" size="sm" className="mt-3" onClick={() => { setLoad({ state: "loading" }); setAttempt((a) => a + 1); }}>
          Try again
        </Button>
      </Alert>
    );
  }
  if (load.groups.length === 0) return <p className="text-sm text-cybermuted">Nothing matches. That only covers what our scans and agents can see.</p>;
  const title = (g: GroupCount): string => {
    if (group === "owner") return g.key === "unassigned" || !g.key ? "Unassigned" : (names.people.get(g.key) ?? "Someone no longer on the team");
    if (group === "tag" && g.key === "none") return "No tags";
    return g.label ?? g.key ?? "";
  };
  return (
    <div className="space-y-2">
      <ul className="space-y-2" aria-label={`Exposures by ${GROUP_LABELS[group].toLowerCase()}`}>
        {load.groups.map((g, i) => {
          const key = g.key ?? "";
          const isOpen = openKeys.has(key);
          const facts = [`${g.total} ${g.total === 1 ? "exposure" : "exposures"}`, g.exposed > 0 && `${g.exposed} exposed`, g.possibly > 0 && `${g.possibly} possibly exposed`, g.overdue > 0 && `${g.overdue} overdue`].filter(Boolean).join(", ");
          return (
            <li key={key} className="rounded-lg border border-cyberborder">
              <h2>
                <button
                  type="button"
                  aria-expanded={isOpen}
                  aria-controls={`${ids}-${i}`}
                  onClick={() =>
                    setOpenKeys((prev) => {
                      const next = new Set(prev);
                      if (isOpen) next.delete(key);
                      else next.add(key);
                      return next;
                    })
                  }
                  className="flex min-h-11 w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left focus-visible:outline-2 focus-visible:outline-neon"
                >
                  <span className="min-w-0">
                    <span className="block break-words text-sm font-medium text-cybertext">{title(g)}</span>
                    <span className="block text-xs text-cybermuted">{facts}</span>
                  </span>
                  <ChevronDown className={cn("size-4 shrink-0 text-neon transition-transform", isOpen && "rotate-180")} aria-hidden="true" />
                </button>
              </h2>
              {isOpen && (
                <div id={`${ids}-${i}`} className="border-t border-cyberborder p-3">
                  <ExposureRows filters={{ ...spec.filters, ...groupFilter(group, g.key) }} sort={spec.sort} ctx={ctx} reloadKey={reloadKey} label={title(g)} />
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {load.groups.length >= GROUP_LIMIT && <p className="text-xs text-cybermuted">These are the {GROUP_LIMIT} most urgent groups. Filter the list to see others.</p>}
    </div>
  );
}

function TagManager({ token, account, tags, onChanged }: { token: string; account?: string; tags: Array<{ id: string; name: string }>; onChanged: () => void }) {
  const ids = useId();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const run = async (method: "POST" | "DELETE", path: string, body?: unknown) => {
    setBusy(true);
    setProblem(null);
    const r = await callApi(token, withAccount(path, account), method, body);
    setBusy(false);
    setConfirming(null);
    if (!r.ok) return setProblem(r.error);
    setName("");
    onChanged();
  };
  return (
    <section aria-label="Tags" className="space-y-3 rounded-lg border border-cyberborder bg-cyberbg/50 p-4">
      <p className="text-sm text-cybermuted">Tags group your assets: a department, a site or a client. Select exposures in the list to put one on their assets.</p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void run("POST", "/api/threats/tags", { name: name.trim() });
        }}
      >
        <div>
          <Label htmlFor={`${ids}-name`}>New tag</Label>
          <Input id={`${ids}-name`} value={name} maxLength={40} required autoComplete="off" onChange={(e) => setName(e.target.value)} className="mt-1 h-9 max-md:h-11" />
        </div>
        <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
          Create
        </Button>
      </form>
      {tags.length > 0 && (
        <ul aria-label="Your tags" className="flex flex-wrap gap-2">
          {tags.map((t) => (
            <li key={t.id} className="inline-flex items-center gap-2 rounded-full border border-cyberborder py-0.5 pl-3 pr-1 text-sm text-cybertext">
              {t.name}
              {confirming === t.id ? (
                <>
                  <Button size="sm" variant="danger" disabled={busy} onClick={() => void run("DELETE", `/api/threats/tags/${t.id}`)}>
                    Delete {t.name} everywhere
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setConfirming(null)}>
                    Keep it
                  </Button>
                </>
              ) : (
                <button type="button" aria-label={`Delete the tag ${t.name}`} disabled={busy} onClick={() => setConfirming(t.id)} className="min-h-6 min-w-6 rounded-full max-md:min-h-11 max-md:min-w-11 hover:bg-cybertext/10 focus-visible:outline-2 focus-visible:outline-neon">
                  ×
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {problem && (
        <p role="alert" className="text-sm text-danger">
          {problem}
        </p>
      )}
    </section>
  );
}
