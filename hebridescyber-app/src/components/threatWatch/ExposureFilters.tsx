"use client";

// The exposures page's filter panel and its chips (docs/THREAT-WATCH.md §3.8,
// §13). Plain form controls, so it works by keyboard and on a phone. Nothing
// is fetched until "Apply filters": the list doesn't jump while someone is
// still choosing. The values are filters.ts's, and the server checks them.

import { useId, useState } from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { CRITICALITIES, ENVIRONMENTS } from "@/lib/targetCriticality";
import {
  CRITICALITY_LABELS,
  DEADLINE_LABELS,
  DEADLINES,
  describeFilters,
  ENVIRONMENT_LABELS,
  MAX_FILTER_VALUES,
  parseFilters,
  WORK_STATUS_FILTERS,
  workStatusLabel,
  type ExposureFilterSet,
  type FilterNames,
} from "@/lib/threatWatch/filters";
import { ASSET_KIND_LABELS, ASSET_KINDS, CONFIDENCE_LABELS, CONFIDENCES, VERDICT_LABELS, VERDICTS } from "@/lib/threatWatch/reasons";
import { SELECT_CLASS, type Options } from "./api";

type Choice = { value: string; label: string };
type ListKey = "threat" | "verdict" | "confidence" | "status" | "asset_kind" | "tag" | "criticality" | "environment" | "deadline";

const choices = <T extends string>(values: readonly T[], label: (v: T) => string): Choice[] => values.map((v) => ({ value: v, label: label(v) }));

const FIXED: Array<{ key: ListKey; legend: string; items: Choice[] }> = [
  { key: "verdict", legend: "Verdict", items: choices(VERDICTS, (v) => VERDICT_LABELS[v]) },
  { key: "status", legend: "Status", items: choices(WORK_STATUS_FILTERS, workStatusLabel) },
  { key: "deadline", legend: "Deadline", items: choices(DEADLINES, (v) => DEADLINE_LABELS[v]) },
  { key: "confidence", legend: "Confidence", items: choices(CONFIDENCES, (v) => CONFIDENCE_LABELS[v]) },
  { key: "asset_kind", legend: "Asset type", items: choices(ASSET_KINDS, (v) => ASSET_KIND_LABELS[v]) },
  { key: "criticality", legend: "Criticality", items: choices([...CRITICALITIES].reverse(), (v) => CRITICALITY_LABELS[v]) },
  { key: "environment", legend: "Environment", items: choices([...ENVIRONMENTS, "none"] as const, (v) => ENVIRONMENT_LABELS[v]) },
];

function CheckGroup({ legend, items, value, onChange, unread }: { legend: string; items: Choice[]; value: readonly string[]; onChange: (next: string[]) => void; unread?: string }) {
  const ids = useId();
  return (
    <fieldset className="min-w-0">
      <legend className="text-sm font-medium text-cybertext">{legend}</legend>
      {unread ? (
        <p className="mt-1 text-xs text-warning">{unread}</p>
      ) : (
        <ul className="mt-1 max-h-48 space-y-1 overflow-y-auto pr-1 max-md:max-h-72">
          {items.map((item, i) => (
            <li key={item.value} className="flex min-h-7 items-center gap-2 max-md:min-h-11">
              <input
                id={`${ids}-${i}`}
                type="checkbox"
                className="size-5 shrink-0 accent-neon"
                checked={value.includes(item.value)}
                onChange={(e) => onChange(e.target.checked ? [...value, item.value] : value.filter((v) => v !== item.value))}
              />
              <label htmlFor={`${ids}-${i}`} className="flex min-w-0 grow items-center py-0.5 text-sm wrap-anywhere text-cybertext max-md:min-h-11">
                {item.label}
              </label>
            </li>
          ))}
        </ul>
      )}
    </fieldset>
  );
}

const COULDNT = "We couldn't load this list. Reload the page to filter by it.";

export function FilterPanel({ filters, options, onApply, onClose }: { filters: ExposureFilterSet; options: Options | null; onApply: (f: ExposureFilterSet) => void; onClose: () => void }) {
  const ids = useId();
  // Loose while being edited; filters.ts decides on submit, as the server does.
  const [draft, setDraft] = useState<Record<string, unknown>>(() => ({ ...filters }));
  const [problem, setProblem] = useState<string | null>(null);
  const set = (key: string, value: unknown) => setDraft((d) => ({ ...d, [key]: value }));
  const listOf = (key: ListKey) => (Array.isArray(draft[key]) ? (draft[key] as string[]) : []);
  const text = (key: string) => (typeof draft[key] === "string" ? (draft[key] as string) : "");

  const group = (key: ListKey, legend: string, items: Choice[], unread?: string) => (
    <CheckGroup key={key} legend={legend} items={items} value={listOf(key)} onChange={(v) => set(key, v)} unread={unread} />
  );

  return (
    <form
      aria-label="Filters"
      className="space-y-5 rounded-lg border border-cyberborder bg-cyberbg/50 p-4"
      onSubmit={(e) => {
        e.preventDefault();
        const used = Object.fromEntries(Object.entries(draft).filter(([, v]) => v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0)));
        const tooMany = Object.values(used).some((v) => Array.isArray(v) && v.length > MAX_FILTER_VALUES);
        const parsed = parseFilters(used);
        if (!parsed.ok) return setProblem(tooMany ? `Choose at most ${MAX_FILTER_VALUES} in each list.` : parsed.error);
        setProblem(null);
        onApply(parsed.filters);
      }}
    >
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <Label htmlFor={`${ids}-q`}>Asset name starts with</Label>
          <Input id={`${ids}-q`} value={text("q")} maxLength={100} autoComplete="off" onChange={(e) => set("q", e.target.value)} className="mt-1 h-9 max-md:h-11" />
        </div>
        <div>
          <Label htmlFor={`${ids}-owner`}>Owner</Label>
          <select id={`${ids}-owner`} value={text("assignee")} onChange={(e) => set("assignee", e.target.value)} className={`mt-1 ${SELECT_CLASS}`}>
            <option value="">Anyone</option>
            <option value="me">Me</option>
            <option value="unassigned">Unassigned</option>
            {(options?.people ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.email ?? p.role}
              </option>
            ))}
          </select>
        </div>
        <div>
          <Label htmlFor={`${ids}-kev`}>CISA&apos;s exploited list (KEV)</Label>
          <select id={`${ids}-kev`} value={draft.kev === undefined ? "" : draft.kev ? "yes" : "no"} onChange={(e) => set("kev", e.target.value === "" ? undefined : e.target.value === "yes")} className={`mt-1 ${SELECT_CLASS}`}>
            <option value="">Any</option>
            <option value="yes">Listed</option>
            <option value="no">Not listed</option>
          </select>
        </div>
        <div>
          <Label htmlFor={`${ids}-epss`}>EPSS at least (%)</Label>
          <Input
            id={`${ids}-epss`}
            type="number"
            min={0}
            max={100}
            step="any"
            inputMode="decimal"
            value={typeof draft.min_epss === "number" ? String(Math.round(draft.min_epss * 1e6) / 1e4) : ""}
            onChange={(e) => set("min_epss", e.target.value === "" ? undefined : Number(e.target.value) / 100)}
            className="mt-1 h-9 max-md:h-11"
          />
        </div>
        <div>
          <Label htmlFor={`${ids}-from`}>First seen from</Label>
          <Input id={`${ids}-from`} type="date" value={text("first_seen_from")} onChange={(e) => set("first_seen_from", e.target.value)} className="mt-1 h-9 max-md:h-11" />
        </div>
        <div>
          <Label htmlFor={`${ids}-to`}>First seen to</Label>
          <Input id={`${ids}-to`} type="date" value={text("first_seen_to")} onChange={(e) => set("first_seen_to", e.target.value)} className="mt-1 h-9 max-md:h-11" />
        </div>
      </div>
      <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {group("threat", "Threat", (options?.threats ?? []).map((t) => ({ value: t.slug, label: t.name })), options && options.threats === null ? COULDNT : undefined)}
        {FIXED.map((g) => group(g.key, g.legend, g.items))}
        {group("tag", "Tag", [...(options?.tags ?? []).map((t) => ({ value: t.id, label: t.name })), { value: "none", label: "No tags" }], options && options.tags === null ? COULDNT : undefined)}
      </div>
      {problem && (
        <p role="alert" className="text-sm text-danger">
          {problem}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm">
          Apply filters
        </Button>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
    </form>
  );
}

/** What is filtered, always in view, each one removable. */
export function FilterChips({ filters, names, onChange }: { filters: ExposureFilterSet; names: FilterNames; onChange: (f: ExposureFilterSet) => void }) {
  const chips = describeFilters(filters, names);
  if (chips.length === 0) return null;
  return (
    <ul aria-label="Filters in use" className="flex flex-wrap items-center gap-2">
      {chips.map((c) => (
        <li key={c.key} className="inline-flex max-w-full items-center gap-1 rounded-full border border-cyberborder bg-cyberbg py-0.5 pl-3 pr-1 text-xs text-cybertext">
          <span className="min-w-0 break-words">{c.text}</span>
          <button
            type="button"
            aria-label={`Remove filter: ${c.text}`}
            onClick={() => {
              const next = { ...filters };
              delete next[c.key];
              onChange(next);
            }}
            className="inline-flex size-6 shrink-0 max-md:size-11 items-center justify-center rounded-full hover:bg-cybertext/10 focus-visible:outline-2 focus-visible:outline-neon"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </li>
      ))}
      <li>
        <Button size="sm" variant="ghost" onClick={() => onChange({})}>
          Clear all
        </Button>
      </li>
    </ul>
  );
}
