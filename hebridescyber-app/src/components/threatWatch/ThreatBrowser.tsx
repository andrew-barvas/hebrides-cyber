"use client";
// The searchable list on /threats: the automatic entries, then our own
// advisories (docs/superpowers/specs/2026-12-23-exploited-now-design.md). The
// server renders it filtered, so it works before (or without) scripts; after
// that the browser filters, and keeps the filters in the address to share.
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { SeverityBadge } from "@/components/threatWatch/badges";
import type { ThreatSeverity } from "@/lib/threatWatch/catalogue";
import { advisoryDate } from "@/lib/threatWatch/advisoryText";
import {
  activeFilters,
  DAYS_OPTIONS,
  filterItems,
  filterToQuery,
  groupByDay,
  groupByProduct,
  LIKELIHOOD_OPTIONS,
  NO_VULN_FILTER,
  SOURCE_LABELS,
  STATUS_OPTIONS,
  type ItemGroup,
  type ListItem,
  type VulnFilter,
  type VulnSource,
} from "@/lib/threatWatch/vulnFilter";
import { weaknessLabel } from "@/lib/threatWatch/weaknesses";
import { kindById } from "@/lib/threatWatch/vulnKinds";
import { cn } from "@/lib/utils";

/** Loaded after the page: a visitor who only reads never waits for the sign-in code. */
const SavedSearches = dynamic(() => import("./SavedSearches"), { ssr: false });

/** One of our advisories, with what its row shows. */
export type AdvisoryItem = ListItem & { severity: ThreatSeverity; summary: string; retired: boolean };

/** Entries shown before "Show more". */
const PAGE = 60;
const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";
const MUTED = "text-slatedark/70 dark:text-cybermuted";
const HEADING = "scroll-mt-24 text-2xl font-semibold text-slatedark dark:text-cybertext";
const FIELD =
  "h-11 w-full rounded-md border border-slate-300 bg-white px-3 text-sm text-slatedark focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-atlantic/50 dark:border-cyberborder dark:bg-cyberbg dark:text-cybertext dark:focus-visible:ring-neon/50";
const DANGER_PILL = "rounded-full border border-danger/40 px-2 py-0.5 text-xs text-danger";

type Option = { value: string; label: string };

function Select({ label, any, value, options, onChange }: { label: string; any: string; value: string; options: Option[]; onChange: (v: string) => void }) {
  return (
    <label className="block min-w-0">
      <span className={cn("mb-1 block text-xs", MUTED)}>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className={FIELD}>
        <option value="">{any}</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

/** The values present in the list, by label, so no option can only ever come up empty. */
function present(values: Array<string | null>, label: (v: string) => string): Option[] {
  return [...new Set(values.filter((v): v is string => Boolean(v)))].map((v) => ({ value: v, label: label(v) })).sort((a, b) => a.label.localeCompare(b.label, "en-GB"));
}

/** The kind of flaw, or the rest of its official name when it fits no kind. An entry with neither says so. */
function flaw(i: ListItem): string {
  if (i.kind !== "other") return kindById(i.kind).label;
  const rest = i.name.replace(`${i.product} `, "").replace(/ ?vulnerability$/i, "");
  return rest || "Type not given";
}

function Group({ group, dated }: { group: ItemGroup; dated: boolean }) {
  const top = Math.max(...group.items.map((i) => i.score ?? 0));
  return (
    <li className="border-b border-slate-200 py-3 dark:border-cyberborder">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-semibold text-slatedark dark:text-cybertext">{group.product}</span>
        {group.items.some((i) => i.exploited) && <span className={DANGER_PILL}>Being exploited</span>}
        {group.items.some((i) => i.ransomware) && <span className={DANGER_PILL}>Used in ransomware</span>}
        {top > 0 && <span className="rounded-full border border-warning/40 px-2 py-0.5 text-xs text-warning">Severity {top.toFixed(1)}</span>}
      </div>
      <ul className="mt-1">
        {group.items.map((i) => (
          <li key={i.key} className="flex flex-wrap items-baseline gap-x-3">
            <Link href={i.href} prefetch={false} className={cn("inline-block py-1 font-mono text-sm", LINK)}>
              {i.cves[0]}
            </Link>
            <span className={cn("text-sm", MUTED)}>
              {flaw(i)}
              {dated && `, ${advisoryDate(i.date)}`}
            </span>
          </li>
        ))}
      </ul>
    </li>
  );
}

function AdvisoryRow({ a }: { a: AdvisoryItem }) {
  return (
    <li className="border-b border-slate-200 py-4 dark:border-cyberborder">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <SeverityBadge severity={a.severity} />
        {a.exploited && <span className={DANGER_PILL}>Known exploited</span>}
        <span className="font-mono text-xs text-slatedark/60 dark:text-cybermuted">{advisoryDate(a.date)}</span>
      </div>
      <Link href={a.href} className="mt-1 block text-lg font-semibold text-slatedark hover:text-atlantic dark:text-cybertext dark:hover:text-neon">
        {a.name}
      </Link>
      <p className="mt-1 text-slatedark/80 dark:text-cybermuted">{a.summary}</p>
    </li>
  );
}

export default function ThreatBrowser({
  items,
  advisories,
  initial,
  today,
  children,
}: {
  /** Null while the automatic list is off or has never run. */
  items: ListItem[] | null;
  advisories: AdvisoryItem[];
  initial: VulnFilter;
  /** YYYY-MM-DD, from the server. */
  today: string;
  /** Where the list comes from and when it was last checked. */
  children?: React.ReactNode;
}) {
  const [filter, setFilter] = useState(initial);
  const [shown, setShown] = useState(PAGE);
  const touched = useRef(false);
  const set = (change: Partial<VulnFilter>) => {
    touched.current = true;
    setFilter((f) => ({ ...f, ...change }));
    setShown(PAGE);
  };
  // Typing stays quick while a long list catches up.
  const applied = useDeferredValue(filter);

  useEffect(() => {
    if (!touched.current) return;
    const t = setTimeout(() => window.history.replaceState(window.history.state, "", `${window.location.pathname}${filterToQuery(filter)}`), 300);
    return () => clearTimeout(t);
  }, [filter]);

  const everything = useMemo(() => [...(items ?? []), ...advisories], [items, advisories]);
  const options = useMemo(
    () => ({
      source: present(everything.flatMap((i) => i.sources), (v) => SOURCE_LABELS[v as VulnSource]),
      kind: present(everything.map((i) => i.kind), (v) => kindById(v).label),
      cwe: present(everything.flatMap((i) => i.cwes), weaknessLabel).sort((a, b) => Number(a.value.slice(4)) - Number(b.value.slice(4))),
      vendor: present(everything.map((i) => i.vendor), (v) => v),
    }),
    [everything]
  );
  const { items: found, close } = useMemo(() => filterItems<ListItem | AdvisoryItem>(everything, applied, today), [everything, applied, today]);
  const ours = found.filter((i): i is AdvisoryItem => "retired" in i);
  const auto = found.filter((i) => !("retired" in i));
  const published = ours.filter((a) => !a.retired);
  const retired = ours.filter((a) => a.retired);
  const active = activeFilters(filter);
  const visible = auto.slice(0, shown);
  const nothing = active > 0 && found.length === 0;

  return (
    <>
      <form role="search" aria-label="Filter threats" className="mt-8" onSubmit={(e) => e.preventDefault()}>
        <label className="relative block">
          <span className="sr-only">Search by product, vendor, CVE or type of flaw</span>
          <Search className={cn("pointer-events-none absolute top-3.5 left-3 size-4", MUTED)} aria-hidden="true" />
          <input
            type="search"
            name="q"
            value={filter.q}
            onChange={(e) => set({ q: e.target.value })}
            placeholder="Search products, vendors or CVEs"
            autoComplete="off"
            className={cn(FIELD, "pl-9")}
          />
        </label>
        <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-3">
          <Select label="Status" any="Any status" value={filter.status} options={STATUS_OPTIONS} onChange={(status) => set({ status })} />
          <Select label="Vendor" any="Any vendor" value={filter.vendor} options={options.vendor} onChange={(vendor) => set({ vendor })} />
          <Select label="Type of flaw" any="Any type" value={filter.kind} options={options.kind} onChange={(kind) => set({ kind })} />
          {options.cwe.length > 0 && <Select label="Weakness" any="Any weakness" value={filter.cwe} options={options.cwe} onChange={(cwe) => set({ cwe })} />}
          {everything.some((i) => i.epss !== null) && <Select label="Likely to be attacked" any="Any likelihood" value={filter.likelihood} options={LIKELIHOOD_OPTIONS} onChange={(likelihood) => set({ likelihood })} />}
          <Select label="Date" any="Any date" value={filter.days} options={DAYS_OPTIONS} onChange={(days) => set({ days })} />
          <Select label="Source" any="Any source" value={filter.source} options={options.source} onChange={(source) => set({ source })} />
          <Select label="Order" any="Newest first" value={filter.sort} options={[{ value: "name", label: "Product A to Z" }]} onChange={(sort) => set({ sort })} />
        </div>
        {filter.likelihood && (
          <p className={cn("mt-3 text-sm", MUTED)}>
            By FIRST&apos;s EPSS score: the chance that attackers anywhere use the flaw in the next 30 days. It isn&apos;t your own chance of being attacked.
          </p>
        )}
        <div className="mt-3 flex min-h-9 flex-wrap items-center gap-x-4 gap-y-1 text-sm">
          <p role="status" className={MUTED}>
            {found.length} {found.length === 1 ? "result" : "results"}
            {close && `. Nothing matches "${applied.q.trim()}" exactly, so these are close matches`}
          </p>
          {active > 0 && (
            <button type="button" onClick={() => set({ ...NO_VULN_FILTER, sort: filter.sort })} className={cn("py-1", LINK)}>
              Clear filters
            </button>
          )}
        </div>
      </form>
      <SavedSearches filter={filter} />

      {nothing && <p className={cn("mt-8", MUTED)}>Nothing matches. Try fewer filters, or a shorter search.</p>}

      {items && !nothing && (active === 0 || auto.length > 0) && (
        <section aria-labelledby="latest" className="mt-8">
          <h2 id="latest" className={HEADING}>
            Latest vulnerabilities
          </h2>
          {children}
          {auto.length > 0 && (
            <p className={cn("mt-2 text-sm", MUTED)}>
              Download {active === 0 ? "the list" : "these results"}:{" "}
              {(["csv", "json"] as const).map((f, i) => (
                <span key={f}>
                  {i > 0 && " · "}
                  <a href={`/threats/list.${f}${filterToQuery(filter)}`} className="text-atlantic underline-offset-2 hover:underline dark:text-neon">
                    {f.toUpperCase()}
                  </a>
                </span>
              ))}
            </p>
          )}
          {auto.length === 0 && <p className={cn("mt-6", MUTED)}>Nothing new to show.</p>}
          {applied.sort === "name" ? (
            <ul className="mt-6">
              {groupByProduct(visible).map((g) => (
                <Group key={g.product} group={g} dated />
              ))}
            </ul>
          ) : (
            groupByDay(visible).map((day) => (
              <div key={day.date} className="mt-8">
                <h3 id={`added-${day.date}`} className="scroll-mt-24 border-b border-slate-200 pb-2 text-base font-semibold text-slatedark dark:border-cyberborder dark:text-cybertext">
                  {advisoryDate(day.date)}
                </h3>
                <ul>
                  {day.groups.map((g) => (
                    <Group key={g.product} group={g} dated={false} />
                  ))}
                </ul>
              </div>
            ))
          )}
          {auto.length > shown && (
            <Button type="button" variant="secondary" className="mt-6" onClick={() => setShown((n) => n + PAGE)}>
              Show more ({auto.length - shown} left)
            </Button>
          )}
        </section>
      )}

      {!nothing && (active === 0 || published.length > 0) && (
        <section aria-labelledby="our-advisories" className="mt-12">
          <h2 id="our-advisories" className={HEADING}>
            Our advisories
          </h2>
          <p className="mt-2 text-slatedark/80 dark:text-cybermuted">Written and reviewed by us, with what to do about each.</p>
          <ul className="mt-4">
            {published.map((a) => (
              <AdvisoryRow key={a.key} a={a} />
            ))}
          </ul>
          {published.length === 0 && <p className={cn("mt-4", MUTED)}>No advisories yet.</p>}
        </section>
      )}

      {retired.length > 0 && (
        <section aria-labelledby="retired" className="mt-12">
          <h2 id="retired" className="text-xl font-semibold text-slatedark dark:text-cybertext">
            No longer tracked
          </h2>
          <ul className="mt-2">
            {retired.map((a) => (
              <AdvisoryRow key={a.key} a={a} />
            ))}
          </ul>
        </section>
      )}
    </>
  );
}
