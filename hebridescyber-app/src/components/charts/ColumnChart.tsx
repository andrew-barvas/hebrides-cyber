"use client";

// Counts over time as columns, split into parts when there is more than one.
// Plain HTML, so it needs no chart library and resizes with its card. Point at
// a column, or focus the chart and use the arrow keys, for that date's numbers;
// "Show as a table" has every one of them.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { Legend } from "./Legend";
import { CHART_TONES, type ChartPart } from "./tones";

export type ChartColumn = { key: string; label: string; values: Readonly<Record<string, number>> };

/** A clean top for the axis, at least the largest total: 1, 2, 4, 6, 8, 10, 20… even above 1, so half of it is whole. */
export function axisTop(max: number): number {
  if (max <= 1) return 1;
  const size = 10 ** Math.floor(Math.log10(max));
  return size * [1, 2, 4, 6, 8, 10].find((step) => step * size >= max && (step * size) % 2 === 0)!;
}

type Props = {
  title: string;
  /** What one column counts, for the table: "Day", "Month". */
  unit: string;
  parts: readonly ChartPart[];
  columns: readonly ChartColumn[];
  /** Off where the page already shows the same numbers in a table. */
  table?: boolean;
};

export function ColumnChart({ title, unit, parts, columns, table = true }: Props) {
  const id = useId();
  const [at, setAt] = useState<number | null>(null);
  const [asTable, setAsTable] = useState(false);
  if (columns.length === 0) return null;

  const total = (c: ChartColumn) => parts.reduce((n, p) => n + (c.values[p.key] ?? 0), 0);
  const top = axisTop(Math.max(...columns.map(total)));
  const last = columns.length - 1;
  const picked = at === null ? null : columns[Math.min(at, last)];
  const spoken = (c: ChartColumn) => `${c.label}: ${parts.map((p) => `${c.values[p.key] ?? 0} ${p.label.toLowerCase()}`).join(", ")}`;

  function onKeyDown(e: React.KeyboardEvent) {
    const from = at ?? last;
    const next = { ArrowLeft: Math.max(0, from - 1), ArrowRight: Math.min(last, from + 1), Home: 0, End: last }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    setAt(next);
  }

  return (
    <figure aria-labelledby={`${id}-title`} className="min-w-0">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <figcaption id={`${id}-title`} className="text-sm font-medium text-cybertext">
          {title}
        </figcaption>
        {table && (
          <Button size="sm" variant="ghost" aria-pressed={asTable} onClick={() => setAsTable((v) => !v)} className="print:hidden">
            {asTable ? "Show as a chart" : "Show as a table"}
          </Button>
        )}
      </div>

      {asTable ? (
        <div className="mt-2 max-h-72 overflow-auto">
          <table className="w-full text-left text-sm text-cybertext">
            <thead className="text-xs text-cybermuted">
              <tr>
                <th scope="col" className="py-1 pr-3 font-medium">{unit}</th>
                {parts.map((p) => (
                  <th key={p.key} scope="col" className="py-1 pr-3 font-medium">{p.label}</th>
                ))}
              </tr>
            </thead>
            <tbody className="tabular-nums">
              {columns.map((c) => (
                <tr key={c.key} className="border-t border-cyberborder">
                  <th scope="row" className="py-1 pr-3 font-normal">{c.label}</th>
                  {parts.map((p) => (
                    <td key={p.key} className="py-1 pr-3">{c.values[p.key] ?? 0}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          {/* Keeps its height, so nothing jumps as columns are pointed at. */}
          <p className="mt-1 mb-2 min-h-8 text-xs text-cybermuted">
            {picked && (
              <>
                <span className="font-medium text-cybertext">{picked.label}</span>
                {parts.map((p) => (
                  <span key={p.key}>
                    {" · "}
                    <span className="font-medium tabular-nums text-cybertext">{picked.values[p.key] ?? 0}</span> {p.label.toLowerCase()}
                  </span>
                ))}
              </>
            )}
          </p>
          <div className="flex gap-2">
            <div className="flex h-36 flex-col justify-between text-right text-[10px] leading-none tabular-nums text-cybermuted" aria-hidden="true">
              <span>{top.toLocaleString("en-GB")}</span>
              {top > 1 && <span>{(top / 2).toLocaleString("en-GB")}</span>}
              <span>0</span>
            </div>
            <div
              role="slider"
              aria-label={`${title}. Use the arrow keys to read each ${unit.toLowerCase()}`}
              aria-valuemin={1}
              aria-valuemax={columns.length}
              aria-valuenow={(at ?? last) + 1}
              aria-valuetext={spoken(columns[at ?? last])}
              tabIndex={0}
              onKeyDown={onKeyDown}
              onFocus={() => setAt((v) => v ?? last)}
              onBlur={() => setAt(null)}
              onPointerLeave={() => setAt(null)}
              className="relative flex h-36 min-w-0 flex-1 items-stretch rounded-sm border-b border-cyberborder focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-neon"
            >
              <span className="pointer-events-none absolute inset-x-0 top-0 border-t border-cyberborder" aria-hidden="true" />
              {top > 1 && <span className="pointer-events-none absolute inset-x-0 top-1/2 border-t border-cyberborder" aria-hidden="true" />}
              {columns.map((c, i) => {
                const shown = parts.filter((p) => (c.values[p.key] ?? 0) > 0);
                return (
                  <div key={c.key} data-column={c.key} onPointerEnter={() => setAt(i)} className={cn("relative flex min-w-0 flex-1 flex-col-reverse items-center", columns.length <= 45 ? "px-px" : "sm:px-px")}>
                    {shown.map((p, n) => (
                      <span
                        key={p.key}
                        className={cn("w-full max-w-6 border-cyberpanel", CHART_TONES[p.tone], n > 0 && "border-b-2", n === shown.length - 1 && "rounded-t", at !== null && at !== i && "opacity-60")}
                        style={{ height: `${((c.values[p.key] ?? 0) / top) * 100}%` }}
                      />
                    ))}
                  </div>
                );
              })}
            </div>
          </div>
          <div className="mt-1 flex justify-between pl-6 text-[10px] text-cybermuted" aria-hidden="true">
            <span>{columns[0].label}</span>
            {last > 0 && <span>{columns[last].label}</span>}
          </div>
          {parts.length > 1 && (
            <div className="mt-2">
              <Legend parts={parts} />
            </div>
          )}
        </>
      )}
    </figure>
  );
}
