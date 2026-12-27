import { cn } from "@/lib/utils";
import { CHART_TONES, type ChartPart } from "./tones";

/** One whole split into parts: a thin bar whose accessible name gives every number. */
export function SplitBar({ label, parts, values, className }: { label: string; parts: readonly ChartPart[]; values: Record<string, number>; className?: string }) {
  const shown = parts.filter((p) => (values[p.key] ?? 0) > 0);
  const text = shown.map((p) => `${values[p.key]} ${p.label.toLowerCase()}`).join(", ") || "none";
  return (
    <div role="img" aria-label={`${label}: ${text}`} title={text} className={cn("flex h-2 gap-0.5 overflow-hidden rounded-full", className)}>
      {shown.map((p) => (
        <span key={p.key} className={cn("min-w-1", CHART_TONES[p.tone])} style={{ flexGrow: values[p.key], flexBasis: 0 }} />
      ))}
    </div>
  );
}
