import { cn } from "@/lib/utils";
import { CHART_TONES, type ChartPart } from "./tones";

export function Legend({ parts }: { parts: readonly ChartPart[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-cybermuted">
      {parts.map((p) => (
        <li key={p.key} className="flex items-center gap-1.5">
          <span className={cn("size-2.5 rounded-sm print:border print:border-cybertext", CHART_TONES[p.tone])} aria-hidden="true" />
          {p.label}
        </li>
      ))}
    </ul>
  );
}
