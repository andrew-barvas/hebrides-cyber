// Threat Watch's severity and verdict badges, shared by the board, "Am I
// affected?" and the scan report's Threat Watch section. Kept apart from
// those components so a page that only needs a badge doesn't bundle a whole
// board. An icon and a word each, never colour alone (WCAG 1.4.1).
import { CircleHelp, EyeOff, OctagonAlert, ShieldAlert, TriangleAlert } from "lucide-react";
import type { ThreatSeverity } from "@/lib/threatWatch/catalogue";
import type { Verdict } from "@/lib/threatWatch/reasons";
import { cn } from "@/lib/utils";

const SEVERITY: Record<ThreatSeverity, { label: string; icon: typeof ShieldAlert; className: string }> = {
  critical: { label: "Critical", icon: OctagonAlert, className: "border-danger/40 bg-danger/10 text-danger" },
  high: { label: "High", icon: TriangleAlert, className: "border-warning/40 bg-warning/10 text-warning" },
  medium: { label: "Medium", icon: ShieldAlert, className: "border-cyberborder bg-cyberbg text-cybertext" },
};

export function SeverityBadge({ severity }: { severity: ThreatSeverity }) {
  const s = SEVERITY[severity];
  const Icon = s.icon;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold", s.className)}>
      <Icon className="size-3.5" aria-hidden="true" />
      <span>
        <span className="sr-only">Severity: </span>
        {s.label}
      </span>
    </span>
  );
}

const VERDICT_STYLE: Record<Verdict, { icon: typeof OctagonAlert; className: string }> = {
  exposed: { icon: OctagonAlert, className: "border-danger/40 bg-danger/10 text-danger" },
  possibly_exposed: { icon: TriangleAlert, className: "border-warning/40 bg-warning/10 text-warning" },
  not_seen: { icon: EyeOff, className: "border-cyberborder bg-cyberbg text-cybertext" },
  error: { icon: CircleHelp, className: "border-cyberborder bg-cyberbg text-cybermuted" },
};

export function VerdictBadge({ verdict, label }: { verdict: Verdict; label: string }) {
  const s = VERDICT_STYLE[verdict];
  const Icon = s.icon;
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold", s.className)}>
      <Icon className="size-3.5" aria-hidden="true" />
      {label}
    </span>
  );
}
