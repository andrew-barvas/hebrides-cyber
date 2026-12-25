// "Look at this again": an optional end date for accepting a finding. When it
// passes, the finding is open again; the weekly email warns first
// (src/lib/decisionExpiry.ts).
import { useId } from "react";
import { Label } from "@/components/ui/input";
import { REVIEW_PRESET_DAYS, type TriageState } from "@/lib/findingTriage";

/** Only these can need another look. A snooze has its own date, and a false positive stays false. */
export const canHaveReviewDate = (state: TriageState | null) => state === "accepted_risk" || state === "not_applicable";

export function ReviewDateField({ value, onChange }: { value: number | null; onChange: (days: number | null) => void }) {
  const id = useId();
  return (
    <div className="max-w-xs space-y-1.5">
      <Label htmlFor={id}>Look at this again</Label>
      <select
        id={id}
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}
        className="w-full rounded-lg border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext focus-visible:outline-2 focus-visible:outline-neon max-md:min-h-11"
      >
        <option value="">No end date</option>
        {REVIEW_PRESET_DAYS.map((d) => (
          <option key={d} value={d}>
            In {d} days
          </option>
        ))}
      </select>
      <p className="text-xs text-cybermuted">On that date the finding goes back in your open list. If your weekly email is on, it warns you first.</p>
    </div>
  );
}
