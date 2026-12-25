// The checks a scan couldn't finish (checkGaps.ts), on the scan's page. Nothing
// is shown when they all finished.
import { Alert } from "@/components/ui/alert";
import { GAP_WORDS, type CheckGap } from "@/lib/checkGaps";

export function CheckGaps({ gaps }: { gaps: CheckGap[] }) {
  if (gaps.length === 0) return null;
  return (
    <Alert variant="warning" title={`${gaps.length} check${gaps.length === 1 ? "" : "s"} didn't finish this time`}>
      <p className="text-xs">Finding nothing there doesn&apos;t mean there is nothing wrong. Scan again, and tell us if it keeps happening.</p>
      <ul className="mt-2 list-disc pl-5 text-xs">
        {gaps.map((g) => (
          <li key={g.key}>
            {g.name}: {GAP_WORDS[g.status]}
          </li>
        ))}
      </ul>
    </Alert>
  );
}
