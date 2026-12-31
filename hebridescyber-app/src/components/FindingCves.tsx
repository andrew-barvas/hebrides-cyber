// A test finding's CVEs, and the Threat Watch threats it belongs with
// (src/lib/engagementThreats.ts), on the customer's engagement page.
import Link from "next/link";
import type { FindingThreat } from "@/lib/engagementThreats";

/** `threats` is null when Threat Watch couldn't be read, and missing on an answer from an older server. */
export default function FindingCves({ cves = [], threats }: { cves?: readonly string[]; threats?: readonly FindingThreat[] | null }) {
  if (cves.length === 0) return null;
  return (
    <p className="mt-1 text-xs text-cybermuted wrap-anywhere">
      <span className="font-mono">{cves.join(", ")}</span>
      {threats === null && " · We couldn't check Threat Watch for this. Refresh to try again."}
      {threats?.map((t) => (
        <span key={t.slug}>
          {" · In Threat Watch: "}
          <Link href={`/dashboard/threats/${t.slug}`} className="text-neon hover:underline">
            {t.name}
          </Link>{" "}
          ({t.statusLabel})
        </span>
      ))}
    </p>
  );
}
