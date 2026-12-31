// What a security test found about this threat on this asset, in the fix tracker
// (src/lib/engagementThreats.ts). Shown to the account owner only, as the test is.
// It never says the threat is fixed: only the check above does.
import Link from "next/link";
import { Alert } from "@/components/ui/alert";
import type { TestResult } from "@/lib/engagementThreats";

const dayFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const on = (iso: string | null) => (iso ? ` on ${dayFormat.format(new Date(iso))}` : "");
const RETEST: Record<TestResult["retest"]["status"], string> = { not_retested: "Not tested again yet.", fixed: "Fixed when tested again", partly_fixed: "Only partly fixed when tested again", still_present: "Still there when tested again", could_not_retest: "It couldn't be tested again" };

/** `tests` is missing on an answer from a server older than this section, and null when it couldn't be read. */
export function SecurityTests({ tests }: { tests: TestResult[] | null | undefined }) {
  if (tests === undefined || tests?.length === 0) return null;
  return (
    <div className="space-y-2 text-sm text-cybertext">
      <h3 className="font-semibold">From your security tests</h3>
      {tests === null ? (
        <p className="text-cybermuted">We couldn&apos;t check whether a security test found this. Refresh to try again.</p>
      ) : (
        <ul className="space-y-2">
          {tests.map((t) => (
            <li key={`${t.engagementId} ${t.title}`} className="space-y-1">
              <p>
                Confirmed by a tester{on(t.confirmedAt)}: {t.title} ({t.cves.join(", ")}).{" "}
                {RETEST[t.retest.status]}
                {t.retest.status === "not_retested" ? "" : `${on(t.retest.at)}.`}{" "}
                <Link href={`/dashboard/engagements/${t.engagementId}`} className="text-neon hover:underline">
                  See test {t.reference}
                </Link>
              </p>
              {t.disagreement && <Alert variant="warning">{t.disagreement}</Alert>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
