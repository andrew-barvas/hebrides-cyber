// What a recheck's own page says. A recheck looks at one threat or finding and keeps
// no report (versionRecheck.ts, findingRecheck.ts), so an alert that links to it lands here.
import Link from "next/link";

export function RecheckNotice({ targetUrl }: { targetUrl: string }) {
  return (
    <div className="max-w-2xl space-y-4">
      <Link href="/dashboard/scans" className="inline-block font-mono text-xs text-cybermuted hover:text-neon transition-colors">
        ← All scans
      </Link>
      <h1 className="text-xl font-bold text-cybertext">This was a recheck, not a full scan</h1>
      <p className="break-all font-mono text-sm text-cybertext">{targetUrl}</p>
      <p className="text-sm text-cybermuted">
        We only looked at one thing, to see whether a single threat or finding is still there. There is no report or score, and it doesn&apos;t mean the rest of
        the site is clean. The result is shown with the threat or finding. For the whole site, open its latest scan.
      </p>
    </div>
  );
}
