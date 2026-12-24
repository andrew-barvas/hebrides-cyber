// What a failed scan's own page says: that it failed, and why in plain words.
import Link from "next/link";
import { customerFailureText } from "@/lib/scanFailure";

export function ScanFailedNotice({ targetUrl, code }: { targetUrl: string; code: string | null }) {
  return (
    <div className="max-w-2xl space-y-4">
      <Link href="/dashboard/scans" className="inline-block font-mono text-xs text-cybermuted hover:text-neon transition-colors">
        ← All scans
      </Link>
      <h1 className="text-xl font-bold text-cybertext">This scan didn&apos;t finish</h1>
      <p className="break-all font-mono text-sm text-cybertext">{targetUrl}</p>
      <p className="text-sm text-danger" role="status">{customerFailureText(code)}</p>
    </div>
  );
}
