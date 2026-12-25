// What a failed scan's own page says: that it failed, and why in plain words.
import Link from "next/link";
import { customerFailureText } from "@/lib/scanFailure";

export function ScanFailedNotice({ targetUrl, code }: { targetUrl: string; code: string | null }) {
  const cancelled = code === "cancelled";
  return (
    <div className="max-w-2xl space-y-4">
      <Link href="/dashboard/scans" className="inline-block font-mono text-xs text-cybermuted hover:text-neon transition-colors">
        ← All scans
      </Link>
      <h1 className="text-xl font-bold text-cybertext">{cancelled ? "This scan was cancelled" : "This scan didn't finish"}</h1>
      <p className="break-all font-mono text-sm text-cybertext">{targetUrl}</p>
      <p className={cancelled ? "text-sm text-cybermuted" : "text-sm text-danger"} role="status">{customerFailureText(code)}</p>
    </div>
  );
}
