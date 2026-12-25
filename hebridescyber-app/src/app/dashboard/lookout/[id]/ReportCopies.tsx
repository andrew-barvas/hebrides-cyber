"use client";

// The copies we keep of a published Lookout report (migration 124), each with its
// fingerprint, so a copy the customer saved can be checked later.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { downloadFile } from "@/lib/downloadFile";

export type ReportVersion = { version: number; sha256: string; published_at: string; content_deleted_at: string | null };

export function ReportCopies({ reportId, token, versions }: { reportId: string; token: string; versions: ReportVersion[] }) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  if (versions.length === 0) return null;

  async function download(version: number) {
    setBusy(true);
    setFailed(!(await downloadFile(`/api/lookout/report-versions?id=${encodeURIComponent(reportId)}&version=${version}`, token, `lookout-report-v${version}.json`)));
    setBusy(false);
  }

  return (
    <details className="text-sm print:hidden">
      <summary className="cursor-pointer py-1">Copies we keep ({versions.length})</summary>
      <p className="mt-1 text-xs text-cybermuted">This report stays as it was sent. If we correct it, the earlier copy is kept too. The fingerprint (SHA-256) shows whether a file you saved is the same as ours.</p>
      {failed && (
        <p role="alert" className="mt-1 text-xs text-danger">
          That copy couldn&apos;t be downloaded. Try again in a minute.
        </p>
      )}
      <ul className="mt-2 space-y-2">
        {versions.map((v) => (
          <li key={v.version}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-cybertext">
                Version {v.version}, {v.published_at.slice(0, 10)}
              </span>
              <Button size="sm" variant="ghost" disabled={busy} aria-label={`Download version ${v.version}`} onClick={() => void download(v.version)}>
                Download
              </Button>
            </div>
            <p className="break-all font-mono text-xs text-cybermuted">{v.sha256}</p>
          </li>
        ))}
      </ul>
    </details>
  );
}
