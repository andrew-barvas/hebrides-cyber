"use client";

// Downloads a penetration test's dates as a calendar file. Every calendar app
// opens one. See src/lib/engagementCalendar.ts for what it says and leaves out.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { downloadFile } from "@/lib/downloadFile";

export function AddToCalendar({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  async function download() {
    setBusy(true);
    setFailed(!(await downloadFile(`/api/engagements/${encodeURIComponent(engagementId)}/calendar`, accessToken, "penetration-test.ics")));
    setBusy(false);
  }

  return (
    <div className="mt-4">
      <Button variant="secondary" size="sm" disabled={busy} onClick={() => void download()}>
        {busy ? "Preparing…" : "Add dates to your calendar"}
      </Button>
      <p className="mt-2 text-xs text-cybermuted">A calendar file with the testing times, agreed fix dates and the last day to ask for a retest. It names no system or finding. Download it again if a date changes.</p>
      {failed && <p role="alert" className="mt-2 text-sm text-danger">No file this time. The test may have no dates still to come. If it does, try again in a moment.</p>}
    </div>
  );
}
