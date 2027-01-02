"use client";

// Connects a test finding written by hand to the scan check for the same weakness,
// so the customer hears if it comes back (/api/admin/engagement-watch, migration
// 217). Shows nothing when there is nothing to connect.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import type { ScanCheck, WatchableFinding } from "@/lib/testFindingWatch";
import { apiFetch } from "../_shared";

const SELECT = "h-10 w-full max-w-md rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
type Data = { findings: WatchableFinding[]; checks: ScanCheck[] };

export default function EngagementWatchPanel({ engagementId, token }: { engagementId: string; token: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await apiFetch<Data>(`/api/admin/engagement-watch?engagementId=${engagementId}`, token));
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load what the scans can watch: ${(e as Error).message}` });
    }
  }, [engagementId, token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function save(findingId: string, checkId: string | null) {
    setBusy(true);
    setNotice(null);
    try {
      await apiFetch("/api/admin/engagement-watch", token, { method: "POST", body: JSON.stringify({ engagementId, findingId, checkId }) });
      setNotice({ variant: "success", text: checkId ? "Saved. Once a retest shows it fixed, the customer is told if that check sees it again." : "Saved. No scan watches it now." });
      await load();
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  if (!data) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  if (data.findings.length === 0) return null;
  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Watch for it coming back</CardTitle>
      <p className="text-sm text-cybermuted">These findings were written by hand, so no scan looks for them. If one of the customer&apos;s regular scan checks finds the same weakness, choose it here. Leave it empty unless it&apos;s the same one: a wrong match sends the customer a false alarm.</p>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <ul className="space-y-3">
        {data.findings.map((f) => (
          <Row key={`${f.id}-${f.watch_check_id}`} finding={f} checks={data.checks.filter((c) => c.host === f.host.toLowerCase())} busy={busy} save={save} />
        ))}
      </ul>
    </section>
  );
}

function Row({ finding, checks, busy, save }: { finding: WatchableFinding; checks: ScanCheck[]; busy: boolean; save: (findingId: string, checkId: string | null) => Promise<void> }) {
  const [choice, setChoice] = useState(finding.watch_check_id ?? "");
  // One whose scan record has gone still shows, so it can be seen and removed.
  const gone = finding.watch_check_id !== null && !checks.some((c) => c.check_id === finding.watch_check_id);
  return (
    <li className="space-y-1 text-sm">
      <p className="break-words">
        {finding.title} <span className="text-cybermuted">({finding.host})</span>
      </p>
      {checks.length === 0 && !gone ? (
        <p className="text-cybermuted">No scan has reported anything on this system yet, so there is no check to choose.</p>
      ) : (
        <div className="flex flex-wrap gap-2">
          <select className={SELECT} aria-label={`Scan check for ${finding.title}`} value={choice} disabled={busy} onChange={(e) => setChoice(e.target.value)}>
            <option value="">No scan looks for this</option>
            {gone && <option value={finding.watch_check_id!}>{finding.watch_check_id} (no longer on record)</option>}
            {checks.map((c) => (
              <option key={c.check_id} value={c.check_id}>
                {c.title} ({c.check_id}), last seen {c.last_seen_at.slice(0, 10)}
              </option>
            ))}
          </select>
          <Button variant="secondary" disabled={busy || choice === (finding.watch_check_id ?? "")} onClick={() => void save(finding.id, choice || null)}>
            Save
          </Button>
        </div>
      )}
    </li>
  );
}
