"use client";

// What Threat Watch has open on the systems in scope, in the Findings panel
// (/api/admin/engagement-threats). Each is a version we read, not proof of a flaw:
// adding one makes a draft for the tester to confirm or drop.
import { useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { ThreatCandidate } from "@/lib/engagementThreats";
import { formatWhen } from "@/lib/engagementStatus";
import { apiFetch } from "../_shared";

/** The draft made from a lead. What was seen is said to be a version read, so it can't pass for the tester's own evidence. */
export const draftFromLead = (l: ThreatCandidate) => ({
  host: l.host,
  title: l.threat.name.slice(0, 300),
  severity: l.threat.severity,
  cves: l.threat.cves.slice(0, 20),
  evidence: `From Threat Watch, ${l.lastCheckedAt.slice(0, 10)}, not yet confirmed by testing. ${l.seen}`.slice(0, 4000),
  remediation: l.fix.slice(0, 6000),
});

export default function ThreatLeads({ engagementId, token, disabled, onAdd }: { engagementId: string; token: string; disabled: boolean; /** True once it was added. */ onAdd: (draft: ReturnType<typeof draftFromLead>) => Promise<boolean> }) {
  const [leads, setLeads] = useState<ThreatCandidate[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [added, setAdded] = useState<ReadonlySet<string>>(new Set());

  useEffect(() => {
    let gone = false;
    apiFetch<{ leads: ThreatCandidate[] }>(`/api/admin/engagement-threats?engagementId=${engagementId}`, token).then(
      (r) => !gone && setLeads(r.leads),
      (e: Error) => !gone && setProblem(e.message),
    );
    return () => {
      gone = true;
    };
  }, [engagementId, token]);

  if (problem) return <Alert variant="danger">Couldn&apos;t load what Threat Watch knows: {problem}</Alert>;
  if (!leads) return <p className="text-sm text-cybermuted">Loading what Threat Watch knows…</p>;
  return (
    <div className="space-y-3 rounded-md border border-cyberborder p-3">
      <p className="text-sm text-cybermuted">Threats still open on the systems in scope. These come from versions we read, so check each one before confirming it. Being on this list doesn&apos;t give permission to test anything.</p>
      {leads.length === 0 && <p className="text-sm">Nothing is open on these systems in Threat Watch. That isn&apos;t proof there&apos;s nothing to find.</p>}
      <ul className="space-y-2">
        {leads.map((l) => (
          <li key={l.exposureId} className="flex flex-wrap items-start justify-between gap-2 border-t border-cyberborder pt-2 text-sm first:border-t-0 first:pt-0">
            <div className="min-w-0 flex-1 wrap-anywhere">
              <p className="font-medium">
                [{l.threat.severity}] {l.threat.name}
              </p>
              <p className="text-cybermuted">
                {l.asset} · {l.verdictLabel} · {l.statusLabel}
                {l.threat.exploited ? " · on CISA's exploited list" : ""} · checked {formatWhen(l.lastCheckedAt)}
              </p>
              <p>{l.seen}</p>
              {l.threat.cves.length > 0 && <p className="font-mono text-xs text-cybermuted">{l.threat.cves.join(", ")}</p>}
            </div>
            {l.listed || added.has(l.exposureId) ? (
              <span className="text-cybermuted">Already in the findings</span>
            ) : (
              <Button size="sm" variant="secondary" disabled={disabled} aria-label={`Add ${l.threat.name} on ${l.asset} as a draft`} onClick={async () => (await onAdd(draftFromLead(l))) && setAdded(new Set([...added, l.exposureId]))}>
                Add as a draft
              </Button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
