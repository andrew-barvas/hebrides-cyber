"use client";

// Findings the customer has decided not to fix for now, for both screens
// (/api/engagements/<id>/risks, migration 167). Our team can only read them.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { FindingRisk } from "@/lib/engagementRisks";
import { PartStatus } from "./PartStatus";
import { useEngagementPart } from "./useEngagementPart";

const day = (d: string) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const fromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
const EMPTY = { reason: "", name: "", role: "", reviewOn: "", agree: false };

export function RiskDecisions({ engagementId, accessToken, asTeam = false }: { engagementId: string; accessToken: string; asTeam?: boolean }) {
  const { data, failed, busy, error, notice, act } = useEngagementPart<{ findings: FindingRisk[]; canDecide: boolean }>(`/api/engagements/${engagementId}/risks`, accessToken);
  const [deciding, setDeciding] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY);
  const text = (k: "reason" | "name" | "role" | "reviewOn") => ({ value: form[k], onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setForm({ ...form, [k]: e.target.value }) });

  if (!data) return failed ? <p className="text-sm text-cybermuted">Accepted risks couldn&apos;t be loaded. Refresh to try again.</p> : null;
  if (data.findings.length === 0) return <p className="text-sm text-cybermuted">There is nothing to decide until a finding is confirmed.</p>;
  const who = asTeam ? "The customer" : "You";

  return (
    <div className="space-y-4">
      <PartStatus failed={failed} error={error} notice={notice} />
      <ul className="space-y-3">
        {data.findings.map((f) => {
          const past = f.history.filter((d) => d.id !== f.accepted?.id);
          return (
            <li key={f.id} className="break-words rounded-md border border-cyberborder p-3 text-sm">
              <p className="font-medium">
                {f.title} <span className="font-normal text-cybermuted">({f.severity}, {f.host})</span>
              </p>
              {f.fixed && <p className="text-neon">Shown to be fixed</p>}
              {f.accepted && (
                <>
                  <p>
                    Risk accepted until {day(f.accepted.reviewOn)} by {f.accepted.name}, {f.accepted.role}
                  </p>
                  {f.accepted.reason && <p className="whitespace-pre-line text-cybermuted">{f.accepted.reason}</p>}
                </>
              )}
              {f.reviewDue && <p className="text-warning">{who} accepted this before. That has run out, so it needs fixing or a new decision.</p>}
              {f.accepted && !asTeam && (
                <Button className="mt-2" size="sm" variant="secondary" disabled={busy} aria-label={`Stop accepting the risk: ${f.title} on ${f.host}`} onClick={() => void act({ action: "end", decisionId: f.accepted!.id }, "Ended. It's back on your work list.")}>
                  Stop accepting it
                </Button>
              )}
              {!f.fixed && !f.accepted && data.canDecide && deciding !== f.id && (
                <Button
                  className="mt-2"
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  aria-label={`Accept the risk: ${f.title} on ${f.host}`}
                  onClick={() => {
                    // The same person usually decides several.
                    setForm({ ...EMPTY, name: form.name, role: form.role });
                    setDeciding(f.id);
                  }}
                >
                  Accept the risk
                </Button>
              )}
              {deciding === f.id && !f.accepted && (
                <form
                  className="mt-3 space-y-3"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await act({ action: "accept", findingId: f.id, reason: form.reason, name: form.name, role: form.role, reviewOn: form.reviewOn, agree: form.agree }, "Recorded. It's off your work list until the review date.")) setDeciding(null);
                  }}
                >
                  <div>
                    <Label htmlFor="risk-reason">Why not fix it now?</Label>
                    <Textarea id="risk-reason" autoFocus required minLength={10} maxLength={1000} className="mt-1" {...text("reason")} />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div>
                      <Label htmlFor="risk-name">Who is deciding?</Label>
                      <Input id="risk-name" required maxLength={200} className="mt-1" {...text("name")} />
                    </div>
                    <div>
                      <Label htmlFor="risk-role">Their role</Label>
                      <Input id="risk-role" required maxLength={200} className="mt-1" {...text("role")} />
                    </div>
                    <div>
                      <Label htmlFor="risk-day">Look at it again on</Label>
                      <Input id="risk-day" type="date" required min={fromNow(1)} max={fromNow(365)} className="mt-1" {...text("reviewOn")} />
                    </div>
                  </div>
                  <label className="flex items-start gap-2">
                    <input type="checkbox" required className="mt-1" checked={form.agree} onChange={(e) => setForm({ ...form, agree: e.target.checked })} />
                    <span>This person may accept risks for the business, and knows the problem will still be there.</span>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" size="sm" disabled={busy || form.reason.trim().length < 10 || !form.name.trim() || !form.role.trim() || !form.reviewOn || !form.agree}>
                      Accept until that date
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setDeciding(null)}>
                      Cancel
                    </Button>
                  </div>
                </form>
              )}
              {past.length > 0 && (
                <details className="mt-2">
                  <summary className="cursor-pointer text-xs text-cybermuted">Earlier decisions ({past.length})</summary>
                  <ol className="mt-1 space-y-1 text-xs text-cybermuted">
                    {past.map((d) => (
                      <li key={d.id}>
                        Accepted {day(d.decidedAt)} until {day(d.reviewOn)} by {d.name}, {d.role}
                        {d.endedAt ? `. Ended ${day(d.endedAt)}` : ""}
                        {d.reason && <span className="block whitespace-pre-line">{d.reason}</span>}
                      </li>
                    ))}
                  </ol>
                </details>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
