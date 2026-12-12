"use client";

// A campaign's results (design §4 step 4, §6.6). Reporting leads; clicks come
// second; departments show only when big enough that nobody is singled out.
// The per-person table appears only when the caller passes people (our
// engineer, or the account owner), never for managers by default (⚑ D6).
import type { CampaignResults } from "@/lib/phishing/campaignStore";
import { Button } from "@/components/ui/button";

const pct = (v: number | null) => (v === null ? "–" : `${v}%`);
const pts = (v: number | null, goodWhenUp: boolean) => {
  if (v === null || v === 0) return null;
  const good = goodWhenUp ? v > 0 : v < 0;
  return <span className={good ? "text-neon" : "text-warning"}>{`${v > 0 ? "+" : ""}${v} pts`}</span>;
};

const EVENT_LABELS: Record<string, string> = { reported: "Reported", clicked: "Opened the link", submitted: "Used the sign-in box", scanned: "Opened by a mail filter" };

export function CampaignResultsView({ results, onMarkReported, busy }: { results: CampaignResults; onMarkReported?: (recipientId: string) => void; busy?: boolean }) {
  const s = results.summary;
  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-neon/30 bg-cyberpanel p-4">
          <p className="text-2xl font-bold text-neon">{pct(s.reportRate)}</p>
          <p className="text-sm text-cybertext/80">reported it ({s.reported})</p>
          {results.previous && <p className="text-xs">{pts(results.trend.reportRate, true) ?? <span className="text-cybermuted">no change</span>} vs {results.previous.name}</p>}
        </div>
        <div className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
          <p className="text-2xl font-bold">{pct(s.clickRate)}</p>
          <p className="text-sm text-cybertext/80">opened the link ({s.clicked})</p>
          {results.previous && <p className="text-xs">{pts(results.trend.clickRate, false) ?? <span className="text-cybermuted">no change</span>} vs {results.previous.name}</p>}
        </div>
        <div className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
          <p className="text-2xl font-bold">{pct(s.submitRate)}</p>
          <p className="text-sm text-cybertext/80">used the sign-in box ({s.submitted})</p>
        </div>
        <div className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
          <p className="text-2xl font-bold">{s.delivered}</p>
          <p className="text-sm text-cybertext/80">delivered of {s.recipients}</p>
          {s.scanned > 0 && <p className="text-xs text-cybermuted">{s.scanned} opened only by a mail filter (not counted)</p>}
        </div>
      </div>
      {s.clickedThenReported > 0 && <p className="text-sm text-cybertext/80">{s.clickedThenReported} opened the link and then reported it anyway. That&apos;s exactly the right instinct.</p>}

      {results.recommendations.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm text-cybertext/90">
          {results.recommendations.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      )}

      {s.byDepartment.length > 0 && (
        <table className="w-full text-left text-sm">
          <caption className="mb-2 text-left text-xs text-cybermuted">
            By department{s.hiddenDepartments > 0 ? ` (${s.hiddenDepartments} smaller department${s.hiddenDepartments === 1 ? "" : "s"} not shown, so nobody can be singled out)` : ""}
          </caption>
          <thead className="text-xs text-cybermuted">
            <tr>
              <th className="py-1">Department</th>
              <th>Delivered</th>
              <th>Reported</th>
              <th>Opened the link</th>
            </tr>
          </thead>
          <tbody>
            {s.byDepartment.map((d) => (
              <tr key={d.department} className="border-t border-cyberborder">
                <td className="py-1">{d.department}</td>
                <td>{d.delivered}</td>
                <td>{d.reported}</td>
                <td>{d.clicked}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {results.people.length > 0 && (
        <details className="rounded-xl border border-cyberborder p-4">
          <summary className="cursor-pointer text-sm font-semibold">Each person ({results.people.length})</summary>
          <p className="mt-2 text-xs text-cybermuted">Individual results are for supporting people, never for naming anyone. Keep them to yourself.</p>
          <table className="mt-3 w-full text-left text-sm">
            <thead className="text-xs text-cybermuted">
              <tr>
                <th className="py-1">Person</th>
                <th>Delivery</th>
                <th>What happened</th>
                {onMarkReported && <th />}
              </tr>
            </thead>
            <tbody>
              {results.people.map((p) => (
                <tr key={p.id} className="border-t border-cyberborder">
                  <td className="py-1">
                    {p.name ?? p.email}
                    {p.name && <span className="block text-xs text-cybermuted">{p.email}</span>}
                  </td>
                  <td>{p.delivery_status}</td>
                  <td>{p.events.length ? p.events.map((e) => EVENT_LABELS[e] ?? e).join(", ") : "Nothing yet"}</td>
                  {onMarkReported && (
                    <td className="text-right">
                      {!p.events.includes("reported") && (
                        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => onMarkReported(p.id)}>
                          Mark reported
                        </Button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </div>
  );
}
