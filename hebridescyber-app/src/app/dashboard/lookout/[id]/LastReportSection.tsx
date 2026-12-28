// What became of the findings in the customer's previous report
// (src/lib/lookoutLastReport.ts), on the Lookout report page.
import { LAST_REPORT_NOTE, LAST_REPORT_TITLE, LAST_REPORT_UNREADABLE, outcomeText, type LastReport } from "@/lib/lookoutLastReportText";

export function LastReportSection({ last }: { last?: LastReport }) {
  if (!last) return null;
  return (
    <section aria-labelledby="last-report-heading" className="space-y-2 rounded-lg border border-cyberborder bg-cyberpanel p-4">
      <h2 id="last-report-heading" className="font-semibold text-cybertext">
        {LAST_REPORT_TITLE}
      </h2>
      {last.ok ? (
        <>
          <ul className="space-y-1 text-sm">
            {last.items.map((i, n) => (
              <li key={`${n} ${i.host} ${i.title}`} className="flex flex-wrap justify-between gap-x-3 border-t border-cyberborder py-1">
                <span className="min-w-0 break-words text-cybertext">
                  {i.title} <span className="break-all text-xs text-cybermuted">{i.host}</span>
                </span>
                <span className={i.outcome === "open" || i.outcome === "possible" ? "text-warning" : "text-cybertext/80"}>{outcomeText(i)}</span>
              </li>
            ))}
          </ul>
          <p className="text-xs text-cybermuted">
            From your report to {last.periodEnd}. {LAST_REPORT_NOTE}
          </p>
        </>
      ) : (
        <p className="text-sm text-cybermuted">{LAST_REPORT_UNREADABLE}</p>
      )}
    </section>
  );
}
