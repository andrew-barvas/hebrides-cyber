import { phoneShare, phoneSummary, phoneText, type PhoneWeek } from "@/lib/phoneUse";
import { dayText } from "@/lib/weeklyFunnelText";

/** Weekly totals of phone use, for deciding on a native app (MB-09). */
export default function PhoneUse({ weeks }: { weeks: PhoneWeek[] | null }) {
  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h3 className="mb-3 font-mono text-xs text-cybermuted uppercase tracking-wide">// on a phone</h3>
      {weeks === null ? (
        <p className="text-xs text-warning">Couldn&apos;t read phone use.</p>
      ) : (
        <>
          {weeks[0] && <p className="text-sm text-cybertext">{phoneText(weeks[0])}</p>}
          <p className="mt-1 text-xs text-cybermuted">{phoneSummary(weeks)}</p>
          {weeks.length > 0 && (
            <ul className="mt-3 flex flex-wrap gap-x-6 gap-y-2">
              {weeks.map((w) => {
                const share = phoneShare(w);
                return (
                  <li key={w.countedOn} className="text-xs text-cybermuted">
                    <span className="block text-sm font-bold text-cybertext">{share === null ? "Not known" : `${share}%`}</span>
                    to {dayText(w.countedOn)}
                  </li>
                );
              })}
            </ul>
          )}
          <p className="mt-3 text-xs text-cybermuted">Counted on Mondays from sign-ins used in the seven days before. Anyone who had signed out by then, and our own admin accounts, are left out. Installs aren&apos;t counted.</p>
        </>
      )}
    </div>
  );
}
