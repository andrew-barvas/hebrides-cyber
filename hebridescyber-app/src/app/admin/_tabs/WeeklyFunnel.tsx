import { FUNNEL_STEPS, countText, dayText, type FunnelWeek } from "@/lib/weeklyFunnelText";

/** Last week's totals from free check to paying, beside the week before (CM-10). */
export default function WeeklyFunnel({ funnel }: { funnel: [FunnelWeek, FunnelWeek] | null }) {
  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h3 className="mb-3 font-mono text-xs text-cybermuted uppercase tracking-wide">// week by week</h3>
      {funnel === null ? (
        <p className="text-xs text-warning">Couldn&apos;t count last week.</p>
      ) : (
        <>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
            {FUNNEL_STEPS.map(({ key, label }) => (
              <div key={key} className="flex flex-col-reverse justify-end">
                <dt className="text-xs text-cybermuted">{label}</dt>
                <dd>
                  <span className="text-xl font-bold text-cybertext">{countText(funnel[0][key])}</span>
                  <span className="block text-xs text-cybermuted">Week before: {countText(funnel[1][key])}</span>
                </dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs text-cybermuted">Monday {dayText(funnel[0].from)} to Sunday. Different people can be at each step, so this isn&apos;t a conversion rate.</p>
        </>
      )}
    </div>
  );
}
