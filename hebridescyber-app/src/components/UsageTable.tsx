// An account's usage as a small table: on the account page and in Admin → Customers.
import { monthName, scanTime, type AccountUsage, type MonthUsage } from "@/lib/accountUsage";
import { planEndDate } from "@/lib/planEndDate";

const calls = (n: number | null) => (n === null ? "Not counted" : n.toLocaleString("en-GB"));
const ROWS: { label: string; value: (m: MonthUsage) => string }[] = [
  { label: "Scans", value: (m) => m.scans.toLocaleString("en-GB") },
  { label: "Scan time", value: (m) => scanTime(m.scanSeconds) },
  { label: "API calls", value: (m) => calls(m.apiCalls) },
  { label: "AI calls", value: (m) => calls(m.aiCalls) },
];

export default function UsageTable({ usage }: { usage: AccountUsage }) {
  const { sites, devices, months, callsCountedFrom } = usage;
  return (
    <div className="space-y-4 text-sm">
      <dl className="space-y-2">
        <div className="flex justify-between gap-2">
          <dt className="text-cybermuted">Monitored websites</dt>
          <dd className="font-mono text-cybertext">{sites.allowed > 0 ? `${sites.count} of ${sites.allowed}` : sites.count}</dd>
        </div>
        <div className="flex justify-between gap-2">
          <dt className="text-cybermuted">Devices</dt>
          <dd className="font-mono text-cybertext">{devices.toLocaleString("en-GB")}</dd>
        </div>
      </dl>
      <table className="w-full">
        <thead>
          <tr className="border-b border-cyberborder text-xs text-cybermuted">
            <th scope="col" className="pb-2 text-left font-normal">
              <span className="sr-only">What</span>
            </th>
            {months.map((m) => (
              <th key={m.month} scope="col" className="pb-2 pl-3 text-right font-normal">
                {monthName(m.month)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {ROWS.map((r) => (
            <tr key={r.label} className="border-b border-cyberborder/50 last:border-0">
              <th scope="row" className="py-2 text-left font-normal text-cybermuted">
                {r.label}
              </th>
              {months.map((m) => (
                <td key={m.month} className="py-2 pl-3 text-right font-mono text-cybertext">
                  {r.value(m)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {callsCountedFrom && <p className="text-xs text-cybermuted">API and AI calls have been counted since {planEndDate(callsCountedFrom.slice(0, 10))}.</p>}
    </div>
  );
}
