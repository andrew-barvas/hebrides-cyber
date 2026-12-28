// Why an answer is what it is: what we saw, where and when, and which rule it
// matched. With a priority, the three things people mix up are kept apart: how
// bad the flaw is, how likely anyone is to attack it, and what it means here.
import type { ListedExposure } from "@/lib/threatWatch/exposureList";
import type { ExposureView } from "@/lib/threatWatch/exposures";

const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const shortDate = (iso: string | null) => (iso && !Number.isNaN(Date.parse(iso)) ? dateFormat.format(new Date(iso)) : "unknown");

const OBSERVED_LABELS: Record<string, string> = {
  product: "Product",
  version: "Version",
  packagedBy: "Packaged by",
  port: "Port",
  protocol: "Protocol",
  kb: "Update",
  feature: "CPU feature",
  condition: "Condition",
  vendor: "Vendor",
  note: "Note",
};
const SOURCE_LABELS: Record<string, string> = { web_scan: "Website scan", service_scan: "Service scan", kit_watch: "Kit Watch", device_agent: "Device agent" };

function Evidence({ row }: { row: ExposureView }) {
  const observed = Object.entries(row.evidence.observed ?? {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && v.length === 0));
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
      <dt className="text-cybermuted">Source</dt>
      <dd className="text-cybertext">{SOURCE_LABELS[row.evidence.source] ?? row.evidence.source}</dd>
      {observed.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-cybermuted">{OBSERVED_LABELS[k] ?? k}</dt>
          <dd className="break-words font-mono text-cybertext">{Array.isArray(v) ? v.join(", ") : String(v)}</dd>
        </div>
      ))}
      {row.evidence.ruleId && (
        <>
          <dt className="text-cybermuted">Matched rule</dt>
          <dd className="font-mono text-cybertext">{row.evidence.ruleId}</dd>
        </>
      )}
      <dt className="text-cybermuted">Threat version</dt>
      <dd className="text-cybertext">{row.evidence.catalogueVersion}</dd>
      <dt className="text-cybermuted">Evidence from</dt>
      <dd className="text-cybertext">{shortDate(row.evidence.observedAt)}</dd>
      <dt className="text-cybermuted">Answer worked out</dt>
      <dd className="text-cybertext">{shortDate(row.lastCheckedAt)}</dd>
    </dl>
  );
}

/** EPSS as a person would say it. Unknown is said, never shown as unlikely. */
export function likelihoodText(epss: number | null, kev: boolean): string {
  if (kev) return "Already used in attacks";
  if (epss === null) return "Not known";
  return epss < 0.01 ? "Under 1% in the next 30 days" : `${Math.round(epss * 100)}% in the next 30 days`;
}

export function WhyWeSayThis({ row }: { row: ExposureView | ListedExposure }) {
  return (
    <section aria-label={`Why we say this about ${row.asset.label}`} className="space-y-3">
      <h3 className="text-sm font-semibold text-cybertext">Why we say this</h3>
      {"priority" in row && (
        <dl className="grid gap-3 text-sm sm:grid-cols-3">
          <div>
            <dt className="text-xs text-cybermuted">How bad the flaw is</dt>
            <dd className="text-cybertext capitalize">{row.threat.severity}</dd>
          </div>
          <div>
            <dt className="text-xs text-cybermuted">Chance of attack, on anyone</dt>
            <dd className="text-cybertext">{likelihoodText(row.threat.epss, row.threat.kev)}</dd>
          </div>
          <div>
            <dt className="text-xs text-cybermuted">Priority for you</dt>
            <dd className="text-cybertext">
              {row.priority.score} of 100{row.priority.reason && `: ${row.priority.reason}`}
            </dd>
          </div>
        </dl>
      )}
      <Evidence row={row} />
    </section>
  );
}
