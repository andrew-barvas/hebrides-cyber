// The scan report's Threat Watch section (docs/THREAT-WATCH.md §5.6): the
// published threats this scan's evidence matched when it finished. A
// point-in-time record; the live board has the latest answers. Every value is
// rendered as text. Nothing here says a site is "safe": Not seen is counted
// with its caveat, and a failed check says it couldn't check.
import Link from "next/link";
import { Alert } from "@/components/ui/alert";
import { Card } from "@/components/ui/card";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_EXPOSURES_TIER } from "@/lib/threatWatch/config";
import {
  SCAN_NOTHING_MATCHED,
  SCAN_SERVICES_UNCHECKED,
  describeScanAsset,
  readScanThreatWatch,
  relatedFindingIds,
  type ScanThreatItem,
} from "@/lib/threatWatch/scanSnapshot";
import { VERDICT_LABELS } from "@/lib/threatWatch/reasons";
import { SeverityBadge, VerdictBadge } from "./badges";

const BOARD_PATH = "/dashboard/threats";
const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

type FindingRef = { checkId?: string; cveIds?: string[]; title: string };

function Heading() {
  return <h2 id="scan-threat-watch" className="mb-3 font-mono text-xs uppercase tracking-wide text-cybermuted">// threat watch</h2>;
}

function ThreatItem({ item, findings }: { item: ScanThreatItem; findings: FindingRef[] }) {
  const related = new Set(relatedFindingIds(item, findings));
  const relatedTitles = findings.filter((f) => f.checkId && related.has(f.checkId)).map((f) => f.title);
  return (
    <li>
      <Card className="p-4">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold text-cybertext">
            <Link href={`${BOARD_PATH}/${encodeURIComponent(item.slug)}`} className="text-neon hover:underline">
              {item.name}
            </Link>
          </h3>
          <SeverityBadge severity={item.severity} />
          <VerdictBadge verdict={item.verdict} label={VERDICT_LABELS[item.verdict]} />
          {item.kev && (
            <span className="rounded-full border border-danger/40 bg-danger/10 px-2.5 py-0.5 text-xs font-semibold text-danger">Known exploited</span>
          )}
        </div>
        {item.cves.length > 0 && <p className="mt-1 font-mono text-xs text-cybermuted">{item.cves.join(", ")}</p>}
        <ul className="mt-3 space-y-2">
          {item.assets.map((a) => {
            const words = describeScanAsset(a);
            return (
              <li key={`${a.kind}:${a.key}`} className="text-sm text-cybertext">
                <div className="flex flex-wrap items-center gap-2">
                  <VerdictBadge verdict={a.verdict} label={words.verdictLabel} />
                  <span className="text-cybermuted">{words.kindLabel}</span>
                  <span className="font-mono text-xs break-all">{a.key}</span>
                </div>
                <p className="mt-1">{words.reasonText}</p>
                <p className="text-xs text-cybermuted">
                  {words.confidenceLabel} confidence. {words.confidenceText}
                </p>
              </li>
            );
          })}
        </ul>
        {relatedTitles.length > 0 && (
          <p className="mt-3 text-xs text-cybermuted">Also reported in this scan&apos;s findings: {relatedTitles.join("; ")}.</p>
        )}
      </Card>
    </li>
  );
}

export function ScanThreatWatchSection({ value, plan, findings = [] }: { value: unknown; plan: string | null | undefined; findings?: FindingRef[] }) {
  const tw = readScanThreatWatch(value);
  if (!tw || tw.status === "off") return null;

  if (!planIncludes(plan, THREAT_EXPOSURES_TIER)) {
    return (
      <section aria-labelledby="scan-threat-watch">
        <Heading />
        <Alert title="Threat Watch answers for this site are on Pro">
          <p>
            On Pro and above, each scan is checked against the threats on the{" "}
            <Link href={BOARD_PATH} className="text-neon hover:underline">Threat Watch board</Link>. <Link href="/pricing" className="text-neon hover:underline">Compare plans</Link>
          </p>
        </Alert>
      </section>
    );
  }

  if (tw.status === "not_on_plan") {
    return (
      <section aria-labelledby="scan-threat-watch">
        <Heading />
        <p className="text-sm text-cybermuted">This scan ran before your plan included Threat Watch answers. Your next scan of this site will include them.</p>
      </section>
    );
  }

  if (tw.status === "error") {
    return (
      <section aria-labelledby="scan-threat-watch">
        <Heading />
        <Alert variant="warning" title="Couldn't check this scan against Threat Watch">
          <p>
            We couldn&apos;t read the threat list when this scan finished, so this isn&apos;t a sign that nothing matched. The{" "}
            <Link href={BOARD_PATH} className="text-neon hover:underline">Threat Watch board</Link> has the latest answers for your sites.
          </p>
        </Alert>
      </section>
    );
  }

  const when = dateFormat.format(new Date(tw.evaluatedAt));
  return (
    <section aria-labelledby="scan-threat-watch">
      <Heading />
      <p className="mb-3 text-sm text-cybermuted">
        What this scan saw, checked against {tw.threatsChecked} published {tw.threatsChecked === 1 ? "threat" : "threats"} on {when}. The{" "}
        <Link href={BOARD_PATH} className="text-neon hover:underline">Threat Watch board</Link> has the latest answers.
      </p>
      {tw.serviceScanFailed && (
        <Alert variant="warning" title="Couldn't check services" className="mb-3">
          <p>{SCAN_SERVICES_UNCHECKED}</p>
        </Alert>
      )}
      {tw.items.length === 0 ? (
        <p className="text-sm text-cybertext">{SCAN_NOTHING_MATCHED}</p>
      ) : (
        <ul className="space-y-3">
          {tw.items.map((item) => (
            <ThreatItem key={item.threatId} item={item} findings={findings} />
          ))}
        </ul>
      )}
      {tw.truncated && <p className="mt-2 text-xs text-cybermuted">Showing the first {tw.items.length} matches. The board lists them all.</p>}
    </section>
  );
}
