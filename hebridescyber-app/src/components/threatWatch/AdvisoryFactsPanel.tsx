// What each vendor advisory says about a threat's CVEs, for the curator in the
// admin Threats tab (docs/THREAT-WATCH.md §20.10). Reference only: nothing here
// reaches a customer unless the curator writes it into the draft.
import { ExternalLink } from "lucide-react";
import { EXPLOITABILITY_LABELS, FEED_LABELS, SIGNAL_LABELS, factNotes, vectorInWords, type AdvisoryFactRow, type AdvisoryFix } from "@/lib/threatWatch/advisoryFacts";

const RESTART: Record<NonNullable<AdvisoryFix["restart"]>, string> = { yes: "Restart needed", no: "No restart", maybe: "May need a restart" };

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-x-3 sm:grid-cols-[9rem_1fr]">
      <dt className="text-cybermuted">{label}</dt>
      <dd className="min-w-0 break-words text-cybertext">{children}</dd>
    </div>
  );
}

/** Tall enough to tap on a phone. */
const summaryClass = "cursor-pointer text-cybertext max-md:py-3.5";

function Fixes({ fixes }: { fixes: AdvisoryFix[] }) {
  return (
    <details>
      <summary className={summaryClass}>Updates listed ({fixes.length})</summary>
      <ul className="mt-1 divide-y divide-cyberborder">
        {fixes.map((f) => (
          <li key={`${f.kb ?? ""}|${f.build ?? ""}`} className="py-1.5 break-words text-cybertext">
            <p className="flex flex-wrap gap-x-3">
              {f.kb && <span className="font-mono font-medium">KB{f.kb}</span>}
              {f.build && (
                <span>
                  <span className="text-cybermuted">Fixed build </span>
                  <span className="font-mono">{f.build}</span>
                </span>
              )}
              <span>{f.restart ? RESTART[f.restart] : "Restart not stated"}</span>
            </p>
            {f.products.length > 0 && <p className="text-cybermuted">{f.products.join(", ")}</p>}
          </li>
        ))}
      </ul>
    </details>
  );
}

function Advisory({ r }: { r: AdvisoryFactRow }) {
  const reach = vectorInWords(r.vector);
  const more = r.affected_total - r.affected.length;
  return (
    <section aria-label={`${FEED_LABELS[r.feed]} on ${r.cve_id}`} className="space-y-2 rounded-lg border border-cyberborder p-3">
      <p className="text-sm font-medium text-cybertext">
        {FEED_LABELS[r.feed]}
        <a href={r.advisory_url} target="_blank" rel="noopener noreferrer" className="ml-2 inline-flex items-center gap-1 font-normal text-neon hover:underline">
          {r.advisory_title}
          <ExternalLink className="size-3" aria-hidden="true" />
          <span className="sr-only"> (opens in a new tab)</span>
        </a>
      </p>
      <dl className="space-y-1">
        <Row label="Why it was picked">{SIGNAL_LABELS[r.signal]}</Row>
        {r.score !== null && <Row label="CVSS score">{r.score.toFixed(1)}</Row>}
        {reach && (
          <Row label="How it's reached">
            {reach} <span className="block font-mono text-cybermuted">{r.vector}</span>
          </Row>
        )}
        <Row label="Exploited">
          {r.exploited ? "Yes" : r.feed === "msrc" ? "No" : `${FEED_LABELS[r.feed]} doesn't say`}
          {r.exploitability ? ` · ${EXPLOITABILITY_LABELS[r.exploitability]}` : ""}
        </Row>
        {r.publicly_disclosed !== null && <Row label="Already public">{r.publicly_disclosed ? "Yes" : "No"}</Row>}
        {r.cwes.length > 0 && <Row label="Weakness">{r.cwes.join(", ")}</Row>}
        <Row label="Dates">
          {r.disclosed_at ? `First published ${r.disclosed_at}` : "First publication date not given"}
          {r.revised_at ? ` · last revised ${r.revised_at.slice(0, 10)}` : ""} · read {r.retrieved_at.slice(0, 10)}
        </Row>
      </dl>
      {r.affected.length > 0 && (
        <details>
          <summary className={summaryClass}>Affected products ({r.affected_total})</summary>
          <ul className="mt-1 list-disc pl-5 text-cybertext">
            {r.affected.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
          {more > 0 && <p className="text-cybermuted">And {more} more in the advisory.</p>}
        </details>
      )}
      {r.fixes.length > 0 && <Fixes fixes={r.fixes} />}
    </section>
  );
}

export function AdvisoryFactsPanel({ cves, facts, note }: { cves: Array<{ cve_id: string; kev_date_added: string | null }>; facts: AdvisoryFactRow[]; note: string | null }) {
  if (cves.length === 0) return null;
  return (
    <section aria-label="What the advisories say" className="space-y-3 rounded-lg border border-cyberborder bg-cyberbg p-4 text-xs">
      <div>
        <h3 className="text-sm font-medium text-cybertext">What the advisories say</h3>
        <p className="text-cybermuted">For you only. Customers see what you write in the fields below, once you publish.</p>
      </div>
      {note ? (
        <p role="alert" className="text-danger">
          {note}
        </p>
      ) : (
        cves.map((c) => {
          const rows = facts.filter((f) => f.cve_id === c.cve_id);
          const notes = factNotes(rows, c.kev_date_added);
          return (
            <div key={c.cve_id} className="space-y-2">
              {cves.length > 1 && <h4 className="font-mono text-cybertext">{c.cve_id}</h4>}
              {notes.length > 0 && (
                <ul className="list-disc pl-5 text-warning">
                  {notes.map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
              )}
              {rows.length > 0 ? (
                rows.map((r) => <Advisory key={r.feed} r={r} />)
              ) : (
                <p className="text-cybermuted">No details stored. We keep them only for advisories that met the drafting rules while the job was reading them.</p>
              )}
            </div>
          );
        })
      )}
    </section>
  );
}
