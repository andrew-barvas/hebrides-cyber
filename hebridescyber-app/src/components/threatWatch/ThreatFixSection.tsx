// "Major threats and how they were fixed" on the Lookout report page: the
// same words and rows as its PDF (src/lib/threatWatch/fixEvidence.ts).
import { FIX_COLUMNS, FIX_FOOTNOTE, FIX_INTRO, FIX_SECTION_TITLE, FIX_UNREADABLE, fixBlocks, moreText, type FixReport } from "@/lib/threatWatch/fixEvidence";

export function ThreatFixSection({ report }: { report: FixReport | undefined }) {
  if (!report || (report.ok && report.threats.length === 0)) return null;
  const cell = "block py-1 sm:table-cell sm:px-2 sm:py-1.5 before:mr-2 before:text-xs before:text-cybermuted before:content-[attr(data-label)] sm:before:hidden";
  return (
    <section aria-labelledby="threat-fixes-heading" className="space-y-3 rounded-lg border border-cyberborder bg-cyberpanel p-4">
      <h2 id="threat-fixes-heading" className="font-semibold text-cybertext">{FIX_SECTION_TITLE}</h2>
      {!report.ok ? (
        <p className="text-sm text-cybertext">{FIX_UNREADABLE}</p>
      ) : (
        <>
          <p className="text-sm text-cybermuted">{FIX_INTRO}</p>
          {fixBlocks(report.threats).map((b) => (
            <div key={b.heading} className="space-y-1">
              <h3 className="break-words text-sm font-semibold text-cybertext">{b.heading}</h3>
              <p className="text-sm text-cybermuted">{b.facts}</p>
              <table className="block w-full text-left text-sm text-cybertext sm:table">
                <caption className="sr-only">{b.heading}: each affected asset and where its fix stands</caption>
                <thead className="hidden text-xs text-cybermuted sm:table-header-group">
                  <tr>
                    {FIX_COLUMNS.map((c) => (
                      <th key={c} scope="col" className="px-2 py-1 font-normal">{c}</th>
                    ))}
                  </tr>
                </thead>
                <tbody className="block sm:table-row-group">
                  {b.rows.map((r, i) => (
                    <tr key={i} className="block border-t border-cyberborder py-1 sm:table-row sm:py-0">
                      {r.map((v, j) => (
                        <td key={FIX_COLUMNS[j]} data-label={FIX_COLUMNS[j]} className={cell}>{v}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
              {b.more > 0 && <p className="text-xs text-cybermuted">{moreText(b.more)}</p>}
            </div>
          ))}
          <p className="text-xs text-cybermuted">{FIX_FOOTNOTE}</p>
        </>
      )}
    </section>
  );
}
