// What the report couldn't check (src/lib/lookoutChecked.ts), on the Lookout report page.
import { CHECKED_TITLE, CHECKED_UNREADABLE, checkedSummary, siteText, uncheckedSites, type ReportChecked } from "@/lib/lookoutCheckedText";

export function CheckedSection({ checked }: { checked?: ReportChecked }) {
  if (!checked) return null;
  return (
    <section aria-labelledby="checked-heading" className="space-y-2 rounded-lg border border-cyberborder bg-cyberpanel p-4">
      <h2 id="checked-heading" className="font-semibold text-cybertext">
        {CHECKED_TITLE}
      </h2>
      <p className="text-sm text-cybertext/80">{checked.ok ? checkedSummary(checked) : CHECKED_UNREADABLE}</p>
      {checked.ok && (
        <ul className="space-y-1 text-sm">
          {uncheckedSites(checked).map((s) => (
            <li key={s.host} className="border-t border-cyberborder py-1">
              <span className="break-all font-mono text-cybertext">{s.host}</span> <span className="text-cybermuted">{siteText(s)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
