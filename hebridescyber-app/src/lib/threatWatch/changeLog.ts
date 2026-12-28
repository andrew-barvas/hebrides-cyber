// The dated change log on a public advisory (docs/THREAT-WATCH.md §3.9): what
// each published version changed, plus the days CISA listed a flaw and exploit
// code was first seen. Pure.
//
// Every line is one of the fixed sentences below, worked out by comparing two
// versions. The curator's own change note is internal and is never read here,
// and nor is anything from inside a match rule.
import { checksPhrase } from "./advisoryText";
import type { GuidanceStep, ThreatSnapshot } from "./catalogue";
import { SOURCE_ASSET_KIND } from "./reasons";

export type LoggedVersion = { publishedAt: string; snapshot: ThreatSnapshot };
/** YYYY-MM-DD, and what happened that day in the order it did. */
export type ChangeLogEntry = { date: string; changes: string[] };
type LoggedCve = { cveId: string; kevDateAdded: string | null; publicExploitSeenAt: string | null };

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const steps = (list: GuidanceStep[] | undefined) => (list ?? []).map((s) => [s.text, s.linkUrl]);
const rulesOf = (s: ThreatSnapshot) => (Array.isArray(s.rules) ? s.rules : []);
const checksOf = (s: ThreatSnapshot) => checksPhrase([...new Set(rulesOf(s).map((r) => SOURCE_ASSET_KIND[r.source]).filter(Boolean))]);

function versionChanges(before: ThreatSnapshot, after: ThreatSnapshot): string[] {
  const out: string[] = [];
  if (before.severity !== after.severity) out.push(`Severity changed from ${before.severity} to ${after.severity}.`);
  const added = after.cves.filter((c) => !before.cves.includes(c));
  const removed = before.cves.filter((c) => !after.cves.includes(c));
  if (added.length > 0) out.push(`Added ${added.join(", ")}.`);
  if (removed.length > 0) out.push(`Removed ${removed.join(", ")}.`);
  if (before.affectedText !== after.affectedText) out.push("Updated who's affected.");
  if (before.fixText !== after.fixText || !same(steps(before.guidance.fix), steps(after.guidance.fix))) out.push("Updated how to fix it.");
  if (before.mitigationText !== after.mitigationText) out.push(!before.mitigationText ? "Added what to do if you can't patch yet." : after.mitigationText ? "Updated what to do if you can't patch yet." : "Removed the advice for when you can't patch yet.");
  if (!same(steps(before.guidance.afterPatch), steps(after.guidance.afterPatch))) out.push("Updated the steps to take after patching.");
  if (before.name !== after.name || before.summary !== after.summary) out.push("Updated the description.");

  const [had, has] = [checksOf(before), checksOf(after)];
  if (has && !had) out.push(`Our automatic check went live for ${has}.`);
  else if (had && !has) out.push("Withdrew our automatic check.");
  else if (has !== had) out.push(`Our automatic check now covers ${has}.`);
  else if (!same(rulesOf(before), rulesOf(after))) out.push("Improved our automatic check.");
  return out;
}

/** Newest day first. `versions` oldest first. */
export function changeLog(versions: readonly LoggedVersion[], cves: readonly LoggedCve[], retiredAt: string | null): ChangeLogEntry[] {
  const events: Array<{ at: string; changes: string[] }> = versions.map((v, i) => {
    if (i > 0) return { at: v.publishedAt, changes: versionChanges(versions[i - 1].snapshot, v.snapshot) };
    const checks = checksOf(v.snapshot);
    return { at: v.publishedAt, changes: [checks ? `First published, with our automatic check for ${checks}.` : "First published."] };
  });
  for (const c of cves) {
    if (c.kevDateAdded) events.push({ at: c.kevDateAdded, changes: [`CISA listed ${c.cveId} as used in real attacks.`] });
    if (c.publicExploitSeenAt) events.push({ at: c.publicExploitSeenAt, changes: [`We first saw public exploit code for ${c.cveId}.`] });
  }
  if (retiredAt) events.push({ at: retiredAt, changes: ["We stopped tracking it."] });

  const byDay = new Map<string, string[]>();
  // Within a day, in the order it happened. CISA gives a day and no time, so its line comes first.
  for (const e of [...events].sort((a, b) => a.at.localeCompare(b.at))) {
    if (e.changes.length === 0) continue;
    const day = e.at.slice(0, 10);
    byDay.set(day, [...(byDay.get(day) ?? []), ...e.changes]);
  }
  return [...byDay].map(([date, changes]) => ({ date, changes })).sort((a, b) => b.date.localeCompare(a.date));
}
