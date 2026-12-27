// The summary and fix on an automatic vulnerability page: official facts in
// fixed sentences (docs/superpowers/specs/2026-12-23-exploited-now-design.md).
// Every sentence is chosen by a stored fact. Nothing is guessed, and what a
// vendor doesn't say is said to be unknown. Pure.
import { FEED_LABELS, type AdvisoryFix } from "./advisoryFacts";
import { PLUGIN_VENDOR } from "./nvdNotice";
import type { PublicVuln, VendorFacts } from "./publicVulns";
import { kindById } from "./vulnKinds";

const MAX_UPDATES = 12;
const MAX_NAMES = 12;

function whoSaysWhat(v: PublicVuln): string {
  const saysExploited = v.vendorFacts.find((f) => f.exploited);
  if (v.sources.includes("cisa")) return `Attackers are using this flaw in ${v.product}, according to CISA, the US government's cyber security agency.`;
  if (saysExploited?.feed === "nvd") return `Attackers are using this flaw in ${v.product}, according to CISA's assessment of it.`;
  if (saysExploited) return `Attackers are using this flaw in ${v.product}, according to ${FEED_LABELS[saysExploited.feed]}.`;
  const f = v.vendorFacts[0];
  if (f?.feed === "ncsc") return `The UK's National Cyber Security Centre (NCSC) has issued an alert about this flaw in ${v.product}.`;
  if (f?.feed === "msrc") {
    const likely = f.exploitability === "more_likely" ? ", but thinks attackers are likely to try" : "";
    return `This is a serious flaw in ${v.product}. Microsoft hadn't seen it used in attacks when it last updated its advisory${likely}.`;
  }
  if (f?.feed === "nvd") return `This is a serious flaw in ${v.product}. We haven't seen a report of attackers using it.`;
  return `This is a serious flaw in ${v.product}. ${f ? FEED_LABELS[f.feed] : "The vendor"} doesn't say whether attackers are using it.`;
}

/** What's happening, one sentence each. */
export function summaryOf(v: PublicVuln): string[] {
  return [
    whoSaysWhat(v),
    kindById(v.kind).meaning,
    v.vendorFacts.some((f) => f.remote) ? "It can be attacked over the network, without signing in and without anyone clicking on anything." : null,
    v.ransomware ? "It has been used in ransomware attacks." : null,
    v.score !== null ? `${v.vendorFacts[0]?.feed === "nvd" ? "It scores" : "The vendor scores it"} ${v.score.toFixed(1)} out of 10 for severity.` : null,
  ].filter((s): s is string => s !== null);
}

function updateLine(u: AdvisoryFix): string {
  const what = u.kb ? `KB${u.kb}${u.build ? ` (build ${u.build})` : ""}` : `Version ${u.build}`;
  if (u.products.length === 0) return what;
  const names = u.products.slice(0, 4).join(", ");
  return `${what}: ${names}${u.products.length > 4 ? ` and ${u.products.length - 4} more` : ""}`;
}

export type FixText = { intro: string; updates: string[]; after: string[] };

/** Whose update it is. NVD only passes on what the maker sent it. */
const makerOf = (f: VendorFacts) => (f.feed !== "nvd" ? FEED_LABELS[f.feed] : f.vendor && f.vendor !== PLUGIN_VENDOR ? f.vendor : null);

/** What to do. Named updates where the vendor lists them, otherwise where to find them. */
export function fixOf(v: PublicVuln): FixText {
  const withUpdates = v.vendorFacts.find((f) => f.fixes.length > 0);
  if (withUpdates) {
    const fixes = withUpdates.fixes;
    const maker = makerOf(withUpdates);
    return {
      intro: withUpdates.feed === "nvd" ? "Update to one of these versions or later, whichever matches the one you use:" : `Install ${maker}'s update for the version you use:`,
      updates: fixes.slice(0, MAX_UPDATES).map(updateLine),
      after: [
        ...(fixes.length > MAX_UPDATES ? [`There are more in ${maker ? `${maker}'s` : "the plugin's"} advisory.`] : []),
        ...(fixes.some((f) => f.restart === "yes") ? ["You'll need to restart afterwards."] : []),
      ],
    };
  }
  const feed = v.vendorFacts[0]?.feed;
  if (feed === "oracle") return { intro: `Install Oracle's latest security update for ${v.product}. Oracle's advisory says which versions it covers.`, updates: [], after: [] };
  if (feed === "msrc") return { intro: "Follow Microsoft's advisory. It has the latest on an update, and any steps to take until you've installed one.", updates: [], after: [] };
  if (feed === "ncsc" && !v.sources.includes("cisa")) return { intro: "Follow the steps in the NCSC's alert.", updates: [], after: [] };
  return {
    intro: `If you use ${v.product}, install the vendor's security update as soon as you can. If there isn't one yet, follow the vendor's advice for protecting it, or stop using it until there is.`,
    updates: [],
    after: [],
  };
}

/** The affected versions a vendor lists, with how many more there are. Null when it lists none. */
export function affectedOf(facts: VendorFacts[]): { names: string[]; more: number } | null {
  const f = facts.find((x) => x.affected.length > 0);
  if (!f) return null;
  const names = f.affected.slice(0, MAX_NAMES);
  return { names, more: Math.max(f.affectedTotal, f.affected.length) - names.length };
}
