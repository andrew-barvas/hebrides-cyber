// A saved search of /threats: what is kept of it, and how it reads. Pure, and
// safe to import in the browser.
import { filterFromParams, filterToQuery, LIKELIHOOD_OPTIONS, SOURCE_LABELS, STATUS_OPTIONS, type VulnFilter, type VulnSource } from "./vulnFilter";
import { kindById } from "./vulnKinds";
import { weaknessLabel } from "./weaknesses";

/** Where new threats for a saved search go (threatSearchChannels.ts). */
export const SEARCH_DESTINATIONS = ["email", "slack", "teams", "webhooks"] as const;
export type SearchDestination = (typeof SEARCH_DESTINATIONS)[number];
export const DESTINATION_NAMES: Record<SearchDestination, string> = { email: "Email", slack: "Slack", teams: "Teams", webhooks: "Webhooks" };
/** What an account can use besides email. */
export type SearchChannels = { pro: boolean } & Record<Exclude<SearchDestination, "email">, boolean>;

export type SavedSearch = { id: string; query: string; send_to: SearchDestination };

export const filterOf = (query: string): VulnFilter => {
  const p = new URLSearchParams(query);
  return filterFromParams((k) => p.get(k));
};

/**
 * The part of a search worth being emailed about. A date range and an order
 * mean nothing for new entries. Null when nothing is left to narrow the list.
 */
export function savedQuery(query: string): string | null {
  const f = { ...filterOf(query), days: "", sort: "" };
  if (!STATUS_OPTIONS.some((o) => o.value === f.status)) f.status = "";
  // The search ignores everything but letters and numbers, so "!!" would match it all.
  if (!/[a-z0-9]/i.test(f.q.normalize("NFKD"))) f.q = "";
  return filterToQuery(f) || null;
}

export function describeSearch(query: string): string {
  const f = filterOf(query);
  const label = (options: Array<{ value: string; label: string }>, v: string) => options.find((o) => o.value === v)?.label ?? v;
  return [
    f.q && `"${f.q}"`,
    f.status && label(STATUS_OPTIONS, f.status).toLowerCase(),
    f.vendor,
    f.kind && kindById(f.kind).label,
    f.cwe && weaknessLabel(f.cwe),
    f.likelihood && `${label(LIKELIHOOD_OPTIONS, f.likelihood)} likely to be attacked`,
    f.source && `from ${SOURCE_LABELS[f.source as VulnSource] ?? f.source}`,
  ]
    .filter(Boolean)
    .join(", ");
}
