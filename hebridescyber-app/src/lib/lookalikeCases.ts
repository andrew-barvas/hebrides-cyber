// What the owner did about a lookalike domain (migration 177): where it
// stands, who it was reported to and a note. Client-safe.
//
// We record what the owner tells us. We never contact the domain or its
// registrar, and "taken down" is the owner's word, so the weekly sweep reopens
// a case when a certificate newer than that shows up (lookalikeDomainMonitor.ts).

export const LOOKALIKE_CASE_STATUSES = ["new", "reported", "down", "ours", "unrelated"] as const;
export type LookalikeCaseStatus = (typeof LOOKALIKE_CASE_STATUSES)[number];

export const LOOKALIKE_CASE_LABELS: Readonly<Record<LookalikeCaseStatus, string>> = {
  new: "To look at",
  reported: "Reported, waiting",
  down: "Taken down",
  ours: "It's ours",
  unrelated: "Not a concern",
};

export const LOOKALIKE_REPORT_PLACES = ["registrar", "host", "ncsc", "police"] as const;
export type LookalikeReportPlace = (typeof LOOKALIKE_REPORT_PLACES)[number];

export const LOOKALIKE_REPORT_LABELS: Readonly<Record<LookalikeReportPlace, string>> = {
  registrar: "The registrar",
  host: "The hosting company",
  ncsc: "The NCSC",
  police: "The police",
};

export const LOOKALIKE_NOTE_MAX = 1000;

/** The owner has said there is nothing to act on. */
export function isDismissedLookalike(status: string | null | undefined): boolean {
  return status === "ours" || status === "unrelated";
}

/** What a report says about a case the owner has acted on. Undefined while there's nothing to say. */
export function lookalikeStanding(status: string | null | undefined, reportedAt: string | null | undefined): string | undefined {
  const day = reportedAt?.slice(0, 10);
  if (status === "reported") return day ? `You reported it on ${day}` : "You reported it";
  if (status === "down") return "You marked it as taken down";
  return undefined;
}

/** Certificate records give times without a zone; they are UTC. */
function utcTime(iso: string): number {
  return Date.parse(/(?:Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`);
}

/** Whether a certificate was issued after the owner marked the domain taken down. */
export function isBackAfterTakedown(latestCertificate: string | null | undefined, markedDownAt: string | null | undefined): boolean {
  if (!latestCertificate || !markedDownAt) return false;
  return utcTime(latestCertificate) > utcTime(markedDownAt);
}
