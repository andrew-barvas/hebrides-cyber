// Whether a website on the asset list is ours to test (UP-02, migration 154).
// Pure, so browser code can import it.
//
//   confirmed    a current ownership proof. Worked out, never stored
//   ours         the customer says it's theirs, or its proof has ended
//   third_party  someone else's: public records and certificate only
//   excluded     leave alone: nothing is checked
//   undecided    found by us, and nobody has said
//
// A mark that restricts always beats a proof.

/** What a person can decide. "confirmed" isn't here on purpose. */
export const OWNERSHIP_MARKS = ["ours", "third_party", "excluded"] as const;
export type OwnershipMark = (typeof OWNERSHIP_MARKS)[number];

export const OWNERSHIP_STATES = ["confirmed", "ours", "third_party", "excluded", "undecided"] as const;
export type OwnershipState = (typeof OWNERSHIP_STATES)[number];

/** The account's sites, as the state needs them. */
export type KnownSites = {
  /** Hosts with a current proof. */
  proved: ReadonlySet<string>;
  /** Hosts monitored now, or proved once. */
  named: ReadonlySet<string>;
};

export function ownershipState(host: string, mark: OwnershipMark | null, sites: KnownSites): OwnershipState {
  if (mark === "third_party" || mark === "excluded") return mark;
  if (sites.proved.has(host)) return "confirmed";
  return mark === "ours" || sites.named.has(host) ? "ours" : "undecided";
}

export const isOffLimits = (mark: OwnershipMark | null): mark is "third_party" | "excluded" => mark === "third_party" || mark === "excluded";

export const OWNERSHIP_LABELS: Record<OwnershipState, string> = {
  confirmed: "Proved yours",
  ours: "Yours, not proved",
  third_party: "Someone else's",
  excluded: "Leave alone",
  undecided: "Not decided",
};

export const OWNERSHIP_TEXT: Record<OwnershipState, string> = {
  confirmed: "You've proved you control this site, so any test your plan includes can run on it.",
  ours: "You've said this is yours. Prove it under Assets before scanning it as a site of its own.",
  third_party: "This belongs to someone else, such as a supplier. We only read its public records and certificate.",
  excluded: "We don't check this at all, or tell you about it.",
  undecided: "We found this and nobody has said whose it is. Until you do, we only read its public records and certificate.",
};

/** What someone is told when a scan is refused because of the mark. */
export const OFF_LIMITS_TEXT: Record<"third_party" | "excluded", string> = {
  third_party: "This site is marked as someone else's, so we won't scan it. If that's wrong, change it under Assets.",
  excluded: "This site is marked to leave alone, so we won't scan it. If that's wrong, change it under Assets.",
};
