// Internet-facing: derived, manual, and which wins (docs/ASSET-REGISTER.md
// §4.3). One pure function decides the effective value, so the register page,
// the detail page and Threat Watch can never disagree.
//
//   1. Derived true with evidence from the last 14 days -> true, whatever the
//      manual value. A manual "false" then shows as a conflict: evidence
//      beats opinion.
//   2. Otherwise a manual value -> that value.
//   3. Otherwise -> unknown.
//
// Derived is never false: we can show that something answered from the
// internet, never that nothing can reach it.

export const INTERNET_FACING_EVIDENCE_DAYS = 14;
const DAY_MS = 24 * 60 * 60 * 1000;

export type InternetFacingInput = {
  derived: boolean | null;
  derivedAt: string | null;
  manual: boolean | null;
};

export type EffectiveInternetFacing = {
  value: "yes" | "no" | "unknown";
  /** Where the value came from. */
  basis: "evidence" | "manual" | "none";
  /** A person said "not internet-facing" but fresh evidence says otherwise. */
  conflict: boolean;
  /** The evidence date when basis is "evidence". */
  evidenceAt: string | null;
};

/** True when `at` is within the evidence window before `now` (a future date counts as fresh). */
export function freshEvidence(at: string | null | undefined, now: Date): boolean {
  if (!at) return false;
  const t = Date.parse(at);
  if (!Number.isFinite(t)) return false;
  return now.getTime() - t <= INTERNET_FACING_EVIDENCE_DAYS * DAY_MS;
}

export function effectiveInternetFacing(input: InternetFacingInput, now: Date): EffectiveInternetFacing {
  if (input.derived === true && freshEvidence(input.derivedAt, now)) {
    return { value: "yes", basis: "evidence", conflict: input.manual === false, evidenceAt: input.derivedAt };
  }
  if (input.manual === true) return { value: "yes", basis: "manual", conflict: false, evidenceAt: null };
  if (input.manual === false) return { value: "no", basis: "manual", conflict: false, evidenceAt: null };
  return { value: "unknown", basis: "none", conflict: false, evidenceAt: null };
}

const dateText = (iso: string): string =>
  new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });

/** The explanation in words, for the detail page and the conflict marker. */
export function internetFacingText(e: EffectiveInternetFacing): string {
  if (e.basis === "evidence") {
    const when = e.evidenceAt ? ` on ${dateText(e.evidenceAt)}` : "";
    return e.conflict
      ? `Yes. You marked this as not internet-facing, but our scan${when} reached it from the internet.`
      : `Yes: our scan${when} reached it from the internet.`;
  }
  if (e.basis === "manual") return e.value === "yes" ? "Yes: you marked this as internet-facing." : "No: you marked this as not internet-facing.";
  return "Unknown: we haven't reached it from the internet in the last 14 days, and nobody has said either way.";
}
