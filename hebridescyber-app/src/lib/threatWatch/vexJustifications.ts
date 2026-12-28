// The five reasons an asset can be "not affected" by a vulnerability
// (docs/THREAT-WATCH.md §3.8), with their words. Pure and browser-safe: the
// fix tracker's form imports it.
//
// These are the justifications CISA's "Minimum Requirements for VEX" lists,
// under OpenVEX's names. CycloneDX 1.5 has its own, finer list
// (impactAnalysisJustification), so the CycloneDX export maps each of ours to
// the nearest of its values and keeps ours beside it (vex.ts).

export const NOT_AFFECTED_JUSTIFICATIONS = [
  "component_not_present",
  "vulnerable_code_not_present",
  "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary",
  "inline_mitigations_already_exist",
] as const;
export type NotAffectedJustification = (typeof NOT_AFFECTED_JUSTIFICATIONS)[number];

export const JUSTIFICATION_LABELS: Record<NotAffectedJustification, string> = {
  component_not_present: "The affected product isn't installed on this asset",
  vulnerable_code_not_present: "The vulnerable part of the product isn't present",
  vulnerable_code_not_in_execute_path: "The vulnerable code is present but never runs",
  vulnerable_code_cannot_be_controlled_by_adversary: "An attacker can't reach or control the vulnerable code",
  inline_mitigations_already_exist: "Protections built into the product already block it",
};

/** CycloneDX 1.5 impactAnalysisJustification for each of ours. */
export const CYCLONEDX_JUSTIFICATION: Record<NotAffectedJustification, string> = {
  component_not_present: "code_not_present",
  vulnerable_code_not_present: "code_not_present",
  vulnerable_code_not_in_execute_path: "code_not_reachable",
  vulnerable_code_cannot_be_controlled_by_adversary: "requires_environment",
  inline_mitigations_already_exist: "protected_by_mitigating_control",
};

export const VEX_DETAIL_MIN = 10;
export const VEX_DETAIL_MAX = 1000;

export const isJustification = (v: unknown): v is NotAffectedJustification => typeof v === "string" && (NOT_AFFECTED_JUSTIFICATIONS as readonly string[]).includes(v);
