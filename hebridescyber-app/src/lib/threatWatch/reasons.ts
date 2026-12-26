// Threat Watch verdicts, reasons and confidence, and the plain words each is
// shown in (docs/THREAT-WATCH.md §3.2, §5.3, §13). Pure, and free of server code,
// so the dashboard imports it as well as the engine.
//
// Never "safe": a Not seen verdict always says it isn't proof.

import { AGENT_AVAILABLE } from "../deviceAgent/agentRelease";

export const VERDICTS = ["exposed", "possibly_exposed", "not_seen", "error"] as const;
export type Verdict = (typeof VERDICTS)[number];

export const CONFIDENCES = ["high", "medium", "low"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const ASSET_KINDS = ["web_host", "service", "device", "kit_item"] as const;
export type AssetKind = (typeof ASSET_KINDS)[number];

/** Why a verdict was reached. Stored in threat_exposures.reason; shown in words. */
export const REASONS = {
  // Exposed
  version_in_range: "exposed",
  kb_missing: "exposed",
  feature_present: "exposed",
  // Possibly exposed
  version_unknown: "possibly_exposed",
  partial_version: "possibly_exposed",
  distro_packaged: "possibly_exposed",
  patch_level_unknown: "possibly_exposed",
  conditional_range: "possibly_exposed",
  condition_unknown: "possibly_exposed",
  condition_not_met_now: "possibly_exposed",
  in_range_unconfirmed: "possibly_exposed",
  // Not seen
  fixed_evidence: "not_seen",
  version_outside_range: "not_seen",
  not_seen: "not_seen",
  not_applicable: "not_seen",
  // Couldn't check
  source_failed: "error",
  source_stale: "error",
  inventory_incomplete: "error",
} as const satisfies Record<string, Verdict>;
export type Reason = keyof typeof REASONS;

export function isReason(value: unknown): value is Reason {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(REASONS, value);
}

export const VERDICT_LABELS: Record<Verdict, string> = {
  exposed: "Exposed",
  possibly_exposed: "Possibly exposed",
  not_seen: "Not seen",
  error: "Couldn't check",
};

export const CONFIDENCE_LABELS: Record<Confidence, string> = { high: "High", medium: "Medium", low: "Low" };

export const ASSET_KIND_LABELS: Record<AssetKind, string> = {
  web_host: "Website",
  service: "Service",
  device: "Device",
  kit_item: "Office kit",
};

/** The sentence every Not seen verdict carries (§3.2). */
export const NOT_SEEN_CAVEAT = "That isn't proof it's absent. We can only see what our scans and agents can reach.";

/** What the evidence was, for the words. Every field optional: only what was observed. */
export type ReasonContext = {
  product?: string | null;
  version?: string | null;
  packagedBy?: string | null;
  kb?: string | null;
  feature?: string | null;
  note?: string | null;
};

const the = (product: string | null | undefined) => product || "the affected software";

/**
 * The reason in plain words: what we saw and why that gives this verdict.
 * It suggests the device agent only once there is one to install.
 */
export function reasonText(reason: Reason, ctx: ReasonContext = {}, agentAvailable = AGENT_AVAILABLE): string {
  const p = the(ctx.product);
  const v = ctx.version;
  switch (reason) {
    case "version_in_range":
      return `Exposed: we saw ${p} ${v ?? ""}`.trimEnd() + ", a version the fix doesn't cover.";
    case "kb_missing":
      return `Exposed: ${p} is installed and the fix${ctx.kb ? ` (${ctx.kb})` : ""} isn't.`;
    case "feature_present":
      return `Exposed: the processor has ${ctx.feature ?? "the feature this flaw needs"}.`;
    case "version_unknown":
      return `We can see ${p}, but not which version or update it has. ${agentAvailable ? "Install the device agent on this machine, or check the version yourself." : "Check the version on this machine."}`;
    case "partial_version":
      return `We saw ${p} ${v ?? ""}`.trimEnd() + ", but only part of the version number, so we can't tell whether it has the fix.";
    case "distro_packaged":
      return `We saw ${p} ${v ?? ""}`.trimEnd() + ` packaged by ${ctx.packagedBy ?? "the operating system"}. Distributions often fix flaws without changing the version number, so check your system's updates.`;
    case "patch_level_unknown":
      return `We can see ${p}, but not whether the update that fixes this is installed. That can't be seen from outside. ${agentAvailable ? "Install the device agent on this server to find out." : "Check the installed updates on this server."}`;
    case "conditional_range":
      return `We saw ${p} ${v ?? ""}`.trimEnd() + ", which is affected only in some setups we can't see from here.";
    case "condition_unknown":
      return `${p} is a version the fix doesn't cover, but we can't tell whether this machine meets the other condition the flaw needs${ctx.feature ? ` (${ctx.feature})` : ""}. Update it anyway.`;
    case "condition_not_met_now":
      return `${p} is a version the fix doesn't cover. This machine doesn't meet the flaw's other condition today${ctx.feature ? ` (${ctx.feature})` : ""}, but that can change, for example when a virtual machine moves host. Update it, at lower priority.`;
    case "in_range_unconfirmed":
      return `We saw ${p} ${v ?? ""}`.trimEnd() + " in the affected range, but can't confirm everything the flaw needs from this evidence.";
    case "fixed_evidence":
      return `Not seen: the fix${ctx.kb ? ` (${ctx.kb})` : ""} is installed.`;
    case "version_outside_range":
      return `Not seen: we saw ${p} ${v ?? ""}`.trimEnd() + ", a version outside the affected range.";
    case "not_seen":
      return `Not seen: we looked and didn't see ${p}. ${NOT_SEEN_CAVEAT}`;
    case "not_applicable":
      return `Not seen: this threat needs a setup this machine doesn't have. ${NOT_SEEN_CAVEAT}`;
    case "source_failed":
      return `Couldn't check: ${ctx.note ?? "the source we read from failed"}.`;
    case "source_stale":
      return `Couldn't check: ${ctx.note ?? "the information we have is too old to rely on"}.`;
    case "inventory_incomplete":
      return `Couldn't check: ${ctx.note ?? "the device didn't report what this check needs"}.`;
  }
}

/**
 * What would settle it, or put it right: one step. Null when the reason already
 * says what to do, or when there is nothing to do.
 */
export function nextStepText(reason: Reason, kind?: AssetKind): string | null {
  switch (reason) {
    case "version_in_range":
    case "kb_missing":
      // Kit is known only from the version the customer listed.
      if (kind === "kit_item") return "Install the fix, then update the version you've listed for this kit.";
      return "Install the fix, then check again to confirm it.";
    case "feature_present":
      return "Follow the fix on the threat's page, then check again.";
    case "partial_version":
      return "Look up the full version number on the system itself, and compare it with the affected versions on the threat's page.";
    case "conditional_range":
    case "in_range_unconfirmed":
      return "The threat's page says what the flaw needs. Compare that with how this system is set up, or install the fix if you can't tell.";
    case "source_failed":
      return "We'll try again at the next check. If it keeps failing, contact us.";
    case "source_stale":
      return "A new scan, or a new report from the device, would settle it.";
    case "inventory_incomplete":
      return "The device's next full report would settle it. If this doesn't change, check that the agent is up to date.";
    default:
      return null;
  }
}

/** Where a confidence comes from, in words (§3.2's "Agent reported the installed update list"). */
export function confidenceText(confidence: Confidence, source: "web" | "service" | "kit" | "agent"): string {
  if (source === "agent") return "The device agent reported this from the machine itself.";
  if (source === "kit") return confidence === "low" ? "You listed this kit without a version." : "From the version you entered for this kit.";
  const where = source === "web" ? "the website's response" : "the service's banner";
  return confidence === "low" ? `Only the product name was visible in ${where}.` : `The version was read from ${where}, which can be out of date or hidden.`;
}

/** Which kind of asset each rule source reads (§5.2). */
export const SOURCE_ASSET_KIND: Record<"web_tech" | "service" | "kit_item" | "agent_software" | "agent_dotnet_update" | "agent_java_runtime" | "agent_http_sys" | "agent_cpu_feature", AssetKind> = {
  web_tech: "web_host",
  service: "service",
  kit_item: "kit_item",
  agent_software: "device",
  agent_dotnet_update: "device",
  agent_java_runtime: "device",
  agent_http_sys: "device",
  agent_cpu_feature: "device",
};

/** Does a board card's status say the caller is (possibly) affected? */
export const affectsYou = (card: { yourStatus?: { exposed: number; possibly: number } | null }): boolean => Boolean(card.yourStatus && card.yourStatus.exposed + card.yourStatus.possibly > 0);
