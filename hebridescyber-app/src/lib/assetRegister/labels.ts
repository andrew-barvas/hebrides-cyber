// Plain-English text for the register (docs/ASSET-REGISTER.md §8.5). Never
// "safe", never "offline": unknown means we haven't seen it, not that it is
// gone. Pure, so browser code can import it.
import type { Criticality, Environment } from "../targetCriticality";
import { CLOUD_SERVICES, isCloudService } from "../cloudSystems/types";
import type { AssetKind } from "./keys";
import type { AssetStatus, SourceKind, StatusReason } from "./sync";

export const KIND_LABELS: Record<AssetKind, string> = {
  web_host: "Website host",
  service: "Service",
  device: "Device",
  kit_item: "Office kit",
};

export const CRITICALITY_LABELS: Record<Criticality, string> = { low: "Low", normal: "Normal", high: "High" };

export const ENVIRONMENT_LABELS: Record<Environment, string> = {
  production: "Production",
  staging: "Staging",
  development: "Development",
  test: "Test",
};

export const STATUS_LABELS: Record<AssetStatus, string> = { active: "Active", unknown: "Unknown", retired: "Retired" };

export const SOURCE_LABELS: Record<SourceKind, string> = {
  monitored_target: "your monitored site list",
  scan_inventory: "a scan's subdomain list",
  easm: "certificate transparency and DNS",
  scan_finding: "an open-port finding",
  agent_device: "the device agent",
  kit_item: "your office kit list",
  cloud_account: "your connected cloud account",
};

/** "found by an earlier scan" when the original source was never stored. */
export function discoveredViaText(source: SourceKind, via: string | null): string | null {
  if (source === "scan_inventory" && !via) return "found by an earlier scan";
  if (source === "cloud_account") return isCloudService(via) ? CLOUD_SERVICES[via] : null;
  if (via === "crt.sh") return "certificate transparency";
  if (via === "dns-brute") return "DNS name guessing";
  if (via === "subfinder") return "passive subdomain sources";
  if (via === "recon") return "certificate transparency during a scan";
  return null;
}

/** Why an asset has the status it has, in words. */
export function statusText(kind: AssetKind, status: AssetStatus, reason: StatusReason | null): string {
  if (status === "retired") return "Retired: someone marked this as no longer in use.";
  if (status === "active") {
    if (kind === "kit_item") return "Active: it is on your office kit list.";
    return kind === "device" ? "Active: the device agent has reported in the last 7 days." : "Active: seen in the last 14 days.";
  }
  switch (reason) {
    case "never_observed":
      return kind === "device"
        ? "Unknown: this device was enrolled but the agent hasn't reported yet."
        : "Unknown: we haven't scanned this site yet.";
    case "source_removed":
      return kind === "device"
        ? "Unknown: this device's agent was revoked or removed. If it's gone, retire it."
        : kind === "kit_item"
          ? "Unknown: this item was removed from your kit list. If it's gone, retire it."
          : "Unknown: it was removed from every list that tracked it.";
    case "not_seen_recently":
    default:
      return kind === "device"
        ? "Unknown: the device agent hasn't reported for 7 days. The device may be switched off, or the agent may have stopped."
        : "Unknown: we haven't seen this site in a scan for 14 days. It may be gone, or it may not have been scanned.";
  }
}

export const REAPPEARED_TEXT = "Seen again after it was retired. A forgotten system coming back is worth a look.";

export const RETIRED_STILL_ANSWERING = "marked retired, still answering";
