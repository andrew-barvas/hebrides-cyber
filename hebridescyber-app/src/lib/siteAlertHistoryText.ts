// Types and wording for the history of alerts about a customer's sites. No server imports.
import type { AlertKind } from "./alertKinds";

export const SITE_ALERT_CHANNELS = ["email", "slack", "teams"] as const;
export type SiteAlertChannel = (typeof SITE_ALERT_CHANNELS)[number];
export type SiteAlertEntry = {
  at: string;
  kind: AlertKind | null;
  title: string;
  /** At least one channel took it. */
  sent: boolean;
  channels: SiteAlertChannel[];
  failed: SiteAlertChannel[];
};

const NAMES: Record<SiteAlertChannel, string> = { email: "email", slack: "Slack", teams: "Teams" };
const list = (channels: SiteAlertChannel[]) => channels.map((c) => NAMES[c]).join(", ");

export function deliveryText({ sent, channels, failed }: Pick<SiteAlertEntry, "sent" | "channels" | "failed">): string {
  const parts = [channels.length > 0 && `Sent by ${list(channels)}.`, failed.length > 0 && `Not delivered by ${list(failed)}.`].filter(Boolean);
  return parts.length > 0 ? parts.join(" ") : sent ? "Sent." : "Not delivered.";
}
