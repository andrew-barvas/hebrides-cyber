// Types and wording for the Threat Watch alert history. No server imports.
import type { AlertChannel, AlertRoute } from "./alertRouting";

export type AlertHistoryState = "sent" | "reminder" | "failed" | "waiting" | "retrying" | "no_channel" | "update_sent" | "update_failed";
export type AlertHistoryEntry = {
  at: string;
  /** Null once the threat has been removed. */
  threat: { slug: string; name: string } | null;
  state: AlertHistoryState;
  /** Null for an update about a threat, which isn't sent by urgency. */
  route: AlertRoute | null;
  /** The channels that got it. For a failed alert, the ones that worked before we gave up. */
  channels: AlertChannel[];
  /** 0 for an update about a threat. */
  assets: number;
};

/** What the ledger says when the owner has no channel switched on for an alert. */
export const NO_CHANNEL = "No channel is switched on for this route.";

/** What the ledger says when an alert was dropped unsent (UNSENT_MAX_DAYS in alerts.ts). */
export const TOO_LATE = "Not delivered within 14 days.";

export const STATE_LABELS: Record<AlertHistoryState, string> = {
  sent: "Sent",
  reminder: "Reminder sent",
  failed: "Not fully delivered: we stopped trying",
  waiting: "Waiting to be sent",
  retrying: "Not delivered yet: we're trying again",
  no_channel: "Not sent: no channel is switched on for this kind of alert",
  update_sent: "Update sent",
  update_failed: "Update not fully delivered",
};
/** Worth the reader's attention. */
export const STATE_PROBLEM: ReadonlySet<AlertHistoryState> = new Set(["failed", "retrying", "no_channel", "update_failed"]);
