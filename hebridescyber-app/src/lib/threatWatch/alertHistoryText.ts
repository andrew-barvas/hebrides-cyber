// Types and wording for the Threat Watch alert history. No server imports.
import type { AlertChannel, AlertRoute } from "./alertRouting";

export type AlertHistoryState = "sent" | "reminder" | "failed" | "waiting" | "retrying" | "no_channel";
export type AlertHistoryEntry = {
  at: string;
  /** Null once the threat has been removed. */
  threat: { slug: string; name: string } | null;
  state: AlertHistoryState;
  route: AlertRoute;
  /** The channels that got it. For a failed alert, the ones that worked before we gave up. */
  channels: AlertChannel[];
  assets: number;
};

/** What the ledger says when the owner has no channel switched on for an alert. */
export const NO_CHANNEL = "No channel is switched on for this route.";

export const STATE_LABELS: Record<AlertHistoryState, string> = {
  sent: "Sent",
  reminder: "Reminder sent",
  failed: "Not fully delivered: we stopped trying",
  waiting: "Waiting to be sent",
  retrying: "Not delivered yet: we're trying again",
  no_channel: "Not sent: no channel is switched on for this kind of alert",
};
/** Worth the reader's attention. */
export const STATE_PROBLEM: ReadonlySet<AlertHistoryState> = new Set(["failed", "retrying", "no_channel"]);
