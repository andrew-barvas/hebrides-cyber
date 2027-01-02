// Which of the messages on /dashboard/alerts also appear in the app's notices
// list (PL-13). customerMessages.test.ts fails when a message is in neither list.
import { ALERT_KINDS } from "./alertKinds";
import { MESSAGE_GROUPS } from "./customerMessages";

export const NOTICE_KINDS = [
  "urgent-finding", "scan-failed", "fix-deadline", "lookout-report", "assigned", "plan-item-done",
  ...ALERT_KINDS, "old-device-token", "site-down",
  "threat-exposure", "threat-deadline", "threat-change", "emerging-threat", "kit-watch", "threat-search",
  "engagement", "test-finding-assigned", "test-finding-back",
  "billing", "ownership", "repository", "chat-broken", "webhook-off", "siem-failing", "on-call-failing", "api-key-ending", "new-sign-in", "two-factor", "access-review", "ce-renewal", "supplier-due", "document-request",
] as const;
export type NoticeKind = (typeof NOTICE_KINDS)[number];

export const NOT_NOTICES: Record<string, string> = {
  "scan-finished": "routine: the scan is on the Scans page",
  "weekly-fix": "a regular summary",
  "monthly-digest": "a regular summary",
  "scheduled-report": "a regular report, to the people the customer lists",
  "scan-chat": "the same findings, for a chat channel",
  "on-call": "the same finding, for an on-call team",
  "sign-in": "sent before the person can sign in",
};

const isKind = (id: string): id is NoticeKind => (NOTICE_KINDS as readonly string[]).includes(id);

/** The headings on the Alerts page, with the notices under each. */
export const NOTICE_AREAS = MESSAGE_GROUPS.map((g) => ({ title: g.title, kinds: g.messages.map((m) => m.id).filter(isKind) }));

/** What kind of message it is, in the Alerts page's words. */
export function noticeLabel(kind: string): { label: string; area: string } | null {
  for (const g of MESSAGE_GROUPS) {
    const message = g.messages.find((m) => m.id === kind);
    if (message) return { label: message.title, area: g.title };
  }
  return null;
}
