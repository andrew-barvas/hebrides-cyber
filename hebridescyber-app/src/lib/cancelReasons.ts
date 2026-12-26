// Why a subscription ended, in Stripe's own codes (customer.subscription.deleted,
// `cancellation_details`). Only the code is kept, on the audit entry. What the
// customer typed stays in Stripe: it is theirs, and can name people.
export const CANCEL_REASON_LABELS: Record<string, string> = {
  too_expensive: "Too expensive",
  missing_features: "Missing features",
  switched_service: "Moved to another service",
  unused: "Doesn't use it enough",
  customer_service: "Customer service",
  too_complex: "Too complicated",
  low_quality: "Not good enough",
  other: "Another reason",
  payment_failed: "Payment failed",
  payment_disputed: "Payment disputed",
  not_given: "No reason given",
  not_recorded: "Not recorded",
};

/** Their answer if they gave one, else what Stripe says ended it. A code we don't know is "other". */
export function cancelReason(details: { feedback?: string | null; reason?: string | null } | null | undefined): string {
  if (details?.feedback) return details.feedback in CANCEL_REASON_LABELS ? details.feedback : "other";
  return details?.reason === "payment_failed" || details?.reason === "payment_disputed" ? details.reason : "not_given";
}

/** Most common first. Entries from before we kept reasons are "not recorded". */
export function countCancelReasons(metadata: ReadonlyArray<Record<string, unknown> | null>): Array<{ reason: string; count: number }> {
  const counts = new Map<string, number>();
  for (const m of metadata) {
    const reason = typeof m?.cancel_reason === "string" ? m.cancel_reason : "not_recorded";
    counts.set(reason, (counts.get(reason) ?? 0) + 1);
  }
  return [...counts].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}
