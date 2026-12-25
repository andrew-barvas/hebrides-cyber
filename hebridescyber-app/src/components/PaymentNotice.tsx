"use client";

import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

type Billing = { open: () => void; loading: boolean; error: string | null };

export const graceDate = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" });

/** A failed payment: still on until graceUntil, or already paused. */
export default function PaymentNotice({ planStatus, graceUntil, billing }: { planStatus: string | null; graceUntil: string | null; billing: Billing }) {
  if (planStatus !== "past_due" && !graceUntil) return null;
  return (
    <Alert variant={graceUntil ? "warning" : "danger"} title="Your last payment failed">
      <p>
        {graceUntil
          ? `Your scans and paid features carry on until ${graceDate(graceUntil)}. Update your card before then to keep them running.`
          : "Scheduled scans and paid features are paused until your payment goes through."}
      </p>
      <Button variant="secondary" size="sm" className="mt-2" onClick={billing.open} disabled={billing.loading}>
        {billing.loading ? "Opening…" : "Update billing"}
      </Button>
      {billing.error && <p className="mt-2 text-danger">{billing.error}</p>}
    </Alert>
  );
}
