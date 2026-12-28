"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";

/** Cancels a scan that hasn't finished. The page's own polling notices when it has stopped. */
export function CancelScan({ scanId, token }: { scanId: string; token: string | null }) {
  const [step, setStep] = useState<"idle" | "confirm" | "sending" | "asked">("idle");
  const [error, setError] = useState<string | null>(null);

  async function cancel() {
    setStep("sending");
    setError(null);
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/cancel`, { method: "POST", headers: { Authorization: `Bearer ${token}` } });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Could not cancel this scan. Try again.");
      setStep("asked");
    } catch (err) {
      setError((err as Error).message);
      setStep("idle");
    }
  }

  if (step === "asked") {
    return <p role="status" className="text-sm text-cybermuted">Stopping the scan. Checks already under way finish first, which can take a few minutes. Nothing will be saved.</p>;
  }
  return (
    <div className="space-y-2">
      {step === "idle" ? (
        <Button variant="secondary" size="sm" disabled={!token} onClick={() => setStep("confirm")}>Cancel scan</Button>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-sm text-cybertext">Stop this scan? No results will be saved.</p>
          <Button variant="danger" size="sm" disabled={step === "sending"} onClick={cancel}>{step === "sending" ? "Cancelling…" : "Yes, cancel it"}</Button>
          <Button variant="secondary" size="sm" disabled={step === "sending"} onClick={() => setStep("idle")}>Keep scanning</Button>
        </div>
      )}
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    </div>
  );
}
