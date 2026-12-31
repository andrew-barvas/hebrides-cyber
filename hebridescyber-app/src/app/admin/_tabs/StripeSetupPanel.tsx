"use client";

// Whether Stripe is set up the way the site expects (/api/admin/stripe-setup).
// Asked only when pressed: each look is several calls to Stripe.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { LaunchCheck } from "@/lib/exploitReadiness";
import { apiFetch } from "../_shared";
import CheckList from "./CheckList";

export default function StripeSetupPanel({ token }: { token: string }) {
  const [checks, setChecks] = useState<LaunchCheck[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    setBusy(true);
    setError(null);
    try {
      setChecks((await apiFetch<{ checks: LaunchCheck[] }>("/api/admin/stripe-setup", token)).checks);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5 text-sm">
      <h3 className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">// payments set-up</h3>
      <p className="mb-3 text-cybermuted">Asks Stripe whether its settings match the site. It changes nothing. Only a real purchase and refund prove that payments work.</p>
      <Button type="button" variant="secondary" size="sm" onClick={() => void load()} disabled={busy}>
        {busy ? "Checking…" : "Check Stripe"}
      </Button>
      {error && <Alert variant="danger" role="alert" className="mt-3">Couldn&apos;t run the check: {error}</Alert>}
      {checks && <div className="mt-3"><CheckList checks={checks} /></div>}
    </div>
  );
}
