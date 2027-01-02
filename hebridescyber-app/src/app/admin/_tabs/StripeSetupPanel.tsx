"use client";

// Whether Stripe is set up the way the site expects, and a button that adds what
// is missing (/api/admin/stripe-setup). Asked only when pressed: each look is
// several calls to Stripe.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { LaunchCheck } from "@/lib/exploitReadiness";
import type { StripeApplied } from "@/lib/stripeApply";
import { apiFetch } from "../_shared";
import CheckList from "./CheckList";

export default function StripeSetupPanel({ token }: { token: string }) {
  const [checks, setChecks] = useState<LaunchCheck[] | null>(null);
  const [applied, setApplied] = useState<StripeApplied | null>(null);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(apply: boolean) {
    setBusy(true);
    setError(null);
    setAsking(false);
    try {
      if (apply) {
        const { checks: after, ...done } = await apiFetch<StripeApplied & { checks: LaunchCheck[] }>("/api/admin/stripe-setup", token, { method: "POST", body: JSON.stringify({ confirm: true }) });
        setApplied(done);
        setChecks(after);
      } else {
        setChecks((await apiFetch<{ checks: LaunchCheck[] }>("/api/admin/stripe-setup", token)).checks);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const settings = Object.entries(applied?.settings ?? {});
  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5 text-sm">
      <h3 className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">// payments set-up</h3>
      <p className="mb-3 text-cybermuted">Asks Stripe whether its settings match the site. Checking changes nothing. Only a real purchase and refund prove that payments work.</p>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" size="sm" onClick={() => void run(false)} disabled={busy}>
          {busy ? "Working…" : "Check Stripe"}
        </Button>
        {checks?.some((c) => c.status === "todo") && !asking && (
          <Button type="button" size="sm" onClick={() => setAsking(true)} disabled={busy}>
            Set up what&apos;s missing
          </Button>
        )}
      </div>
      {asking && (
        <Alert variant="warning" title="Change your Stripe account?" className="mt-3">
          <p>This adds missing prices at the amounts on our pricing page, turns on missing webhook events, and lets customers use the billing page to change plan, cancel and update their card. It doesn&apos;t change or remove anything already on. Nothing new goes on sale until you save the settings it gives you.</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button type="button" size="sm" onClick={() => void run(true)}>
              Yes, set it up
            </Button>
            <Button type="button" variant="secondary" size="sm" onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </Alert>
      )}
      {error && <Alert variant="danger" role="alert" className="mt-3">That didn&apos;t work: {error}</Alert>}
      {applied && (
        <div role="status" className="mt-3 space-y-3">
          {applied.problems.length > 0 && (
            <Alert variant="danger" title="Some of it couldn't be done">
              <ul>{applied.problems.map((p) => <li key={p}>{p}</li>)}</ul>
            </Alert>
          )}
          <div>
            <p className="text-cybertext">{applied.made.length > 0 ? "Added in Stripe:" : "Nothing new was added."}</p>
            <ul className="list-disc pl-5 text-cybermuted">{applied.made.map((m) => <li key={m}>{m}</li>)}</ul>
          </div>
          {settings.length > 0 && (
            <div>
              <p className="text-cybertext">Save these in Azure, under Environment variables, when you want them on sale:</p>
              <pre className="mt-1 overflow-x-auto rounded-md border border-cyberborder bg-cyberbg p-3 text-xs text-cybertext">{settings.map(([name, id]) => `${name}=${id}`).join("\n")}</pre>
            </div>
          )}
        </div>
      )}
      {checks && <div className="mt-3"><CheckList checks={checks} /></div>}
    </div>
  );
}
