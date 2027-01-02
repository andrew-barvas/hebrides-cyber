"use client";

// The owner's set-up steps that the site can check for itself (/api/admin/site-setup).
// Asked only when pressed: it calls GitHub and reads storage.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { LaunchCheck } from "@/lib/exploitReadiness";
import { apiFetch } from "../_shared";
import CheckList from "./CheckList";

export default function SiteSetupPanel({ token }: { token: string }) {
  const [checks, setChecks] = useState<LaunchCheck[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function look() {
    setBusy(true);
    setError(null);
    try {
      setChecks((await apiFetch<{ checks: LaunchCheck[] }>("/api/admin/site-setup", token)).checks);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5 text-sm">
      <h3 className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">// site set-up</h3>
      <p className="mb-3 text-cybermuted">Checks the set-up steps that the site can see for itself. It changes nothing.</p>
      <Button type="button" variant="secondary" size="sm" onClick={() => void look()} disabled={busy}>
        {busy ? "Checking…" : "Check the site"}
      </Button>
      {error && <Alert variant="danger" role="alert" className="mt-3">That didn&apos;t work: {error}</Alert>}
      {checks && <div className="mt-3"><CheckList checks={checks} /></div>}
    </div>
  );
}
