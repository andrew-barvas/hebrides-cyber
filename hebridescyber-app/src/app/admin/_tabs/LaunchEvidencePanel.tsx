"use client";

// What has really happened on the live site, for the launch list
// (/api/admin/launch-evidence). Read only when pressed: it goes through every scan.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { LaunchCheck } from "@/lib/exploitReadiness";
import { apiFetch } from "../_shared";
import CheckList from "./CheckList";

export default function LaunchEvidencePanel({ token }: { token: string }) {
  const [checks, setChecks] = useState<LaunchCheck[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    setBusy(true);
    setError(null);
    try {
      setChecks((await apiFetch<{ checks: LaunchCheck[] }>("/api/admin/launch-evidence", token)).checks);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5 text-sm">
      <h3 className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">// launch evidence</h3>
      <p className="mb-3 text-cybermuted">Looks for each thing having happened on the live site, with a real or a test account. It changes nothing. &ldquo;Not seen yet&rdquo; doesn&apos;t mean broken.</p>
      <Button type="button" variant="secondary" size="sm" onClick={() => void load()} disabled={busy}>
        {busy ? "Checking…" : "Check what has happened"}
      </Button>
      {error && <Alert variant="danger" role="alert" className="mt-3">Couldn&apos;t run the check: {error}</Alert>}
      {checks && <div className="mt-3"><CheckList checks={checks} /></div>}
    </div>
  );
}
