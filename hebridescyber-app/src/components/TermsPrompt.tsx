"use client";

// Asks a signed-in person to accept the Terms of Service: once if they never
// ticked the box at sign-up (older accounts, Google sign-in), and once each
// time the terms change (src/lib/terms.ts). It doesn't block the dashboard,
// and stays away when it can't tell.
import Link from "next/link";
import { useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

type Terms = { version: string; updated: string; accepted: boolean; before: boolean };

export default function TermsPrompt({ token }: { token: string }) {
  const [terms, setTerms] = useState<Terms | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const res = await fetch("/api/account/terms", { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) return;
      const body = (await res.json()) as Terms;
      if (!cancelled) setTerms(body);
    })().catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (!terms || terms.accepted !== false) return null;

  async function accept(version: string) {
    setSaving(true);
    setError(null);
    try {
      const res = await fetch("/api/account/terms", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ version }),
      });
      if (res.ok) {
        setTerms(null);
        return;
      }
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      setError(body.error ?? "We couldn't save that. Please try again.");
    } catch {
      setError("We couldn't reach the server. Please try again.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Alert className="mb-6 print:hidden" title={terms.before ? "Our Terms of Service have changed" : "Please accept our Terms of Service"}>
      <p>
        Read the{" "}
        <Link href="/terms" target="_blank" className="text-neon underline">
          Terms of Service
        </Link>
        , last updated {terms.updated}.
      </p>
      <Button size="sm" className="mt-3" onClick={() => accept(terms.version)} disabled={saving}>
        {saving ? "Saving…" : "I accept the terms"}
      </Button>
      {error && (
        <p role="alert" className="mt-2 text-danger">
          {error}
        </p>
      )}
    </Alert>
  );
}
