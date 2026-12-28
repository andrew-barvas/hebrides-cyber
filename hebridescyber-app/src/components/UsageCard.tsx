"use client";

// Account: what this account has used this month and last (CO-01).
import { useEffect, useState } from "react";
import UsageTable from "@/components/UsageTable";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import type { AccountUsage } from "@/lib/accountUsage";

async function load(token: string): Promise<AccountUsage | "failed"> {
  try {
    const res = await fetch("/api/account/usage", { headers: { Authorization: `Bearer ${token}` } });
    return res.ok ? ((await res.json()) as AccountUsage) : "failed";
  } catch {
    return "failed";
  }
}

export default function UsageCard({ token }: { token: string | null }) {
  const [usage, setUsage] = useState<AccountUsage | "failed" | null>(null);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    void load(token).then((body) => {
      if (!cancelled) setUsage(body);
    });
    return () => {
      cancelled = true;
    };
  }, [token]);

  return (
    <Card>
      <CardTitle className="mb-4">usage</CardTitle>
      <CardDescription className="mb-4">What your account has used. These figures are for your information and don&apos;t change what you pay.</CardDescription>
      {usage === null ? (
        <p className="text-sm text-cybermuted">Loading…</p>
      ) : usage === "failed" ? (
        <p role="alert" className="text-sm text-warning">
          We couldn&apos;t load your usage. Refresh the page to try again.
        </p>
      ) : (
        <UsageTable usage={usage} />
      )}
    </Card>
  );
}
