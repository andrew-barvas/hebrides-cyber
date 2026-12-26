"use client";

// Overview: says when an account is paying and something isn't being scanned,
// and why (SC-13). The scheduler skips a site without a current proof and says
// nothing, so a lapsed proof used to look like a quiet week.
import { useEffect, useState } from "react";
import Link from "next/link";
import { supabase } from "@/lib/supabaseClient";
import { isLookoutPlan } from "@/lib/planAccess";
import { isVerificationCurrent } from "@/lib/verificationExpiry";
import { Alert } from "@/components/ui/alert";

type Proof = { domain: string; verified_at: string | null; expires_at: string | null };

/** Pure: the monitored hosts with no current proof. */
export function unscannedHosts(targetUrls: readonly string[], proofs: readonly Proof[], now: Date = new Date()): string[] {
  const proved = new Set(proofs.filter((p) => isVerificationCurrent(p, now)).map((p) => p.domain.toLowerCase()));
  const hosts = targetUrls.flatMap((url) => {
    try {
      return [new URL(url).hostname.toLowerCase()];
    } catch {
      return [];
    }
  });
  return [...new Set(hosts)].filter((h) => !proved.has(h));
}

type State = { monitored: number; unscanned: string[] } | null;

export default function MonitoringNotice({ ownerId, plan }: { ownerId: string | null; plan: string }) {
  const [state, setState] = useState<State>(null);
  const paid = plan !== "none";

  useEffect(() => {
    if (!paid || !ownerId) return;
    let cancelled = false;
    void (async () => {
      const [targets, proofs, user] = await Promise.all([
        supabase.from("monitored_targets").select("target_url, paused_at").eq("owner", ownerId),
        supabase.from("verifications").select("domain, verified_at, expires_at").eq("owner", ownerId).not("verified_at", "is", null),
        supabase.from("users").select("is_admin").eq("id", ownerId).maybeSingle(),
      ]);
      // A failed read says nothing rather than something wrong. Admins are scanned without a proof.
      if (cancelled || targets.error || proofs.error || user.error || (user.data as { is_admin?: boolean } | null)?.is_admin) return;
      const sites = (targets.data ?? []) as { target_url: string; paused_at?: string | null }[];
      // Proving a paused site wouldn't start its scans (PausedSites.tsx explains those).
      const urls = sites.filter((t) => !t.paused_at).map((t) => t.target_url);
      setState({ monitored: sites.length, unscanned: unscannedHosts(urls, (proofs.data ?? []) as Proof[]) });
    })();
    return () => {
      cancelled = true;
    };
  }, [ownerId, paid]);

  if (!paid || !state) return null;

  if (state.unscanned.length > 0) {
    return (
      <Alert variant="warning" title={state.unscanned.length === 1 ? "One of your sites isn't being scanned" : `${state.unscanned.length} of your sites aren't being scanned`}>
        <p>
          We have no current proof that you control <span className="break-all font-mono">{state.unscanned.join(", ")}</span>.{" "}
          <Link href="/dashboard/assets#domain-verification" className="font-medium text-neon hover:underline">
            Prove it&apos;s yours
          </Link>{" "}
          and scans start again.
        </p>
      </Alert>
    );
  }
  // Lookout's sites are agreed on the onboarding call, so having none yet is normal.
  if (state.monitored === 0 && !isLookoutPlan(plan)) {
    return (
      <Alert variant="warning" title="Nothing is being scanned yet">
        <p>
          Your plan is active, but no site is monitored.{" "}
          <Link href="/dashboard/assets#domain-verification" className="font-medium text-neon hover:underline">
            Prove a site is yours
          </Link>{" "}
          and we&apos;ll start scanning it automatically. If you already have, add it under Monitored sites on the same page.
        </p>
      </Alert>
    );
  }
  return null;
}
