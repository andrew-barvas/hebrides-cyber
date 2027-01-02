"use client";

// Account — who you are, what you pay for, who's on your team, how you sign
// in. Everything that connects Hebrides Cyber to another system (API keys,
// webhooks, repo, API spec, Jira/Linear, on-call) lives under
// /dashboard/integrations now.

import { useEffect, useState } from "react";
import Link from "next/link";
import { supabase } from "@/lib/supabaseClient";
import { useBillingPortal } from "@/lib/useBillingPortal";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PLAN_LABELS, planIncludes } from "@/lib/planAccess";
import RequestAudit from "@/components/RequestAudit";
import TeamSection from "@/components/TeamSection";
import UsageCard from "@/components/UsageCard";
import TwoFactor from "@/components/TwoFactor";
import IdleSignOut from "@/components/IdleSignOut";
import SignedInDevices from "@/components/SignedInDevices";
import BrandingSection from "@/components/BrandingSection";
import AccountDeletion from "@/components/AccountDeletion";
import AccountExport from "@/components/AccountExport";
import { graceDate } from "@/components/PaymentNotice";
import PlanEndNote from "@/components/PlanEndNote";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

const PLAN_NAMES: Record<string, string> = { none: "No plan", ...PLAN_LABELS };

export default function AccountPage() {
  const { email, userId, accessToken, plan, billingPlan, planStatus, graceUntil, planEndsOn, onTrial } = useAppSession();
  const billing = useBillingPortal();
  const [branding, setBranding] = useState<{ logoUrl: string | null; name: string | null } | "unread" | null>(null);

  // White-label branding is Agency-only and not part of the shared session.
  useEffect(() => {
    if (!planIncludes(plan, "agency")) return;
    supabase
      .from("subscriptions")
      .select("brand_logo_url, brand_name")
      .maybeSingle()
      .then(({ data, error }) =>
        // Never as if nothing were set: saving that would wipe the name.
        setBranding(error ? "unread" : { logoUrl: (data?.brand_logo_url as string | null) ?? null, name: (data?.brand_name as string | null) ?? null })
      );
  }, [plan]);

  return (
    <div className="space-y-8">
      <PageHeader eyebrow="$ ./account" title="Account" description="Profile, billing, team and sign-in security." />

      <Alert variant="info" title="Looking for API keys, webhooks or integrations?">
        <p>
          They now live together under{" "}
          <Link href="/dashboard/integrations" className="font-medium text-neon hover:underline">
            Integrations
          </Link>
          .
        </p>
      </Alert>

      <Card>
        <CardTitle className="mb-4">profile</CardTitle>
        <dl className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <dt className="text-cybermuted">Email</dt>
            <dd className="break-all font-mono text-neon/80">{email}</dd>
          </div>
        </dl>
        <CardDescription className="mt-4 text-xs">
          Signing in uses this address. To change it, contact us — we&apos;ll move your scans and subscription across.
        </CardDescription>
      </Card>

      <Card>
        <CardTitle className="mb-4">plan &amp; billing</CardTitle>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-lg font-bold text-neon">
              {PLAN_NAMES[billingPlan] ?? billingPlan}
              {onTrial && " (free trial)"}
            </p>
            <PlanEndNote endsOn={planEndsOn} />
            {graceUntil && <p className="mt-1 text-xs text-warning">Your last payment failed. Update your card before {graceDate(graceUntil)} to keep your plan running.</p>}
            {planStatus === "past_due" && <p className="mt-1 text-xs text-warning">Your last payment failed, so your plan is paused. Update your card to start it again.</p>}
            {billingPlan === "none" && (
              <p className="mt-1 text-xs text-cybermuted">
                You&apos;re on the free tier.{" "}
                <Link href="/pricing" className="text-neon hover:underline">
                  Compare plans
                </Link>
              </p>
            )}
          </div>
          {/* Someone on a trial has nothing in Stripe to manage. */}
          {onTrial ? (
            <Button asChild variant="secondary">
              <Link href="/pricing">Choose a plan</Link>
            </Button>
          ) : billingPlan !== "none" && (
            <Button variant="secondary" onClick={billing.open} disabled={billing.loading}>
              {billing.loading ? "Opening…" : "Manage billing"}
            </Button>
          )}
        </div>
        {billing.error && (
          <Alert variant="danger" className="mt-3">
            {billing.error}
          </Alert>
        )}
      </Card>

      <UsageCard token={accessToken} />

      {branding === "unread" && <Alert variant="danger">Couldn&apos;t load your report branding. Refresh to try again.</Alert>}
      {planIncludes(plan, "agency") && branding && branding !== "unread" && (
        <BrandingSection token={accessToken} initialLogoUrl={branding.logoUrl} initialBrandName={branding.name} />
      )}

      <TeamSection token={accessToken} currentUserId={userId} />

      <TwoFactor />

      <SignedInDevices token={accessToken} />

      <IdleSignOut />

      <RequestAudit token={accessToken} />

      <Card>
        <CardTitle className="mb-4">activity log</CardTitle>
        <CardDescription>Who changed what on your account: the team, keys, sites, findings and reports. Entries are kept for 12 months.</CardDescription>
        <Link href="/account/activity" className="mt-4 inline-flex min-h-6 items-center text-sm font-medium text-neon hover:underline max-md:min-h-11">
          Open the activity log
        </Link>
      </Card>

      <AccountExport token={accessToken} />

      <AccountDeletion token={accessToken} />
    </div>
  );
}
