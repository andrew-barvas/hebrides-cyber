"use client";

import Link from "next/link";
import type { SubscriptionPlan } from "@/lib/planAccess";

export type Plan = "none" | SubscriptionPlan;

const COPY: Record<Plan, { label: string; message: string; cta: string; href: string }> = {
  none: {
    label: "No active plan",
    message: "You're on ad-hoc scans only. Subscribe to Basic for weekly automated monitoring and alerts.",
    cta: "View plans",
    href: "/pricing",
  },
  basic: {
    label: "Basic plan",
    message: "Upgrade to Pro for dependency monitoring and Slack alerts.",
    cta: "Upgrade to Pro",
    href: "/pricing",
  },
  pro: {
    label: "Pro plan",
    message: "Managing more than one site? Agency adds multi-site monitoring and white-label PDF reports.",
    cta: "Upgrade to Agency",
    href: "/pricing",
  },
  agency: {
    label: "Agency plan",
    // Not Tier A: it isn't sold or shown on /pricing (owner decision 2026-10-23).
    message: "Would you rather have an engineer read the results? Lookout adds a written report and review calls.",
    cta: "See Lookout",
    href: "/lookout",
  },
  tier_a: {
    label: "Tier A plan",
    message: "You're on our top tier. Need deeper assurance? Ask about a manual penetration test or an incident response retainer.",
    cta: "Enquire",
    href: "/contact",
  },
  lookout_essentials: {
    label: "Lookout Essentials plan",
    message: "Want a monthly report, fix confirmation within the month and help with security questionnaires? Lookout Assured adds them.",
    cta: "See Lookout Assured",
    href: "/pricing#lookout",
  },
  lookout_assured: {
    label: "Lookout Assured plan",
    message: "Need extra domains, an IP range or a board-ready summary? Ask us for a quote.",
    cta: "Enquire",
    href: "/contact",
  },
};

export default function PlanUpsell({ plan }: { plan: Plan }) {
  const copy = COPY[plan];
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-neon/20 bg-neon/5 p-4">
      <div>
        <p className="font-mono text-xs font-semibold uppercase tracking-wide text-neon/60">{copy.label}</p>
        <p className="mt-1 text-sm text-cybertext/70">{copy.message}</p>
      </div>
      <Link
        href={copy.href}
        className="shrink-0 rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg hover:opacity-90 shadow-glowsm transition-opacity"
      >
        {copy.cta}
      </Link>
    </div>
  );
}
