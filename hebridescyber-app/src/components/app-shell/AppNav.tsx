"use client";

import Link from "next/link";
import { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import { Bell, Building2, CircleUser, ClipboardList, Crosshair, Handshake, Inbox, LayoutDashboard, LifeBuoy, ListChecks, ListTodo, Plug, Plus, Radar, ScanSearch, Server, ShieldCheck, Telescope, Timer, TrendingUp, type LucideIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import type { Plan } from "@/components/PlanUpsell";
import { PLAN_LABELS, isLookoutPlan, planIncludes } from "@/lib/planAccess";

/** `group` is the sidebar heading an item sits under: a product, or what the page is for. */
type NavItem = { href: string; label: string; icon: LucideIcon; group?: string };

export const NAV_ITEMS: readonly NavItem[] = [
  { href: "/dashboard", label: "Overview", icon: LayoutDashboard },
  { href: "/dashboard/notices", label: "Notices", icon: Inbox },
  { href: "/dashboard/work", label: "Work list", icon: ListTodo },
  { href: "/dashboard/scans", label: "Scans", icon: ScanSearch, group: "Scanner" },
  { href: "/dashboard/scans/history", label: "Trends", icon: TrendingUp, group: "Scanner" },
  { href: "/dashboard/findings", label: "Findings", icon: ListChecks, group: "Scanner" },
  { href: "/dashboard/assets", label: "Assets", icon: Server, group: "Scanner" },
  { href: "/dashboard/sla", label: "SLAs", icon: Timer, group: "Scanner" },
  { href: "/dashboard/cyber-essentials", label: "Cyber Essentials", icon: ShieldCheck, group: "Compliance" },
  { href: "/dashboard/questionnaires", label: "Questionnaires", icon: ClipboardList, group: "Compliance" },
  { href: "/dashboard/suppliers", label: "Suppliers", icon: Handshake, group: "Compliance" },
  { href: "/dashboard/alerts", label: "Alerts", icon: Bell, group: "Settings" },
  { href: "/dashboard/integrations", label: "Integrations", icon: Plug, group: "Settings" },
  { href: "/account", label: "Account", icon: CircleUser, group: "Settings" },
  { href: "/dashboard/help", label: "Help", icon: LifeBuoy, group: "Settings" },
];

/** Threat Watch's board, shown only while THREAT_WATCH_ENABLED is on (the server layouts pass the flag in). */
const THREATS_ITEM: NavItem = { href: "/dashboard/threats", label: "Threats", icon: Radar, group: "Threat Watch" };

/** Only for customers on a Lookout plan, so nobody else sees an empty reports page. A customer whose
 *  Lookout was sold by hand reaches their reports from LookoutReportsBanner on the overview. */
const LOOKOUT_ITEM: NavItem = { href: "/dashboard/lookout", label: "Reports", icon: Telescope, group: "Lookout" };

/** The way to an engagement's stop button (EngagementBanner.tsx). High in the list, so a phone shows it without scrolling far. */
const TESTING_ITEM: NavItem = { href: "/dashboard/engagements", label: "Testing engagements", icon: Crosshair };

/** An agency's clients (clients.ts), on the plan that has them, or as part of an agency's team. */
const CLIENTS_ITEM: NavItem = { href: "/dashboard/clients", label: "Clients", icon: Building2 };

type NavOptions = { clients?: boolean; threatWatch?: boolean; lookout?: boolean; testing?: boolean };

export function navItems({ threatWatch = false, lookout = false, testing = false, clients = false }: NavOptions = {}): readonly NavItem[] {
  const top = NAV_ITEMS.findIndex((i) => i.group);
  const at = NAV_ITEMS.findIndex((i) => i.group === "Compliance");
  return [...NAV_ITEMS.slice(0, top), ...(clients ? [CLIENTS_ITEM] : []), ...(testing ? [TESTING_ITEM] : []), ...NAV_ITEMS.slice(top, at), ...(threatWatch ? [THREATS_ITEM] : []), ...(lookout ? [LOOKOUT_ITEM] : []), ...NAV_ITEMS.slice(at)];
}

/** Consecutive items with the same heading, in order. */
function grouped(items: readonly NavItem[]): { group?: string; items: NavItem[] }[] {
  const out: { group?: string; items: NavItem[] }[] = [];
  for (const item of items) {
    const last = out[out.length - 1];
    if (last && last.group === item.group) last.items.push(item);
    else out.push({ group: item.group, items: [item] });
  }
  return out;
}

/** The nav href that owns `pathname`: the longest item href that is the path
 *  itself or a segment-prefix of it. Longest-wins is what keeps
 *  /dashboard/scans/history on Trends (not Scans) and /dashboard/scans/abc on
 *  Scans (not Overview). */
export function activeNavHref(pathname: string, items: readonly NavItem[] = NAV_ITEMS): string | null {
  let best: string | null = null;
  for (const { href } of items) {
    const owns = pathname === href || pathname.startsWith(`${href}/`);
    if (owns && (!best || href.length > best.length)) best = href;
  }
  return best;
}

/** How many notices are unread, beside the link to them. */
function Unread({ href, unread }: { href: string; unread: number }) {
  if (href !== "/dashboard/notices" || unread < 1) return null;
  const shown = unread > 99 ? "99+" : unread;
  return (
    <>
      {" "}
      <span className="ml-auto rounded-full bg-neon px-1.5 text-xs font-semibold text-cyberbg" aria-hidden="true">
        {shown}
      </span>
      <span className="sr-only">{`${shown} unread`}</span>
    </>
  );
}

const PLAN_NAMES: Record<Plan, string> = { none: "Free", ...PLAN_LABELS };

type PlanSummary = { plan: Plan; billingPlan: Plan; planStatus: string | null } | null;

function PlanBadge({ summary }: { summary: PlanSummary }) {
  if (!summary) return <Skeleton className="h-18 w-full rounded-lg" />;

  if (summary.planStatus === "past_due") {
    return (
      <div className="rounded-lg border border-danger/30 bg-danger/10 p-3 text-xs">
        <p className="font-semibold text-danger">Payment failed</p>
        <p className="mt-0.5 text-cybermuted">{PLAN_NAMES[summary.billingPlan]} features are paused.</p>
        <Link href="/account" className="mt-2 inline-block font-medium text-neon hover:underline">
          Update billing →
        </Link>
      </div>
    );
  }

  const free = summary.plan === "none";
  return (
    <div className="rounded-lg border border-cyberborder p-3 text-xs">
      <p className="font-mono uppercase tracking-wider text-cybermuted">Plan</p>
      <p className="mt-0.5 text-sm font-semibold text-cybertext">{PLAN_NAMES[summary.plan]}</p>
      <Link href={free ? "/pricing" : "/account"} className="mt-2 inline-block font-medium text-neon hover:underline">
        {free ? "Upgrade →" : "Manage →"}
      </Link>
    </div>
  );
}

const groupId = (group: string) => `app-nav-${group.toLowerCase().replace(/\s+/g, "-")}`;

const hasClients = (summary: PlanSummary) => Boolean(summary && (planIncludes(summary.plan, "agency") || planIncludes(summary.billingPlan, "agency")));
const hasLookout = (summary: PlanSummary) => Boolean(summary && isLookoutPlan(summary.billingPlan));

export function AppSidebar({ summary, className, threatWatch = false, testing = false, teamClients = false, unread = 0 }: { summary: PlanSummary; unread?: number; className?: string; threatWatch?: boolean; testing?: boolean; teamClients?: boolean }) {
  const items = navItems({ threatWatch, testing, lookout: hasLookout(summary), clients: teamClients || hasClients(summary) });
  const active = activeNavHref(usePathname() ?? "", items);
  return (
    <aside className={cn("w-52 shrink-0", className)}>
      <div className="sticky top-6 space-y-6">
        <Button asChild className="w-full">
          <Link href="/dashboard/scans#run-a-scan">
            <Plus aria-hidden="true" />
            New scan
          </Link>
        </Button>
        <nav aria-label="Dashboard" className="space-y-4">
          {grouped(items).map(({ group, items: links }) => (
            <div key={group ?? "top"}>
              {group && <p id={groupId(group)} className="mb-1 px-3 text-xs font-semibold text-cybermuted">{group}</p>}
              <ul className="space-y-0.5" aria-labelledby={group && groupId(group)}>
                {links.map(({ href, label, icon: Icon }) => (
                  <li key={href}>
                    <Link
                      href={href}
                      aria-current={href === active ? "page" : undefined}
                      className={cn(
                        "flex items-center gap-3 rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                        href === active ? "bg-neon/10 text-neon" : "text-cybertext/80 hover:bg-cyberborder/50 hover:text-cybertext"
                      )}
                    >
                      <Icon className="size-4 shrink-0" aria-hidden="true" />
                      {label}
                      <Unread href={href} unread={unread} />
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <PlanBadge summary={summary} />
      </div>
    </aside>
  );
}

/** Below lg: a horizontally scrolling row instead of a second hamburger — the
 *  global Header already owns one, and two stacked menus is a known trap. */
export function AppMobileNav({ summary = null, className, threatWatch = false, testing = false, teamClients = false, unread = 0 }: { summary?: PlanSummary; unread?: number; className?: string; threatWatch?: boolean; testing?: boolean; teamClients?: boolean }) {
  const items = navItems({ threatWatch, testing, lookout: hasLookout(summary), clients: teamClients || hasClients(summary) });
  const active = activeNavHref(usePathname() ?? "", items);
  const row = useRef<HTMLElement>(null);
  // Bring the current page's pill into view: later items start off-screen.
  // Again when a link is added late (engagements, Lookout), which moves it.
  // Only this row scrolls, never the page.
  useEffect(() => {
    const nav = row.current;
    const pill = nav?.querySelector("[aria-current=page]");
    if (!nav || !pill) return;
    const n = nav.getBoundingClientRect();
    const p = pill.getBoundingClientRect();
    nav.scrollLeft += p.left - n.left - (n.width - p.width) / 2;
  }, [active, items.length]);
  return (
    <nav ref={row} aria-label="Dashboard" className={cn("-mx-4 overflow-x-auto px-4 sm:-mx-6 sm:px-6", className)}>
      <ul className="flex gap-2 pb-1">
        {items.map(({ href, label, icon: Icon }) => (
          <li key={href} className="shrink-0">
            <Link
              href={href}
              aria-current={href === active ? "page" : undefined}
              className={cn(
                "flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm font-medium transition-colors",
                href === active
                  ? "border-neon/50 bg-neon/10 text-neon"
                  : "border-cyberborder text-cybermuted hover:text-cybertext"
              )}
            >
              <Icon className="size-4 shrink-0" aria-hidden="true" />
              {label}
              <Unread href={href} unread={unread} />
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
