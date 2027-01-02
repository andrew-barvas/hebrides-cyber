"use client";

// The logged-in app frame shared by /dashboard/* and /account: sidebar (lg+)
// or scrolling section tabs (below lg), plus one session/subscription load
// that every page inside reads via useAppSession() instead of each page
// re-fetching it. Because Next keeps a layout mounted across navigations
// between its child routes, moving between dashboard sections no longer
// re-runs the auth + subscription round-trips.
//
// Authentication itself is enforced server-side by src/middleware.ts; the
// signed-out branch here only covers a session that expires mid-visit. The
// MFA (AAL2) step-up check is NOT something middleware does, and used to run
// on /dashboard alone — /account and every /dashboard/* sub-page skipped it.
// Living here, it now covers every route this shell wraps.

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { CloudOff, Lock } from "lucide-react";
import { supabase } from "@/lib/supabaseClient";
import { endIdleSignIn, endOldSignIn, getSession, getMfaAssuranceLevel } from "@/lib/auth";
import { reportSignIn } from "@/lib/browserMark";
import { readForSure } from "@/lib/saveForSure";
import { SIGN_IN_DAYS, signInEnded } from "@/lib/signInAge";
import type { Plan } from "@/components/PlanUpsell";
import { useTeamAccountsOnceRead, type Account } from "@/components/threatWatch/AccountPicker";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import TermsPrompt from "@/components/TermsPrompt";
import { AppMobileNav, AppSidebar } from "./AppNav";
import { EngagementBanner, showTestingLink, useEngagements } from "./EngagementBanner";
import IdleCover from "./IdleCover";
import { useUnreadNotices } from "./useUnreadNotices";

export type AppSession = {
  userId: string;
  email: string | null;
  accessToken: string;
  /** For feature gating: the stored plan only while the subscription is
   *  active, otherwise "none" — a past_due Pro account loses Pro features,
   *  exactly as the dashboard has always behaved. */
  plan: Plan;
  /** The plan as stored regardless of status — for billing display, so a
   *  past_due account still sees which plan it's paying for. */
  billingPlan: Plan;
  planStatus: string | null;
  /** Set while a failed payment is in its grace period: when the plan pauses. */
  graceUntil: string | null;
  /** The last day of a trial or a plan we gave them, YYYY-MM-DD (planEnd.ts). */
  planEndsOn: string | null;
  /** On a free trial (trial.ts), so there is nothing to bill or manage yet. */
  onTrial?: boolean;
  slackWebhookUrl: string;
  teamsWebhookUrl: string;
  refreshSubscription: () => Promise<void>;
  /** Agencies whose clients this person can open as part of the team. Undefined until read. */
  clientTeams?: Account[];
  /** Asks again how many notices are unread, after some were read. */
  refreshNotices?: () => void;
};

const AppSessionContext = createContext<AppSession | null>(null);

export function useAppSession(): AppSession {
  const ctx = useContext(AppSessionContext);
  if (!ctx) throw new Error("useAppSession() must be called inside <AppShell>");
  return ctx;
}

type Identity = { userId: string; email: string | null; accessToken: string };
type Subscription = { billingPlan: Plan; planStatus: string | null; graceUntil: string | null; planEndsOn: string | null; onTrial: boolean; slackWebhookUrl: string; teamsWebhookUrl: string };

export function effectivePlan(billingPlan: Plan, planStatus: string | null): Plan {
  return planStatus === "active" ? billingPlan : "none";
}

export default function AppShell({ children, threatWatch = false }: { children: React.ReactNode; threatWatch?: boolean }) {
  const router = useRouter();
  const pathname = usePathname() ?? "/dashboard";
  const [status, setStatus] = useState<"loading" | "signed-out" | "too-old" | "idle" | "failed" | "ready">("loading");
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [sub, setSub] = useState<Subscription | null>(null);

  const [attempt, setAttempt] = useState(0);

  // Throws when it can't be read: taken as "no subscription", a paying
  // customer's features and saved channels would vanish until a reload.
  const loadSubscription = useCallback(async () => {
    const data = await readForSure("the subscription", () =>
      supabase.from("subscriptions").select("plan, status, source, grace_until, plan_ends_on, slack_webhook_url, ms_teams_webhook_url").maybeSingle()
    );
    setSub({
      billingPlan: ((data?.plan as Plan | undefined) ?? "none"),
      planStatus: (data?.status as string | undefined) ?? null,
      graceUntil: data?.status === "active" ? ((data?.grace_until as string | null) ?? null) : null,
      planEndsOn: data?.status === "active" && (data?.source === "admin" || data?.source === "trial") ? ((data?.plan_ends_on as string | null) ?? null) : null,
      onTrial: data?.status === "active" && data?.source === "trial",
      slackWebhookUrl: (data?.slack_webhook_url as string | null) ?? "",
      teamsWebhookUrl: (data?.ms_teams_webhook_url as string | null) ?? "",
    });
  }, []);

  /** For pages that just changed it. A failed read keeps what is already shown. */
  const refreshSubscription = useCallback(
    () => loadSubscription().catch((err) => console.error("[app-shell] refresh failed:", (err as Error).message)),
    [loadSubscription]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (await endOldSignIn()) {
        if (!cancelled) setStatus("too-old");
        return;
      }
      if (await endIdleSignIn()) {
        if (!cancelled) setStatus("idle");
        return;
      }
      const session = await getSession();
      if (!session) {
        if (!cancelled) setStatus("signed-out");
        return;
      }
      const { currentLevel, nextLevel } = await getMfaAssuranceLevel();
      if (nextLevel && currentLevel !== nextLevel) {
        router.replace("/login/mfa-challenge");
        return;
      }
      await loadSubscription();
      if (cancelled) return;
      setIdentity({ userId: session.user.id, email: session.user.email ?? null, accessToken: session.access_token });
      setStatus("ready");
    })().catch((err) => {
      console.error("[app-shell] init error:", (err as Error).message);
      if (!cancelled) setStatus("failed");
    });
    return () => {
      cancelled = true;
    };
  }, [router, loadSubscription, attempt]);

  // The token changes when it's refreshed (hourly) and when two-step sign-in is
  // completed. Pages must send the current one: the API refuses an expired
  // token, and one from before the second step.
  useEffect(() => {
    const { data } = supabase.auth.onAuthStateChange((_event, session) => {
      if (!session) return;
      setIdentity((prev) =>
        prev && prev.userId === session.user.id && prev.accessToken !== session.access_token
          ? { ...prev, accessToken: session.access_token }
          : prev
      );
    });
    return () => data.subscription.unsubscribe();
  }, []);

  // A page left open past the limit says so, but stays: there may be something
  // typed on it. The sign-in itself ends at /login (getUser).
  const [ended, setEnded] = useState(false);
  const accessToken = identity?.accessToken;
  useEffect(() => {
    if (!accessToken) return;
    const timer = setInterval(() => setEnded(signInEnded(accessToken)), 60_000);
    return () => clearInterval(timer);
  }, [accessToken]);

  // Only once past two-factor: before that the API refuses it.
  useEffect(() => {
    if (accessToken) void reportSignIn(accessToken);
  }, [accessToken]);

  const teams = useTeamAccountsOnceRead(accessToken ?? null);
  const clientTeams = useMemo(() => teams?.filter((t) => t.clients), [teams]);

  const { unread, refreshNotices } = useUnreadNotices(identity?.accessToken, pathname);

  const value = useMemo<AppSession | null>(() => {
    if (!identity || !sub) return null;
    return {
      ...identity,
      ...sub,
      plan: effectivePlan(sub.billingPlan, sub.planStatus),
      refreshSubscription,
      clientTeams,
      refreshNotices,
    };
  }, [identity, sub, refreshSubscription, clientTeams, refreshNotices]);

  const engagements = useEngagements(identity?.accessToken, pathname);
  const testing = showTestingLink(engagements);

  const summary = sub ? { plan: effectivePlan(sub.billingPlan, sub.planStatus), billingPlan: sub.billingPlan, planStatus: sub.planStatus } : null;

  return (
    <div className="relative bg-cyberbg text-cybertext print:bg-white">
      <div className="bg-grid pointer-events-none absolute inset-0 opacity-20 print:hidden" aria-hidden="true" />
      <div className="relative mx-auto flex max-w-6xl gap-8 px-4 py-6 sm:px-6 lg:py-10 print:block print:max-w-none print:p-0">
        <AppSidebar summary={summary} unread={unread} threatWatch={threatWatch} testing={testing} teamClients={Boolean(clientTeams?.length)} className="hidden lg:block print:hidden" />
        <div className="min-w-0 flex-1">
          <AppMobileNav summary={summary} unread={unread} threatWatch={threatWatch} testing={testing} teamClients={Boolean(clientTeams?.length)} className="mb-6 lg:hidden print:hidden" />
          <EngagementBanner engagements={engagements} pathname={pathname} />
          {status === "loading" && <ShellLoading />}
          {(status === "signed-out" || status === "too-old" || status === "idle") && (
            <EmptyState
              icon={<Lock />}
              title="Your session has ended"
              description={status === "too-old" ? `It has been ${SIGN_IN_DAYS} days since you signed in. Sign in again to pick up where you left off.` : status === "idle" ? "Nobody had used this browser for the time you chose, so we signed it out. Sign in again to carry on." : "Sign in again to pick up where you left off."}
              action={
                <Button asChild>
                  <Link href={`/login?redirect=${encodeURIComponent(pathname)}`}>Sign in</Link>
                </Button>
              }
            />
          )}
          {status === "failed" && (
            <EmptyState
              icon={<CloudOff />}
              title="We couldn't load your account"
              description="Something went wrong on our side or with your connection. You're still signed in, and nothing has changed."
              action={
                <Button
                  onClick={() => {
                    setStatus("loading");
                    setAttempt((n) => n + 1);
                  }}
                >
                  Try again
                </Button>
              }
            />
          )}
          {status === "ready" && value && <IdleCover />}
          {status === "ready" && ended && (
            <Alert variant="warning" role="alert" title="Your session has ended" className="sticky top-2 z-40 mb-6 bg-cyberpanel print:hidden">
              It has been {SIGN_IN_DAYS} days since you signed in, so nothing more can be saved from this page. Copy anything you need, then{" "}
              <Link href={`/login?redirect=${encodeURIComponent(pathname)}`} className="text-neon underline">
                sign in again
              </Link>
              .
            </Alert>
          )}
          {status === "ready" && value && <TermsPrompt token={value.accessToken} />}
          {status === "ready" && value && <AppSessionContext.Provider value={value}>{children}</AppSessionContext.Provider>}
        </div>
      </div>
    </div>
  );
}

function ShellLoading() {
  return (
    <div className="space-y-6" aria-busy="true">
      <p className="sr-only" role="status">
        Loading…
      </p>
      <Skeleton className="h-9 w-48" />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-28 rounded-xl" />
        ))}
      </div>
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}
