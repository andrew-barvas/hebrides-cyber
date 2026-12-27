"use client";

// Pricing copy sourced from marketing/03-pricing-page.md.
// Subscription buttons call /api/stripe/create-checkout-session (real
// Stripe Checkout) — see that file's TODO about setting real Price IDs.
// The one-off audit button stays a contact link since that is
// a scoped, invoiced engagement, not a self-serve subscription.

import { TRIAL, cadenceLabel, priceLabel, sitesLabel } from "@/lib/entitlements";
import { Suspense, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { getSession } from "@/lib/auth";
import LookoutCheckout from "@/components/LookoutCheckout";
import { AUDIT_TIERS } from "@/lib/auditTiers";

class CheckoutError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
  }
}

// Stripe sends a customer who backs out of checkout to /pricing?checkout=cancelled.
// Read in its own component, under Suspense, so the page still renders statically.
type CheckoutPlan = "basic" | "pro" | "agency";
const CHECKOUT_PLANS: readonly CheckoutPlan[] = ["basic", "pro", "agency"];

/**
 * Back from sign-up with ?checkout=<plan> (subscribe() sent a signed-out
 * visitor there): start that plan's checkout once, if they are now signed in.
 */
function ResumeCheckout({ onResume }: { onResume: (plan: CheckoutPlan) => void }) {
  const params = useSearchParams();
  const done = useRef(false);
  useEffect(() => {
    const plan = params?.get("checkout");
    if (done.current || !plan || !(CHECKOUT_PLANS as readonly string[]).includes(plan)) return;
    done.current = true;
    void getSession().then((session) => {
      if (session) onResume(plan as CheckoutPlan);
    });
  }, [params, onResume]);
  return null;
}

function CheckoutCancelledNotice() {
  const params = useSearchParams();
  if (params?.get("checkout") !== "cancelled") return null;
  return (
    <p role="status" className="mb-5 text-sm text-cybertext/70">
      Checkout cancelled, so nothing was charged. Pick a plan whenever you&apos;re ready.
    </p>
  );
}

// Tier A is deliberately not sold here (SPRINT-PLAN H6: hidden). Every
// feature it would add (strix, cairn, credential spraying) is `not_configured`,
// and there is no customer path to the offensive profile; owner decision
// 2026-10-23: "leave not_configured, do not market". The plan still exists
// for accounts that already have it; checkout refuses it (soldOnline, stripePrices.ts).
const subscriptions: Array<{
  id: "basic" | "pro" | "agency";
  name: string;
  price: string;
  tagline: string;
  features: string[];
  highlight?: boolean;
}> = [
  {
    id: "basic",
    name: "Basic",
    price: priceLabel("basic"),
    tagline: "Continuous monitoring for a single site.",
    features: [
      sitesLabel("basic"),
      cadenceLabel("basic"),
      "Monthly Security Score email",
      "Critical-finding alerts",
    ],
  },
  {
    id: "pro",
    name: "Pro",
    price: priceLabel("pro"),
    tagline: "Everything in Basic, plus faster scans and integrations.",
    features: [
      sitesLabel("pro"),
      cadenceLabel("pro"),
      "Dependency & CI/CD scanning",
      "Slack & Microsoft Teams alerts",
      "Uptime alerts via your UptimeRobot account",
      "Security questionnaire answers drafted from your own evidence, for you to review",
    ],
    highlight: true,
  },
  {
    id: "agency",
    name: "Agency",
    price: priceLabel("agency"),
    tagline: "Everything in Pro, plus team & client-facing tools.",
    features: [
      sitesLabel("agency"),
      "Team collaboration & roles",
      "White-label PDF reports",
      "Authenticated (logged-in) scanning",
      "Priority support",
    ],
  },
];

export default function PricingPlans({ trial }: { trial: boolean }) {
  const [loadingPlan, setLoadingPlan] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; code?: string } | null>(null);

  const router = useRouter();

  async function subscribe(plan: CheckoutPlan) {
    setError(null);
    setLoadingPlan(plan);
    try {
      const session = await getSession();
      if (!session) {
        // Create an account (or sign in) and come straight back to this plan's checkout.
        router.push(`/signup?redirect=${encodeURIComponent(`/pricing?checkout=${plan}`)}`);
        return;
      }
      const res = await fetch("/api/stripe/create-checkout-session", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
        body: JSON.stringify({ plan }),
      });
      const body = await res.json();
      if (!res.ok) throw new CheckoutError(body.error ?? `Checkout failed (${res.status})`, body.code);
      // react-hooks/immutability treats window.location as a value being
      // mutated; assigning href is just a navigation to Stripe Checkout.
      // eslint-disable-next-line react-hooks/immutability
      window.location.href = body.url;
    } catch (err) {
      setError({ message: (err as Error).message, code: err instanceof CheckoutError ? err.code : undefined });
    } finally {
      setLoadingPlan(null);
    }
  }

  /** The trial is started from the Overview, once they've proved a site. */
  async function tryPro() {
    router.push((await getSession()) ? "/dashboard" : "/signup?redirect=%2Fdashboard");
  }

  return (
    <div className="bg-cyberbg min-h-screen">
      {/* Hero */}
      <section className="relative overflow-hidden bg-cyberbg px-6 py-20 text-center">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative">
          <p className="mb-3 font-mono text-sm text-neon" aria-hidden="true">
            <span className="text-cybertext/60">$</span> pricing.list()
          </p>
          <h1 className="text-4xl font-bold text-cybertext">Pricing</h1>
          <p className="mx-auto mt-4 max-w-xl text-cybertext/70">
            Choose a monthly plan and cancel when you like, or have a single
            check done for you.
          </p>
          <ul className="mt-6 flex flex-wrap justify-center gap-x-6 gap-y-1 text-sm">
            <li><a href="#scanner" className="inline-flex items-center text-neon hover:underline">Scanner, from £20 a month</a></li>
            <li><a href="#lookout" className="inline-flex items-center text-neon hover:underline">Lookout, from £149 a month</a></li>
            <li><a href="#audits" className="inline-flex items-center text-neon hover:underline">One-off check, £300</a></li>
          </ul>
        </div>
      </section>

      <div className="mx-auto max-w-5xl px-6 pb-20 pt-12">
        {/* Monthly subscriptions */}
        <h2 id="scanner" className="mb-2 scroll-mt-16 text-2xl font-bold text-cybertext">Scanner plans</h2>
        <p className="mb-6 text-sm text-cybermuted">
          Self-serve monitoring of your own websites, billed monthly. Your first scan is free, before you choose a plan.{" "}
          <Link href="/scanner" className="text-neon">What Scanner does</Link>
        </p>
        <Suspense fallback={null}>
          <CheckoutCancelledNotice />
          <ResumeCheckout onResume={subscribe} />
        </Suspense>
        {error && (
          <p role="alert" className="mb-5 text-sm text-red-400">
            {error.message}
            {error.code === "checkout_unavailable" && (
              <>
                {" "}
                <Link href="/contact" className="font-semibold text-neon hover:underline">
                  Contact us
                </Link>
              </>
            )}
            {error.code === "already_subscribed" && (
              <>
                {" "}
                <Link href="/account" className="font-semibold text-neon hover:underline">
                  Your account
                </Link>
              </>
            )}
          </p>
        )}
        <div className="grid gap-5 sm:grid-cols-3">
          {subscriptions.map((p) => (
            <div
              key={p.id}
              className={`flex flex-col rounded-xl border p-6 ${
                p.highlight
                  ? "border-neon bg-cyberpanel shadow-glow"
                  : "border-cyberborder bg-cyberpanel"
              }`}
            >
              {p.highlight && (
                <span className="mb-3 self-start rounded-full border border-neon px-2 py-0.5 font-mono text-[10px] text-neon">
                  Recommended
                </span>
              )}
              <h3 className="text-base font-semibold text-cybertext">{p.name}</h3>
              <p className="my-3 font-mono text-3xl font-bold text-neon">{p.price}</p>
              <p className="mb-3 text-sm text-cybertext/60">{p.tagline}</p>
              <ul className="flex-1 space-y-2 text-sm text-cybertext/80">
                {p.features.map((f) => (
                  <li key={f} className="flex items-start gap-2">
                    <span className="mt-0.5 text-neon" aria-hidden="true">✓</span>
                    <span>{f}</span>
                  </li>
                ))}
              </ul>
              <button
                onClick={() => subscribe(p.id)}
                disabled={loadingPlan === p.id}
                className={`mt-5 rounded-md px-4 py-2 text-sm font-semibold transition-opacity disabled:opacity-50 ${
                  p.highlight
                    ? "bg-neon text-cyberbg shadow-glow hover:opacity-90"
                    : "border border-neon text-neon hover:bg-neon hover:text-cyberbg transition-colors"
                }`}
              >
                {loadingPlan === p.id ? "Redirecting…" : "Get started"}
              </button>
            </div>
          ))}
        </div>

        {trial && (
          <div className="mt-5 flex flex-col gap-3 rounded-xl border border-neon/40 bg-cyberpanel p-5 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="text-base font-semibold text-cybertext">Try Pro free for {TRIAL.days} days</h3>
              <p className="mt-1 text-sm text-cybertext/70">
                Daily scans of one website you&apos;ve proved is yours. No card, and it stops by itself. One trial per account and per website, for accounts that haven&apos;t had a plan.
              </p>
            </div>
            <button onClick={tryPro} className="shrink-0 rounded-md border border-neon px-4 py-2 text-sm font-semibold text-neon transition-colors hover:bg-neon hover:text-cyberbg">
              Start a free trial
            </button>
          </div>
        )}

        <p className="mt-4 text-sm text-cybertext/70" id="what-counts">
          <span className="font-semibold text-cybertext">What counts as a monitored site?</span> One web address you add, such as{" "}
          <span className="font-mono">shop.example.com</span>. Subdomains we find under it are watched for new hostnames, takeover risks
          and expiring certificates without using up a site; add one as its own site when you want it fully scanned. Your dashboard shows
          how many sites you&apos;ve used.
        </p>

        <p className="mt-4 text-xs text-cybertext/50">
          By subscribing you agree to our{" "}
          <Link href="/terms" className="text-neon hover:underline">
            Terms of Service
          </Link>{" "}
          and{" "}
          <Link href="/privacy" className="text-neon hover:underline">
            Privacy Policy
          </Link>
          .
        </p>

        <p className="mt-6 font-mono text-xs text-cybertext/60">
          Not signed in?{" "}
          <Link href="/login" className="text-neon hover:underline">
            Sign in
          </Link>{" "}
          or{" "}
          <Link href="/signup" className="text-neon hover:underline">
            create an account
          </Link>
          . Choosing a plan while signed out takes you through creating an account and straight back to checkout.
        </p>

        {/* Lookout, the managed exposure review. Its checkout lives here on the
            main site, not on /lookout: the lookout subdomain redirects every
            other path (the checkout API included) and carries no sign-in
            session, so /lookout's plan buttons link here instead. */}
        <section id="lookout" aria-labelledby="lookout-heading" className="mt-16 scroll-mt-16">
          <h2 id="lookout-heading" className="mb-2 text-2xl font-bold text-cybertext">
            Lookout plans
          </h2>
          <p className="mb-6 text-sm text-cybermuted">
            The same checks across your whole estate, reviewed by an engineer, with a written report and review calls.{" "}
            <Link href="/lookout" className="text-neon">What Lookout includes</Link>
          </p>
          <LookoutCheckout />
        </section>

        <section id="audits" aria-labelledby="one-off-heading" className="mt-16 scroll-mt-16">
          <h2 id="one-off-heading" className="mb-6 font-mono text-xs uppercase tracking-widest text-cybertext/70">
            One-off check
          </h2>
          {AUDIT_TIERS.map((p) => (
            <div
              key={p.id}
              className="flex flex-col gap-4 rounded-xl border border-cyberborder bg-cyberpanel p-6 sm:flex-row sm:items-center sm:justify-between"
            >
              <div>
                <h3 className="text-base font-semibold text-cybertext">
                  {p.name} <span className="ml-2 font-mono text-neon">{p.price}</span>
                </h3>
                <p className="mt-1 text-sm text-cybertext/60">{p.desc}</p>
              </div>
              <Link
                href="/contact"
                className="shrink-0 rounded-md border border-neon px-4 py-2 text-center text-sm font-semibold text-neon hover:bg-neon hover:text-cyberbg transition-colors"
              >
                Enquire
              </Link>
            </div>
          ))}
        </section>
      </div>
    </div>
  );
}
