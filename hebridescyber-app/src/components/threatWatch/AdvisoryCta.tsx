"use client";
// The call to action at the foot of a public advisory page. It renders the
// signed-out version on the server, then swaps once the browser session is
// known. The copy is fixed by the design: the free check reads encryption,
// headers and DNS only, so it never claims to test for the vulnerability.
import { useEffect, useState } from "react";
import Link from "next/link";
import { buttonVariants } from "@/components/ui/button";
import { checksPhrase } from "@/lib/threatWatch/advisoryText";
import type { AssetKind } from "@/lib/threatWatch/reasons";
import { cn } from "@/lib/utils";

export default function AdvisoryCta({ slug, checks, retired }: { slug: string; checks: AssetKind[]; retired: boolean }) {
  const [signedIn, setSignedIn] = useState(false);

  useEffect(() => {
    let cancelled = false;
    import("@/lib/auth").then(({ getSession }) =>
      getSession().then((session) => {
        if (!cancelled) setSignedIn(Boolean(session));
      })
    );
    return () => {
      cancelled = true;
    };
  }, []);

  if (signedIn) {
    if (retired) return null;
    return (
      <div className="mt-10 rounded-lg border border-slate-200 p-6 dark:border-cyberborder">
        <Link href={`/dashboard/threats/${slug}`} className={cn(buttonVariants())}>
          See whether you&apos;re affected
        </Link>
      </div>
    );
  }

  // The engine stops evaluating a threat once it is retired, so this can't say we check for it.
  if (retired) {
    return (
      <section aria-labelledby="advisory-cta" className="mt-10 rounded-lg border border-slate-200 p-6 dark:border-cyberborder">
        <h2 id="advisory-cta" className="text-xl font-semibold text-slatedark dark:text-cybertext">
          Stay ahead of new threats
        </h2>
        <p className="mt-2 text-slatedark/80 dark:text-cybermuted">We no longer check for this one. Sign up to be alerted about the threats we track now.</p>
        <Link href="/signup" className={cn(buttonVariants(), "mt-4")}>
          Start monitoring
        </Link>
      </section>
    );
  }

  const phrase = checksPhrase(checks);
  return (
    <section aria-labelledby="advisory-cta" className="mt-10 rounded-lg border border-slate-200 p-6 dark:border-cyberborder">
      <h2 id="advisory-cta" className="text-xl font-semibold text-slatedark dark:text-cybertext">
        Is your business affected?
      </h2>
      {phrase ? (
        <p className="mt-2 text-slatedark/80 dark:text-cybermuted">Threat Watch checks your own verified {phrase} every day and alerts you if you&apos;re exposed.</p>
      ) : (
        <p className="mt-2 text-slatedark/80 dark:text-cybermuted">
          We can&apos;t check for this one automatically yet. Follow the fix steps above, and sign up to be alerted about threats we can check.
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-3">
        <Link href="/signup" className={cn(buttonVariants())}>
          Start monitoring
        </Link>
        {phrase && (
          <Link href="/check" className={cn(buttonVariants({ variant: "secondary" }))}>
            Free website health check
          </Link>
        )}
      </div>
      {phrase && <p className="mt-3 text-sm text-slatedark/60 dark:text-cybermuted">A general check of encryption and settings. It does not test for this vulnerability.</p>}
    </section>
  );
}
