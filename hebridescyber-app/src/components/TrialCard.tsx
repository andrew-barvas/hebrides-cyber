"use client";

// Overview: offers the free trial to an account that has never had a plan, and
// tells one on a trial when it ends (CO-02, src/lib/trial.ts). Shows nothing
// while trials are switched off, or when it couldn't tell.
import { useEffect, useState } from "react";
import Link from "next/link";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { activeTestingEnabled } from "@/lib/activeTesting";
import { planEndDate } from "@/lib/planEndDate";
import type { TrialOffer } from "@/lib/trial";

type Props = { token: string | null; plan: string; /** The last day, when they're on a trial. */ trialEndsOn: string | null; onStarted: () => unknown };

export default function TrialCard({ token, plan, trialEndsOn, onStarted }: Props) {
  const [offer, setOffer] = useState<TrialOffer | null>(null);
  const [site, setSite] = useState("");
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notWatched, setNotWatched] = useState(false);
  const ask = plan === "none" && token !== null;

  useEffect(() => {
    if (!ask) return;
    let cancelled = false;
    void fetch("/api/account/trial", { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? (res.json() as Promise<TrialOffer>) : null))
      .catch(() => null)
      .then((body) => {
        if (!cancelled) setOffer(body);
      });
    return () => {
      cancelled = true;
    };
  }, [ask, token]);

  async function start(e: React.FormEvent) {
    e.preventDefault();
    if (!offer?.available) return;
    setStarting(true);
    setError(null);
    try {
      const res = await fetch("/api/account/trial", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ domain: site || offer.sites[0] }),
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string; monitored?: boolean };
      if (!res.ok) throw new Error(body.error ?? "We couldn't start your trial. Please try again.");
      setNotWatched(body.monitored === false);
      await onStarted();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setStarting(false);
    }
  }

  if (trialEndsOn) {
    return (
      <Alert variant="info" title="You're on a free trial of Pro">
        <p>
          It runs until the end of {planEndDate(trialEndsOn)}, then stops by itself.{" "}
          <Link href="/pricing" className="font-medium text-neon hover:underline">
            Choose a plan
          </Link>{" "}
          to keep your scans running.
        </p>
        {notWatched && (
          <p className="mt-2 text-warning">
            Your trial has started, but we couldn&apos;t set up your scans. Please{" "}
            <Link href="/dashboard/assets" className="font-medium text-neon hover:underline">
              add your site under Assets
            </Link>
            .
          </p>
        )}
      </Alert>
    );
  }
  if (!ask || !offer?.available) return null;

  return (
    <Alert variant="success" title={`Try Pro free for ${offer.days} days`}>
      <p>
        We&apos;ll scan one website every day and tell you what changes. No card. It stops by itself after {offer.days} days, and there is one trial per account and per website.
        {activeTestingEnabled() && " Scheduled scans send test attack input, as our terms explain."}
      </p>
      {offer.sites.length === 0 ? (
        <p className="mt-2">
          <Link href="/dashboard/assets#domain-verification" className="font-medium text-neon hover:underline">
            Prove a site is yours
          </Link>{" "}
          first, then come back here to start.
        </p>
      ) : (
        <form onSubmit={start} className="mt-3 flex flex-wrap items-end gap-3">
          <div className="min-w-0 flex-1 basis-56 space-y-1.5">
            <Label htmlFor="trial-site">Website</Label>
            <select
              id="trial-site"
              value={site || offer.sites[0]}
              onChange={(e) => setSite(e.target.value)}
              className="h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:outline-2 focus-visible:outline-neon max-md:h-11 max-md:text-base"
            >
              {offer.sites.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </div>
          <Button type="submit" disabled={starting}>
            {starting ? "Starting…" : "Start free trial"}
          </Button>
        </form>
      )}
      {error && (
        <p role="alert" className="mt-2 text-danger">
          {error}
        </p>
      )}
    </Alert>
  );
}
