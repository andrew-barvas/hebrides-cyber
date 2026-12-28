"use client";

// Proving control of a domain before scanning it. Two steps against
// /api/verify-ownership: "start" returns the DNS record and file to add,
// "check" looks them up. A failed check comes back with `hints` saying what
// each method found (no TXT record yet, a redirect, the wrong file contents),
// so the customer knows what to fix rather than just "not verified yet".
// Domains already started are listed from `verifications` (owner-readable
// under RLS), so instructions survive a page reload.

import { activeTestingEnabled } from "@/lib/activeTesting";
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { getSession } from "@/lib/auth";
import { checkedSite, forgetCheckedSite } from "@/lib/checkedSite";
import { supabase } from "@/lib/supabaseClient";
import { isVerificationCurrent } from "@/lib/verificationExpiry";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { MonitoringStatus } from "@/lib/startMonitoring";
import { MONITORED_TARGETS_CHANGED } from "./TenantDomainSuggestions";

type StartResponse = {
  domain: string;
  token: string;
  verified: boolean;
  dnsRecord: { type: string; name: string; value: string };
  file: { url: string; contents: string };
};

type Monitoring = { status: MonitoringStatus | "failed"; limit?: number };
type CheckResponse = { verified: boolean; hints?: string[]; monitoring?: Monitoring };

/** What happens to a newly proved site, or null when there's nothing to add. */
function monitoringMessage(m: Monitoring | undefined): string | null {
  switch (m?.status) {
    case "monitored":
      return "We'll scan it automatically on your plan's schedule, starting within a day. You can stop that, or choose lighter checks, under Monitored sites.";
    case "at_limit":
      return `It won't be scanned automatically: your plan's ${m.limit === 1 ? "one monitored site is" : `${m.limit} monitored sites are`} in use. Remove one under Monitored sites, or upgrade.`;
    case "by_arrangement":
      return "We'll agree on your onboarding call which sites Lookout checks, and when they start.";
    case "failed":
      return "We couldn't set up its automatic scans just now. Add it under Monitored sites.";
    default:
      return null;
  }
}

// lapsed: was verified, but the daily re-check couldn't find the record or
// file and the verification expired (migration 107), so scans have stopped.
type KnownDomain = { domain: string; verified: boolean; lapsed: boolean; expiresAt: string | null };

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={`Copy ${label}`}
      onClick={async () => {
        await navigator.clipboard?.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }}
    >
      {copied ? "Copied" : "Copy"}
    </Button>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="w-14 shrink-0 text-xs text-cybermuted">{label}</span>
      <code className="min-w-0 flex-1 break-all rounded-sm border border-cyberborder bg-cyberpanel px-2 py-1 text-xs text-neon">{value}</code>
      <CopyButton text={value} label={label.toLowerCase()} />
    </div>
  );
}

export default function DomainVerification() {
  const [targetUrl, setTargetUrl] = useState("");
  const [known, setKnown] = useState<KnownDomain[]>([]);
  const [instructions, setInstructions] = useState<StartResponse | null>(null);
  const [check, setCheck] = useState<CheckResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listFailed, setListFailed] = useState(false);

  const loadKnown = useCallback(async () => {
    const { data, error: loadError } = await supabase.from("verifications").select("domain, verified_at, expires_at").order("created_at", { ascending: false });
    const rows = (data ?? []) as { domain: string; verified_at: string | null; expires_at?: string | null }[];
    // The site they checked before signing up, unless it's already on the list.
    const site = checkedSite();
    if (site && rows.some((v) => v.domain === new URL(site).hostname)) forgetCheckedSite();
    else if (site) setTargetUrl((typed) => typed || site);
    // Without the list a verified domain looks as if it still needs proof.
    setListFailed(Boolean(loadError));
    if (loadError) return;
    setKnown(
      rows.map((v) => {
        const verified = isVerificationCurrent(v);
        return { domain: v.domain, verified, lapsed: Boolean(v.verified_at) && !verified, expiresAt: v.expires_at ?? null };
      }),
    );
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- loading the list once on mount
    void loadKnown();
  }, [loadKnown]);

  async function callVerifyOwnership(action: "start" | "check", url: string) {
    const session = await getSession();
    if (!session) throw new Error("Your session has expired. Sign in again.");
    const res = await fetch("/api/verify-ownership", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
      body: JSON.stringify({ action, targetUrl: url }),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error ?? `Verification failed (${res.status})`);
    return body;
  }

  async function start(url: string) {
    setBusy(true);
    setError(null);
    setCheck(null);
    try {
      const body = (await callVerifyOwnership("start", url)) as StartResponse;
      setInstructions(body);
      forgetCheckedSite();
      await loadKnown();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runCheck() {
    if (!instructions) return;
    setBusy(true);
    setError(null);
    try {
      const body = (await callVerifyOwnership("check", `https://${instructions.domain}`)) as CheckResponse;
      setCheck(body);
      if (body.verified) {
        // The Monitored sites card is on the same page and may have a new row.
        window.dispatchEvent(new Event(MONITORED_TARGETS_CHANGED));
        await loadKnown();
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const verifiedHere = check?.verified || instructions?.verified;

  return (
    <details open className="rounded-lg border border-cyberborder bg-cyberpanel">
      <summary className="cursor-pointer px-5 py-4 text-sm font-semibold text-cybertext/80 transition-colors hover:text-cybertext">
        Verify domain ownership <span className="font-normal text-cybermuted">(required before scanning)</span>
      </summary>
      <div className="space-y-4 px-5 pb-5 pt-1">
        <p className="text-sm text-cybermuted">
          We only scan sites you control. Scanning a site tests it the way an attacker would, so we ask for proof first:
          add a DNS record, or upload a small file. Leave it in place: we re-check it every few months.
        </p>
        <p className="text-sm text-cybermuted">
          On a paid plan, scheduled scans then start by themselves.{" "}
          {activeTestingEnabled()
            ? "They send test attack input to the site, which can leave test entries in forms or set off security alerts."
            : "They don't send attack input, but they make more requests than a dashboard scan and can set off security alerts."}{" "}
          For lighter checks, choose the Safe or Exposure scan profile under Monitored sites.
        </p>

        {listFailed && <Alert variant="warning">We couldn&apos;t load the domains you have already verified. Reload the page to see them.</Alert>}

        {known.length > 0 && (
          <ul aria-label="Your domains" className="divide-y divide-cyberborder rounded-md border border-cyberborder text-sm">
            {known.map((d) => (
              <li key={d.domain} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <span className="font-mono text-cybertext/80">{d.domain}</span>
                {d.verified ? (
                  <span className="text-xs font-semibold text-neon" title={d.expiresAt ? `We re-check before ${d.expiresAt.slice(0, 10)}` : undefined}>
                    Verified
                  </span>
                ) : (
                  <span className="flex items-center gap-2">
                    {d.lapsed && <span className="text-xs font-semibold text-warning">Lapsed: scans stopped</span>}
                    <Button variant="secondary" size="sm" disabled={busy} onClick={() => start(`https://${d.domain}`)}>
                      Show instructions
                    </Button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void start(targetUrl);
          }}
          className="flex flex-col gap-2 sm:flex-row sm:items-end"
        >
          <div className="flex-1 space-y-1.5">
            <Label htmlFor="verify-target-url">Website to verify</Label>
            <Input id="verify-target-url" type="url" required placeholder="https://your-site.com" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} />
          </div>
          <Button type="submit" disabled={busy}>
            Get instructions
          </Button>
        </form>

        {error && <Alert variant="danger">{error}</Alert>}

        {instructions && (
          <div className="space-y-4 rounded-md border border-cyberborder bg-cyberbg p-4 text-sm">
            <p className="font-medium text-cybertext">
              Verifying <span className="font-mono text-neon">{instructions.domain}</span>. Do <strong>one</strong> of these:
            </p>

            <div className="space-y-2">
              <p className="font-medium text-cybertext/80">Option A: add a DNS record</p>
              <p className="text-xs text-cybermuted">
                In your domain&apos;s DNS settings (your registrar or host), add a TXT record. If the name field wants only the part
                before your domain, enter <code className="text-neon">@</code> when the name below is your domain itself.
                {instructions.domain.startsWith("www.") && (
                  <> For a www site the record goes on the bare domain, because www usually can&apos;t hold a TXT record.</>
                )}
              </p>
              <Field label="Type" value="TXT" />
              <Field label="Name" value={instructions.dnsRecord.name} />
              <Field label="Value" value={instructions.dnsRecord.value} />
            </div>

            <div className="space-y-2">
              <p className="font-medium text-cybertext/80">Option B: upload a file</p>
              <p className="text-xs text-cybermuted">Create a plain text file containing only the token, at exactly this address:</p>
              <Field label="URL" value={instructions.file.url} />
              <Field label="Content" value={instructions.file.contents} />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <Button variant="secondary" onClick={runCheck} disabled={busy}>
                {busy ? "Checking…" : "Check now"}
              </Button>
              <span className="text-xs text-cybermuted">New DNS records can take a few minutes to appear. You can check again any time.</span>
            </div>

            <div aria-live="polite">
              {verifiedHere ? (
                <Alert variant="success" title={`${instructions.domain} is verified`}>
                  <p>
                    You can now scan it.{" "}
                    <Link href="/dashboard/scans#run-a-scan" className="font-medium text-neon hover:underline">
                      Run a scan →
                    </Link>
                  </p>
                  {monitoringMessage(check?.monitoring) && <p className="mt-1">{monitoringMessage(check?.monitoring)}</p>}
                </Alert>
              ) : check ? (
                <Alert variant="warning" title="Not verified yet">
                  {check.hints?.length ? (
                    <ul className="list-disc space-y-1 pl-4">
                      {check.hints.map((h) => (
                        <li key={h}>{h}</li>
                      ))}
                    </ul>
                  ) : (
                    <p>We couldn&apos;t find the record or the file yet. DNS changes can take a while to appear.</p>
                  )}
                </Alert>
              ) : null}
            </div>
          </div>
        )}
      </div>
    </details>
  );
}
