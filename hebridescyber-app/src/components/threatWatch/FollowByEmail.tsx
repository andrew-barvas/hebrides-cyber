"use client";
// "Follow Cisco" on /threats for a visitor without an account: an address, then
// a link in the confirmation (/api/threat-follows). Signed in, SavedSearches.tsx
// does the same without either.
import { useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { describeSearch, savedQuery } from "@/lib/threatWatch/threatSearchText";
import { filterToQuery, NO_VULN_FILTER, type VulnFilter } from "@/lib/threatWatch/vulnFilter";

const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";
const MUTED = "text-slatedark/70 dark:text-cybermuted";

/** "Follow Cisco" when a maker is all that's picked: the rest reads better as "these". */
export function followLabel(f: VulnFilter): string {
  return f.vendor && savedQuery(filterToQuery(f)) === filterToQuery({ ...NO_VULN_FILTER, vendor: f.vendor }) ? `Follow ${f.vendor}` : "Follow these by email";
}

export default function FollowByEmail({ filter }: { filter: VulnFilter }) {
  const query = savedQuery(filterToQuery(filter));
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [website, setWebsite] = useState("");
  const [busy, setBusy] = useState(false);
  const [sentFor, setSentFor] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!query) return <p className={MUTED}>To get new ones by email, search for a product or pick a vendor first.</p>;

  async function follow(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const r = await fetch("/api/threat-follows", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, query, ...(website && { website }) }) }).catch(() => null);
    setBusy(false);
    if (r?.ok) return setSentFor(query);
    const body = (await r?.json().catch(() => null)) as { error?: string } | null;
    setError(body?.error?.replace(/^email: /, "") ?? "That didn't go through. Try again.");
  }

  if (sentFor === query)
    return (
      <p role="status">
        Check your email for a link to start the emails about {describeSearch(query)}. If none comes, you may already be following it, or 10 other things.
      </p>
    );
  if (!open)
    return (
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
        {followLabel(filter)}
      </Button>
    );
  return (
    <form onSubmit={follow} aria-label={followLabel(filter)} className="space-y-2">
      <label htmlFor="follow-email" className="block font-medium text-slatedark dark:text-cybertext">
        Email me new threats for {describeSearch(query)}
      </label>
      <div className="flex max-w-lg flex-col gap-2 sm:flex-row">
        <Input
          id="follow-email"
          type="email"
          required
          autoFocus
          autoComplete="email"
          placeholder="you@company.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          aria-invalid={error ? true : undefined}
          aria-describedby="follow-note"
          className="border-slate-300 bg-white text-slatedark dark:border-cyberborder dark:bg-cyberbg dark:text-cybertext"
        />
        <Button type="submit" disabled={busy} className="shrink-0">
          {busy ? "Sending…" : "Send the link"}
        </Button>
      </div>
      <div className="hidden" aria-hidden="true">
        <label>
          Leave this empty
          <input tabIndex={-1} autoComplete="off" value={website} onChange={(e) => setWebsite(e.target.value)} />
        </label>
      </div>
      <p id="follow-note" className={MUTED}>
        We&apos;ll email you a link to confirm, then one email a day at most. We use your address for nothing else, and every email has a link to stop.{" "}
        <Link href="/privacy" className={LINK}>
          Privacy
        </Link>
      </p>
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </form>
  );
}
