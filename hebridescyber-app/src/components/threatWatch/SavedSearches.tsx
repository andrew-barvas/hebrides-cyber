"use client";
// "Email me new ones" on /threats: saves the current search, and lists and
// stops the ones already saved (/api/threat-searches). Emails link here, at
// #saved-searches, so someone signed out can still get to the off switch.
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import FollowByEmail from "@/components/threatWatch/FollowByEmail";
import { Button } from "@/components/ui/button";
import { supabase } from "@/lib/supabaseClient";
import { describeSearch, savedQuery, type SavedSearch } from "@/lib/threatWatch/threatSearchText";
import { filterToQuery, type VulnFilter } from "@/lib/threatWatch/vulnFilter";
import { cn } from "@/lib/utils";

const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";
const ANCHOR = "#saved-searches";
const FAILED = "That didn't go through. Try again.";

/** Asked for each time: a token kept from when the page opened stops working after an hour. */
const token = async () => (await supabase.auth.getSession()).data.session?.access_token ?? null;

export default function SavedSearches({ filter }: { filter: VulnFilter }) {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [searches, setSearches] = useState<SavedSearch[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [said, setSaid] = useState("");
  const [busy, setBusy] = useState(false);
  const query = savedQuery(filterToQuery(filter));

  /** The answer, or null once `error` says what went wrong. */
  const call = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T | null> => {
    setError(null);
    const auth = await token();
    if (!auth) {
      setSignedIn(false);
      return null;
    }
    const r = await fetch(`/api/threat-searches${path}`, { ...init, headers: { Authorization: `Bearer ${auth}`, "Content-Type": "application/json" } }).catch(() => null);
    const body = (await r?.json().catch(() => null)) as (T & { error?: string }) | null;
    if (r?.ok && body) return body;
    setError(body?.error ?? FAILED);
    return null;
  }, []);

  useEffect(() => {
    let current = true;
    void token().then(async (t) => {
      if (!current) return;
      setSignedIn(t !== null);
      const got = t && (await call<{ searches: SavedSearch[] }>(""));
      if (current && got) setSearches(got.searches);
    });
    return () => {
      current = false;
    };
  }, [call]);

  async function save() {
    setBusy(true);
    const r = await call<{ search: SavedSearch; onlyClose: boolean }>("", { method: "POST", body: JSON.stringify({ query }) });
    setBusy(false);
    if (!r) return;
    setSearches((s) => [...s, r.search]);
    setSaid(
      r.onlyClose
        ? "Saved, but nothing matches that spelling exactly. We only email exact matches, so check it's right."
        : "Saved. We'll email you when something new matches, once a day at most.",
    );
  }

  async function stop(s: SavedSearch) {
    setBusy(true);
    const r = await call(`/${s.id}`, { method: "DELETE" });
    setBusy(false);
    if (!r) return;
    setSearches((all) => all.filter((x) => x.id !== s.id));
    setSaid(`Stopped emails for ${describeSearch(s.query)}.`);
  }

  if (signedIn === null) return null;
  if (!signedIn) {
    const fromEmail = window.location.hash === ANCHOR;
    return (
      <section id="saved-searches" aria-label="Follow by email" className="mt-3 scroll-mt-24 space-y-2 text-sm">
        <FollowByEmail filter={filter} />
        {(query || fromEmail) && (
          <p>
            <Link href={`/login?redirect=${encodeURIComponent(`/threats${fromEmail ? ANCHOR : query}`)}`} className={LINK}>
              {fromEmail ? "Sign in to change your saved searches" : "Have an account? Sign in to save this search"}
            </Link>
          </p>
        )}
      </section>
    );
  }
  const canSave = query !== null && !searches.some((s) => s.query === query);
  return (
    <section id="saved-searches" aria-label="Saved searches" className="mt-3 scroll-mt-24 space-y-2 text-sm">
      {canSave && (
        <Button variant="secondary" size="sm" onClick={save} disabled={busy}>
          Email me new ones
        </Button>
      )}
      {searches.length > 0 && (
        <>
          <p className="text-slatedark/80 dark:text-cybermuted">We email you when something new matches:</p>
          <ul>
            {searches.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-x-3">
                {/* A full load, so the filters are read from the address again. */}
                <a href={`/threats${s.query}`} className={cn("min-w-0 break-words", LINK)}>
                  {describeSearch(s.query)}
                </a>
                <Button variant="ghost" size="sm" onClick={() => stop(s)} disabled={busy} aria-label={`Stop emails for ${describeSearch(s.query)}`}>
                  Stop emails
                </Button>
              </li>
            ))}
          </ul>
        </>
      )}
      <p role="status">{said}</p>
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </section>
  );
}
