"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import type { Person } from "@/lib/accessReview";

type Review = { reviewed_at: string | null; every_months: number | null; due_on: string | null; people: Person[] };
const QUIET_DAYS = 90;
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });

/** The owner confirms who still needs access (/api/team/access-review). `team` changes when its members do. */
export default function TeamAccessReview({ token, team }: { token: string; team: string }) {
  const [review, setReview] = useState<Review | null>(null);
  /** When it was read, to tell what is overdue and who has been away. */
  const [readAt, setReadAt] = useState(0);
  const [open, setOpen] = useState(false);
  const [kept, setKept] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const call = useCallback(
    async (method: "GET" | "POST" | "PATCH", body?: object) => {
      const res = await fetch("/api/team/access-review", { method, headers: { Authorization: `Bearer ${token}`, ...(body && { "Content-Type": "application/json" }) }, ...(body && { body: JSON.stringify(body) }) });
      const answer = await res.json().catch(() => ({}));
      if (res.status === 503) return null; // not on this server yet
      if (!res.ok) throw new Error(answer.error ?? "That didn't work. Try again.");
      return answer as Review;
    },
    [token],
  );
  const load = useCallback(async () => {
    try {
      const read = await call("GET");
      setReview(read);
      setReadAt(Date.now());
      setKept(new Set());
    } catch (err) {
      setError((err as Error).message);
    }
  }, [call]);
  useEffect(() => {
    void load();
  }, [load, team]);

  async function change(method: "POST" | "PATCH", body: object) {
    setBusy(true);
    setError(null);
    try {
      await call(method, body);
      if (method === "POST") setOpen(false);
    } catch (err) {
      setError((err as Error).message);
    }
    await load();
    setBusy(false);
  }

  if (!review) return error ? <p role="alert" className="mt-5 text-xs text-danger">{error}</p> : null;
  if (review.people.length === 0) return null;
  const overdue = review.due_on !== null && Date.parse(review.due_on) <= readAt;
  return (
    <div className="mt-5 border-t border-cyberborder pt-5">
      <h3 className="text-sm font-semibold text-cybertext">Access review</h3>
      <p className="mt-1 text-xs leading-relaxed text-cybermuted">
        Check who is on the team and confirm that they still need access. Your <Link href="/account/activity" className="text-neon underline">activity log</Link> keeps who you confirmed and when for 12 months, ready for an auditor.
      </p>
      <p className="mt-2 text-sm text-cybertext">{review.reviewed_at ? `Last reviewed ${day(review.reviewed_at)}.` : "Not reviewed yet."}</p>
      {review.due_on && <p className={overdue ? "text-sm text-warning" : "text-sm text-cybertext"}>{overdue ? `The next review was due on ${day(review.due_on)}.` : `The next review is due on ${day(review.due_on)}.`}</p>}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <label htmlFor="review-every" className="text-sm text-cybertext">Remind me</label>
        <select
          id="review-every"
          value={review.every_months ?? ""}
          disabled={busy}
          onChange={(e) => void change("PATCH", { every_months: e.target.value ? Number(e.target.value) : null })}
          className="rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext max-md:min-h-11 max-md:text-base"
        >
          <option value="">never</option>
          <option value="3">every 3 months</option>
          <option value="6">every 6 months</option>
          <option value="12">every year</option>
        </select>
        {!open && <Button size="sm" onClick={() => setOpen(true)}>Start a review</Button>}
      </div>

      {open && (
        <div className="mt-4 space-y-3">
          <p className="text-xs text-cybermuted">Tick everyone who still needs access. To remove someone or change their role, use the list of members above first.</p>
          <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
            {review.people.map((p) => (
              <li key={p.user_id} className="p-3">
                <label className="flex min-h-11 items-start gap-3">
                  <input
                    type="checkbox"
                    aria-label={`${p.email} still needs access`}
                    checked={kept.has(p.user_id)}
                    onChange={(e) => setKept((was) => new Set(e.target.checked ? [...was, p.user_id] : [...was].filter((id) => id !== p.user_id)))}
                    className="mt-1"
                  />
                  <span className="min-w-0 text-xs text-cybermuted">
                    <span className="block break-all text-sm text-cybertext">{p.email}</span>
                    <span className="block first-letter:uppercase">{p.role}, joined {day(p.joined_at)}</span>
                    {!p.two_step && <span className="block text-warning">No two-factor sign-in</span>}
                    <span className="block">
                      {p.last_active ? `Last here ${day(p.last_active)}.` : "Not signed in yet."}
                      {p.last_active && readAt - Date.parse(p.last_active) > QUIET_DAYS * 86_400_000 && <span className="text-warning"> Not for over {QUIET_DAYS} days.</span>}
                    </span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={busy || kept.size !== review.people.length} onClick={() => void change("POST", { people: review.people.map(({ user_id, role }) => ({ user_id, role })) })}>Confirm the review</Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
          </div>
        </div>
      )}
      {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
    </div>
  );
}
