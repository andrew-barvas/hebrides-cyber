"use client";

// An account's activity log: who did what, newest first, 50 at a time, and the
// whole of it as a file (GET /api/account/activity and /audit-export).

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { ScrollText } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Label } from "@/components/ui/input";
import { ACTIVITY_AREAS } from "@/lib/activityAreas";
import type { ActivityRow } from "@/lib/activityLog";
import type { AuditCheck } from "@/lib/auditSeal";
import { activityDetails } from "@/lib/activityText";

const PERIODS = { "30": "Last 30 days", "90": "Last 90 days", "365": "Last 12 months" };
const SELECT = "h-9 min-w-0 max-w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11";
const NOT_ALLOWED = "You can't open this account's activity log. Its owner, or an admin or auditor on its team, can.";

type Page = { events: ActivityRow[]; next_cursor: string | null; check?: AuditCheck | null | "unknown" };

const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

/** A night missed, and some hours over. */
const STALE_MS = 50 * 3_600_000;

/** What the nightly check of every entry's fingerprint found (migration 150). */
function CheckNote({ check }: { check: AuditCheck | null | "unknown" }) {
  const [now] = useState(() => Date.now());
  if (!check) return null;
  if (check === "unknown") return <p className="text-xs text-cybermuted">We couldn&apos;t read the last check of this log. Refresh to try again.</p>;
  if (!check.ok)
    return (
      <Alert variant="warning" title="Our check of the log found a problem">
        When we checked the whole log on {when(check.checked_at)}, something didn&apos;t match its fingerprint. It may not be in your account&apos;s entries. We&apos;ll look into it.
      </Alert>
    );
  const stale = now - new Date(check.checked_at).getTime() > STALE_MS;
  return (
    <>
      {stale && <Alert variant="warning">This log hasn&apos;t been checked since {when(check.checked_at)}. It should be checked every night.</Alert>}
      <p className="text-xs text-cybermuted">
        Entries can&apos;t be edited. We keep a fingerprint of each one and compare them all each night. Last compared {when(check.checked_at)}:{" "}
        {check.explained > 0 ? `they matched, apart from ${check.explained} ${check.explained === 1 ? "day" : "days"} we've looked into. Contact us to ask about it.` : "they all matched."} When a person&apos;s account is erased, their details are removed from old entries.
      </p>
    </>
  );
}

/** Every part of a download, joined: one heading row, or one list. */
async function wholeFile(url: string, token: string, format: "csv" | "json"): Promise<Blob> {
  const parts: string[] = [];
  const events: unknown[] = [];
  let cursor: string | null = null;
  do {
    const res: Response = await fetch(cursor ? `${url}&cursor=${encodeURIComponent(cursor)}` : url, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(res.status === 404 ? NOT_ALLOWED : (body.error ?? "We couldn't prepare the download. Try again shortly."));
    }
    if (format === "json") {
      const body = (await res.json()) as Page;
      events.push(...body.events);
      cursor = body.next_cursor;
    } else {
      const text = await res.text();
      parts.push(parts.length ? text.slice(text.indexOf("\r\n") + 2) : text);
      cursor = res.headers.get("X-Next-Cursor");
    }
  } while (cursor);
  return format === "json" ? new Blob([JSON.stringify({ events }, null, 2)], { type: "application/json" }) : new Blob(parts, { type: "text/csv" });
}

export function ActivityLog({ token, account }: { token: string; account?: string }) {
  const id = useId();
  const [area, setArea] = useState("");
  const [days, setDays] = useState<keyof typeof PERIODS>("30");
  const [events, setEvents] = useState<ActivityRow[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [check, setCheck] = useState<AuditCheck | null | "unknown">(null);
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The end is fixed for a view, so its pages and its download cover the same time.
  const [range, setRange] = useState("");
  const latest = useRef(0);

  const query = useCallback((from: string) => new URLSearchParams({ ...(area ? { area } : {}), ...(account ? { account } : {}) }).toString() + from, [area, account]);

  const load = useCallback(
    async (within: string, cursor: string | null) => {
      const mine = ++latest.current;
      setBusy(true);
      setError(null);
      try {
        const res = await fetch(`/api/account/activity?${query(within)}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`, { headers: { Authorization: `Bearer ${token}` } });
        const body = (await res.json().catch(() => ({}))) as Partial<Page> & { error?: string };
        if (mine !== latest.current) return;
        if (!res.ok || !body.events) throw new Error(res.status === 404 ? NOT_ALLOWED : "We couldn't load the activity log. Try again shortly.");
        const got = body.events;
        setEvents((shown) => (cursor ? [...(shown ?? []), ...got] : got));
        setNext(body.next_cursor ?? null);
        if (!cursor) setCheck(body.check ?? null);
      } catch (err) {
        if (mine === latest.current) setError((err as Error).message);
      } finally {
        if (mine === latest.current) setBusy(false);
      }
    },
    [query, token],
  );

  useEffect(() => {
    const to = new Date();
    const from = new Date(to.getTime() - Number(days) * 86_400_000);
    const within = `&from=${from.toISOString()}&to=${to.toISOString()}`;
    setRange(within);
    setEvents(null);
    setNext(null);
    load(within, null);
  }, [days, load]);

  async function download(format: "csv" | "json") {
    setSaving(true);
    setError(null);
    try {
      const url = URL.createObjectURL(await wholeFile(`/api/account/audit-export?format=${format}&${query(range)}`, token, format));
      const a = document.createElement("a");
      a.href = url;
      a.download = `activity-${area || "all"}-${new Date().toISOString().slice(0, 10)}.${format}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-0 space-y-1">
          <Label className="mr-2" htmlFor={`${id}-area`}>Show</Label>
          <select id={`${id}-area`} className={SELECT} value={area} onChange={(e) => setArea(e.target.value)}>
            <option value="">Everything</option>
            {Object.entries(ACTIVITY_AREAS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="min-w-0 space-y-1">
          <Label className="mr-2" htmlFor={`${id}-days`}>Period</Label>
          <select id={`${id}-days`} className={SELECT} value={days} onChange={(e) => setDays(e.target.value as keyof typeof PERIODS)}>
            {Object.entries(PERIODS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <Button variant="secondary" className="max-md:min-h-11" disabled={saving || !events?.length} onClick={() => download("csv")}>
          {saving ? "Preparing…" : "Download CSV"}
        </Button>
        <Button variant="secondary" className="max-md:min-h-11" disabled={saving || !events?.length} onClick={() => download("json")}>
          Download JSON
        </Button>
      </div>

      {error && <Alert variant="danger">{error}</Alert>}
      {events === null && !error && (
        <p role="status" className="text-sm text-cybermuted">
          Loading…
        </p>
      )}
      {events?.length === 0 && <EmptyState icon={<ScrollText />} title="Nothing recorded" description="Nothing in this part of the log for the period you chose." />}
      {events !== null && events.length > 0 && (
        <ol className="divide-y divide-cyberborder rounded-xl border border-cyberborder bg-cyberpanel" aria-label="Activity, newest first">
          {events.map((e) => {
            const details = activityDetails(e.metadata);
            return (
              <li key={e.id} className="flex flex-col gap-1 p-4 sm:flex-row sm:gap-4">
                <time dateTime={e.created_at} className="shrink-0 text-xs text-cybermuted sm:w-40 sm:pt-0.5">
                  {when(e.created_at)}
                </time>
                <div className="min-w-0">
                  <p className="text-sm font-medium text-cybertext">{e.what}</p>
                  <p className="text-sm break-words text-cybermuted">{e.who}</p>
                  {details && <p className="mt-1 text-xs break-words text-cybermuted">{details}</p>}
                </div>
              </li>
            );
          })}
        </ol>
      )}
      {next && (
        <Button variant="secondary" className="max-md:min-h-11" disabled={busy} onClick={() => load(range, next)}>
          {busy ? "Loading…" : "Show more"}
        </Button>
      )}
      <CheckNote check={check} />
      <p className="text-xs text-cybermuted">
        Entries are kept for 12 months. Before this page existed, many entries didn&apos;t record which account they belonged to, so older ones may be missing.
      </p>
    </div>
  );
}
