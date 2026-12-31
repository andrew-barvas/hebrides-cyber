"use client";

// The list on /dashboard/notices: the alerts we've sent this person (PL-13).
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { BellOff, CloudOff } from "lucide-react";
import { useAppSession } from "@/components/app-shell/AppShell";
import { timeAgo } from "@/components/threatWatch/timeAgo";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { SegmentedControl } from "@/components/ui/segmented-control";
import { Skeleton } from "@/components/ui/skeleton";
import { NOTICE_AREAS, noticeLabel } from "@/lib/noticeKinds";
import type { Notice } from "@/lib/notices";
import { cn } from "@/lib/utils";

type Page = { notices: Notice[]; unread: number; more: boolean; as_of: string };
type Show = "all" | "unread";

export default function NoticeList() {
  const { accessToken, refreshNotices } = useAppSession();
  const [show, setShow] = useState<Show>("all");
  const [area, setArea] = useState("");
  const [page, setPage] = useState<Page | null>(null);
  const [problem, setProblem] = useState<"read" | "more" | "mark" | null>(null);
  const [busy, setBusy] = useState(false);
  // Only the newest question may answer, however slow an older one is.
  const asked = useRef(0);

  const read = useCallback(
    async (before?: string): Promise<Page> => {
      const query = new URLSearchParams({ ...(show === "unread" && { unread: "1" }), ...(area && { area }), ...(before && { before }) });
      const r = await fetch(`/api/notices?${query}`, { headers: { Authorization: `Bearer ${accessToken}` } });
      if (!r.ok) throw new Error("not read");
      return (await r.json()) as Page;
    },
    [accessToken, show, area]
  );

  const load = useCallback(async () => {
    const mine = ++asked.current;
    try {
      const fresh = await read();
      if (mine !== asked.current) return;
      setPage(fresh);
      setProblem(null);
    } catch {
      if (mine === asked.current) setProblem("read");
    }
  }, [read]);

  useEffect(() => {
    void load();
  }, [load]);

  function filter(change: () => void) {
    change();
    setPage(null);
    setProblem(null);
  }

  async function older() {
    const last = page?.notices.at(-1);
    if (!page || !last) return;
    const mine = asked.current;
    setBusy(true);
    setProblem(null);
    try {
      const next = await read(last.created_at);
      if (mine === asked.current) setPage({ ...next, as_of: page.as_of, notices: [...page.notices, ...next.notices] });
    } catch {
      if (mine === asked.current) setProblem("more");
    }
    setBusy(false);
  }

  const mark = (body: { ids: string[] } | { upTo: string }) =>
    // keepalive: opening a notice leaves the page before this is answered.
    fetch("/api/notices", { method: "POST", keepalive: true, headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((r) => {
      if (!r.ok) throw new Error("not saved");
      refreshNotices?.();
    });

  async function markOne(notice: Notice) {
    if (notice.read) return;
    setProblem(null);
    try {
      await mark({ ids: [notice.id] });
      setPage((p) => p && { ...p, unread: Math.max(0, p.unread - 1), notices: p.notices.map((n) => (n.id === notice.id ? { ...n, read: true } : n)) });
    } catch {
      setProblem("mark");
    }
  }

  async function markAll() {
    if (!page) return;
    setBusy(true);
    setProblem(null);
    try {
      // Up to when the list was read, so one that has arrived since stays unread.
      await mark({ upTo: page.as_of });
      await load();
    } catch {
      setProblem("mark");
    }
    setBusy(false);
  }

  const filtered = show === "unread" || area !== "";
  return (
    <section aria-label="Notices" className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <SegmentedControl<Show> aria-label="Show" value={show} onChange={(v) => filter(() => setShow(v))} options={[{ value: "all", label: "All" }, { value: "unread", label: "Unread" }]} />
        <label className="text-sm text-cybermuted">
          <span className="sr-only">About</span>
          <select value={area} onChange={(e) => filter(() => setArea(e.target.value))} className="h-8 rounded-md border border-cyberborder bg-cyberbg px-2 text-xs text-cybertext">
            <option value="">About anything</option>
            {NOTICE_AREAS.map((a) => (
              <option key={a.title} value={a.title}>
                {a.title}
              </option>
            ))}
          </select>
        </label>
        {page && page.unread > 0 && (
          <Button variant="secondary" size="sm" onClick={markAll} disabled={busy} className="ml-auto">
            Mark all {page.unread} as read
          </Button>
        )}
      </div>

      {problem && problem !== "read" && (
        <p role="alert" className="text-sm text-danger">
          {problem === "more" ? "Couldn't read any older notices. Try again." : "Couldn't mark that as read. Try again."}
        </p>
      )}
      {problem === "read" && (
        <EmptyState icon={<CloudOff />} title="We couldn't read your notices" description="This doesn't mean there are none." action={<Button onClick={() => void load()}>Try again</Button>} />
      )}
      {!page && problem !== "read" && (
        <div aria-busy="true" className="space-y-2">
          <p role="status" className="sr-only">
            Loading…
          </p>
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-16 rounded-lg" />
          ))}
        </div>
      )}
      {page && problem !== "read" && page.notices.length === 0 && (
        <EmptyState
          icon={<BellOff />}
          title={filtered ? "Nothing matches" : "No notices yet"}
          description={filtered ? "Change what is shown above to see the rest." : "When we send you an alert, it is listed here too."}
        />
      )}
      {page && problem !== "read" && page.notices.length > 0 && (
        <ul className="divide-y divide-cyberborder border-y border-cyberborder">
          {page.notices.map((n) => {
            const about = noticeLabel(n.kind);
            return (
              <li key={n.id} className="flex items-start gap-3 py-3">
                <span aria-hidden="true" className={cn("mt-1.5 size-2 shrink-0 rounded-full", n.read ? "bg-transparent" : "bg-neon")} />
                <div className="min-w-0 flex-1">
                  <p className={cn("break-words text-sm", n.read ? "text-cybertext/80" : "font-semibold text-cybertext")}>
                    {!n.read && <span className="sr-only">Unread: </span>}
                    {n.path ? (
                      <Link href={n.path} onClick={() => void markOne(n)} className="hover:text-neon hover:underline">
                        {n.title}
                      </Link>
                    ) : (
                      n.title
                    )}
                  </p>
                  <p className="mt-0.5 break-words text-xs text-cybermuted">
                    {about && `${about.area} · `}
                    <time dateTime={n.created_at} title={new Date(n.created_at).toLocaleString("en-GB")}>
                      {timeAgo(n.created_at)}
                    </time>
                    {n.account && ` · ${n.account}`}
                  </p>
                </div>
                {!n.read && (
                  <Button variant="ghost" size="sm" onClick={() => void markOne(n)} aria-label={`Mark as read: ${n.title}`}>
                    Mark as read
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {page?.more && problem !== "read" && (
        <Button variant="secondary" onClick={() => void older()} disabled={busy}>
          Show older
        </Button>
      )}
    </section>
  );
}
