"use client";

// The work list (docs/WORK-LIST.md): GET /api/work, with each change sent to the
// route of the product it came from, so a finding changed here is changed on its
// own page too. "Fixed" here is a person's word. Only a scan, fresh evidence or a
// retest takes something off the list.
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ExternalLink } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import type { Assignee } from "@/lib/findingAssignments";
import { FIX_STATE_LABELS, type FixState, type TestWorkStatus } from "@/lib/fixState";
import type { WorkItem, WorkPart, WorkProduct, WorkView } from "@/lib/workList";
import { cn } from "@/lib/utils";

type Body = {
  items: WorkItem[];
  counts: { todo: number; waiting: number };
  matching: number;
  page: number;
  pages: number;
  people: Assignee[];
  me: string;
  complete: boolean;
  couldNotCheck: WorkPart[];
};
type Request = { url: string; method: "PUT" | "PATCH" | "POST"; body?: unknown };

const PRODUCT_LABEL: Record<WorkProduct, string> = { scan: "Scan", threat: "Threat", test: "Penetration test", software: "Software part", lookalike: "Lookalike domain" };
const PART_WORDS: Record<WorkPart, string> = { scan: "scan findings", threat: "threats", test: "penetration-test findings", software: "software parts", lookalike: "lookalike domains", people: "your team", tickets: "tickets" };
const STATUS_WORDS: Record<TestWorkStatus, string> = { open: "Not started", in_progress: "In progress", fixed: "Fixed, please check" };
const SELECT = "h-11 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 disabled:opacity-50";
const SEVERITY_CLASS: Record<WorkItem["severity"], string> = { critical: "text-danger", high: "text-danger", medium: "text-warning", low: "text-cybermuted", info: "text-cybermuted" };

/** What each kind says when it was dealt with and came back. */
const RETURNED: Partial<Record<WorkProduct, string>> = { lookalike: "You marked this as taken down, but it has a newer certificate.", test: "A retest showed this was fixed, but a later scan has seen it again." };
/** Work with a due date of its own. The rest take theirs from the fix deadlines. */
const OWN_DATE = new Set<WorkProduct>(["test", "software", "lookalike"]);

/** A change to a kind this list keeps the record for (api/work/test-finding, api/work/other). */
const change = (i: WorkItem, what: Record<string, unknown>): Request =>
  i.product === "test" ? { url: "/api/work/test-finding", method: "PATCH", body: { id: i.id, ...what } } : { url: "/api/work/other", method: "PATCH", body: { kind: i.product, subject: i.id, ...what } };

const statusOf = (state: FixState): TestWorkStatus => (state === "in_progress" ? "in_progress" : state === "fixed_unchecked" ? "fixed" : "open");

function assignRequest(i: WorkItem, who: string | null): Request {
  if (OWN_DATE.has(i.product)) return change(i, { assignee: who });
  if (i.product === "threat") return { url: `/api/threats/exposures/${i.id}`, method: "PATCH", body: { assignee: who } };
  return { url: "/api/findings/assign", method: "PUT", body: { items: [{ targetHost: i.host, checkId: i.checkId }], assigneeId: who, titles: [i.title.slice(0, 300)] } };
}

function statusRequests(i: WorkItem, to: TestWorkStatus): Request[] {
  if (OWN_DATE.has(i.product)) return [change(i, { status: to })];
  // Two moves need a step between: a patched exposure back to open
  // (threatWatch/transitions.ts), and a scan finding fixed a second time, which is
  // still "awaiting validation" from the first (findingStatus.ts).
  const between = i.product === "threat" ? i.state === "fixed_unchecked" && to === "open" : i.fixFailed && to === "fixed";
  const steps: TestWorkStatus[] = between ? ["in_progress", to] : [to];
  if (i.product === "scan") return steps.map((s) => ({ url: "/api/findings/status", method: "PUT", body: { targetHost: i.host, checkId: i.checkId, status: s === "fixed" ? "awaiting_validation" : s } }));
  return steps.map((s) => ({ url: `/api/threats/exposures/${i.id}`, method: "PATCH", body: { status: s === "fixed" ? "patched_unverified" : s } }));
}

/** Null when there's no scan to open one from. */
function ticketRequest(i: WorkItem): Request | null {
  if (i.product === "test") return { url: "/api/work/ticket", method: "POST", body: { id: i.id } };
  if (i.product === "software" || i.product === "lookalike") return { url: "/api/work/other-ticket", method: "POST", body: { kind: i.product, subject: i.id } };
  if (i.product === "threat") return { url: `/api/threats/exposures/${i.id}/ticket`, method: "POST" };
  return i.ticketScanId ? { url: `/api/scans/${i.ticketScanId}/create-ticket`, method: "POST", body: { checkId: i.checkId } } : null;
}

const dayText = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

function Row({ item, people, me, busy, send }: { item: WorkItem; people: Assignee[]; me: string; busy: boolean; send: (item: WorkItem, requests: Request[]) => void }) {
  const ticket = ticketRequest(item);
  const field = "min-w-0 space-y-1 text-xs text-cybermuted";
  return (
    <li className="space-y-3 py-4">
      <div className="min-w-0">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span className={cn("font-mono uppercase", SEVERITY_CLASS[item.severity])}>{item.severity}</span>
          <span className="rounded border border-cyberborder px-1.5 py-0.5 text-cybermuted">{PRODUCT_LABEL[item.product]}</span>
          <span className="text-cybertext">{FIX_STATE_LABELS[item.state]}</span>
          {item.overdue && <span className="font-semibold text-danger">Overdue</span>}
        </p>
        <p className="mt-1 break-words text-sm text-cybertext">
          {item.href ? (
            <Link href={item.href} className="hover:underline">
              {item.title}
            </Link>
          ) : (
            item.title
          )}
        </p>
        <p className="break-all text-xs text-cybermuted">{item.host}</p>
        {item.returned && <p className="text-xs text-warning">{RETURNED[item.product]}</p>}
        {item.product === "test" && item.state === "fixed_unchecked" && item.href && (
          <p className="text-xs text-cybermuted">
            Only a retest can confirm this. Once your report is published,{" "}
            <Link href={`${item.href}#retests`} className="underline">
              ask for one on the test&apos;s page
            </Link>
            .
          </p>
        )}
        {item.fixFailed && <p className="text-xs text-warning">Marked as fixed, but our last check still found it.</p>}
        <p className="text-xs text-cybermuted">Why here: {item.reason}</p>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className={field}>
          Who is fixing it
          <select className={SELECT} disabled={busy || people.length === 0} value={item.assignee?.id ?? ""} onChange={(e) => send(item, [assignRequest(item, e.target.value || null)])}>
            <option value="">Nobody yet</option>
            {people.map((p) => (
              <option key={p.id} value={p.id}>
                {p.email ?? "Team member"}
              </option>
            ))}
          </select>
        </label>
        {item.product === "lookalike" ? (
          <div className={field}>
            <p>Where it stands</p>
            <Link href={item.href ?? "/dashboard/assets"} className="inline-flex h-11 items-center text-sm text-neon hover:underline">
              Update it under Assets
            </Link>
          </div>
        ) : (
          <label className={field}>
            Where it stands
            <select className={SELECT} disabled={busy} value={statusOf(item.state)} onChange={(e) => send(item, statusRequests(item, e.target.value as TestWorkStatus))}>
              {(Object.keys(STATUS_WORDS) as TestWorkStatus[]).map((s) => (
                <option key={s} value={s}>
                  {STATUS_WORDS[s]}
                </option>
              ))}
            </select>
          </label>
        )}
        {OWN_DATE.has(item.product) ? (
          <label className={field}>
            Due date
            <Input type="date" className="h-11" disabled={busy} value={item.dueAt ?? ""} onChange={(e) => send(item, [change(item, { dueOn: e.target.value || null })])} />
          </label>
        ) : (
          <div className={field}>
            <p>Due</p>
            <p className="flex h-11 items-center text-sm text-cybertext">{item.dueAt ? dayText(item.dueAt) : "No deadline"}</p>
          </div>
        )}
        <div className={field}>
          <p>Ticket</p>
          {item.ticket ? (
            <a href={item.ticket.url} target="_blank" rel="noopener noreferrer" className="inline-flex h-11 items-center gap-1 break-all text-sm text-neon hover:underline">
              {item.ticket.key}
              <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
            </a>
          ) : ticket ? (
            <Button variant="secondary" className="h-11 w-full" disabled={busy} onClick={() => send(item, [ticket])}>
              Create ticket
            </Button>
          ) : (
            <p className="flex h-11 items-center text-sm">None</p>
          )}
        </div>
      </div>
      {item.product === "test" && item.assignee && item.assignee.id !== me && (
        <label className="flex min-h-11 items-center gap-3 text-sm text-cybertext">
          <input type="checkbox" className="size-5 shrink-0 accent-neon" disabled={busy} checked={item.shared ?? false} onChange={(e) => send(item, [change(item, { share: e.target.checked })])} />
          <span>
            Let {item.assignee.email ?? "them"} see what this means and how to fix it
            <span className="block text-xs text-cybermuted">Not our evidence, the screenshots or the rest of the test.</span>
          </span>
        </label>
      )}
    </li>
  );
}

export default function WorkList({ token }: { token: string | null }) {
  const [view, setView] = useState<WorkView>("todo");
  const [product, setProduct] = useState("");
  const [assignee, setAssignee] = useState("");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<Body | "error" | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const load = useCallback(async (): Promise<Body | "error"> => {
    const params = new URLSearchParams({ view, page: String(page), ...(product && { product }), ...(assignee && { assignee }) });
    try {
      const res = await fetch(`/api/work?${params}`, { headers: { Authorization: `Bearer ${token}` } });
      return res.ok ? ((await res.json()) as Body) : "error";
    } catch {
      return "error";
    }
  }, [token, view, product, assignee, page]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    load().then((next) => {
      if (!cancelled) setData(next);
    });
    return () => {
      cancelled = true;
    };
  }, [token, load]);

  async function send(item: WorkItem, requests: Request[]) {
    setBusy(item.key);
    setProblem(null);
    try {
      for (const r of requests) {
        const res = await fetch(r.url, { method: r.method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: r.body === undefined ? undefined : JSON.stringify(r.body) });
        if (!res.ok) {
          const body = (await res.json().catch(() => null)) as { error?: string } | null;
          setProblem(`${item.title}: ${body?.error ?? "that couldn't be saved. Try again."}`);
          break;
        }
      }
    } catch {
      setProblem(`${item.title}: that couldn't be saved. Check your connection and try again.`);
    }
    setData(await load());
    setBusy(null);
  }

  if (!data) return <p className="text-sm text-cybermuted">Loading your work list…</p>;
  if (data === "error") {
    return (
      <Alert variant="danger" title="Couldn't load your work list">
        Refresh to try again.
      </Alert>
    );
  }

  const pick = (set: (v: string) => void) => (v: string) => {
    set(v);
    setPage(1);
  };
  return (
    <Card>
      <div className="flex flex-wrap items-end gap-3">
        <div className="flex flex-wrap gap-2" role="group" aria-label="Show">
          {(["todo", "waiting"] as const).map((v) => (
            <Button
              key={v}
              variant={view === v ? "primary" : "secondary"}
              className="h-11"
              aria-pressed={view === v}
              onClick={() => {
                setView(v);
                setPage(1);
              }}
            >
              {v === "todo" ? `To do (${data.counts.todo})` : `Waiting for a check (${data.counts.waiting})`}
            </Button>
          ))}
        </div>
        <label className="space-y-1 text-xs text-cybermuted">
          Kind
          <select className={SELECT} value={product} onChange={(e) => pick(setProduct)(e.target.value)}>
            <option value="">All</option>
            {(Object.keys(PRODUCT_LABEL) as WorkProduct[]).map((p) => (
              <option key={p} value={p}>
                {PRODUCT_LABEL[p]}
              </option>
            ))}
          </select>
        </label>
        <label className="space-y-1 text-xs text-cybermuted">
          Person
          <select className={SELECT} value={assignee} onChange={(e) => pick(setAssignee)(e.target.value)}>
            <option value="">Anyone</option>
            <option value="me">Me</option>
            <option value="unassigned">Nobody yet</option>
            {data.people
              .filter((p) => p.id !== data.me)
              .map((p) => (
                <option key={p.id} value={p.id}>
                  {p.email ?? "Team member"}
                </option>
              ))}
          </select>
        </label>
      </div>

      {problem && (
        <div className="mt-4">
          <Alert variant="danger" title="That didn't work">
            {problem}
          </Alert>
        </div>
      )}
      {data.couldNotCheck.length > 0 ? (
        <p role="status" className="mt-4 text-sm text-warning">
          We couldn&apos;t read {data.couldNotCheck.map((p) => PART_WORDS[p]).join(", ")} just now, so this list may be missing some. Refresh to try again.
        </p>
      ) : (
        !data.complete && (
          <p role="status" className="mt-4 text-sm text-warning">
            Some detail couldn&apos;t be read, so this list or its order may be incomplete.
          </p>
        )
      )}

      {data.items.length > 0 ? (
        <ol className="mt-2 divide-y divide-cyberborder" aria-label="Work to do">
          {data.items.map((item) => (
            <Row key={item.key} item={item} people={data.people} me={data.me} busy={busy !== null} send={send} />
          ))}
        </ol>
      ) : (
        data.complete && <p className="mt-4 text-sm text-cybermuted">{view === "waiting" ? "Nothing is waiting for a check." : "Nothing to do here."}</p>
      )}

      {data.pages > 1 && (
        <div className="mt-4 flex items-center gap-3 text-sm text-cybermuted">
          <Button variant="secondary" className="h-11" disabled={page <= 1} onClick={() => setPage(page - 1)}>
            Previous
          </Button>
          Page {data.page} of {data.pages}
          <Button variant="secondary" className="h-11" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>
            Next
          </Button>
        </div>
      )}
    </Card>
  );
}
