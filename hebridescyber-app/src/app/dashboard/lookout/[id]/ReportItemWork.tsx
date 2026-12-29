"use client";

// Acting on a report's items from the report: who is fixing each one, its
// ticket, its comments and "accept the risk". The report is the dated copy that
// was sent; this shows today's state beside it (GET /api/lookout/reports/<id>/work)
// and sends each change to the route of the product the item came from, so it
// shows on the Findings, Threats and Work pages too.
import { useCallback, useEffect, useId, useState } from "react";
import Link from "next/link";
import { ExternalLink } from "lucide-react";
import { FindingWorkPanel, StatusMoveForm } from "@/components/FindingWorkflow";
import { SELECT_CLASS, callApi } from "@/components/threatWatch/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { FIX_STATE_LABELS } from "@/lib/fixState";
import { FINDING_STATUS_LABELS } from "@/lib/findingStatus";
import type { ItemWorkCounts } from "@/lib/lookoutItemCounts";
import type { ItemWork, ItemWorkList } from "@/lib/lookoutItemWork";
import { STATUS_LABELS, type ExposureStatus } from "@/lib/threatWatch/transitions";
import { cn } from "@/lib/utils";

type Loaded = ItemWorkList | "error" | null;
export type ReportWork = { data: Loaded; reload: () => Promise<void> };

/** Today's state of a report's items. Null while loading; "error" when it couldn't be read. */
export function useReportWork(reportId: string | undefined, token: string | null): ReportWork {
  const [data, setData] = useState<Loaded>(null);
  const read = useCallback(async (): Promise<Loaded> => {
    if (!reportId || !token) return null;
    const res = await callApi<ItemWorkList>(token, `/api/lookout/reports/${reportId}/work`);
    return res.ok ? res.body : "error";
  }, [reportId, token]);
  useEffect(() => {
    let cancelled = false;
    void read().then((next) => {
      if (!cancelled) setData(next);
    });
    return () => {
      cancelled = true;
    };
  }, [read]);
  return { data, reload: async () => setData(await read()) };
}

const dayText = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** One line on how the report's items are going. */
export function ReportWorkSummary({ work, counts }: { work: ReportWork; counts: ItemWorkCounts | null }) {
  if (work.data === "error") {
    return (
      <Alert variant="warning" className="print:hidden" title="We couldn't read where these stand now">
        The report below is complete. To assign or update an item, refresh the page or use the <Link href="/dashboard/work" className="underline">work list</Link>.
      </Alert>
    );
  }
  if (!work.data || !counts || work.data.items.length === 0) return null;
  const parts = [
    counts.fixed > 0 && `${counts.fixed} confirmed fixed`,
    counts.waiting > 0 && `${counts.waiting} waiting for a check`,
    counts.toDo > 0 && `${counts.toDo} still to do`,
    counts.accepted > 0 && `${counts.accepted} with the risk accepted`,
    counts.other > 0 && `${counts.other} not affected or no longer seen`,
    counts.unknown > 0 && `${counts.unknown} we can't follow here`,
  ].filter(Boolean);
  const unread = work.data.couldNotCheck.map((p) => (p === "people" ? "your team" : "your tickets")).join(" or ");
  return (
    <div className="space-y-1 text-sm text-cybertext/80 print:hidden">
      <p>
        <strong className="text-cybertext">Where these stand today:</strong> {parts.join(", ")}.
      </p>
      {unread && <p className="text-warning">We couldn&apos;t read {unread} just now, so some details are missing. Refresh to try again.</p>}
    </div>
  );
}

const NOTE: Partial<Record<ItemWork["kind"], string>> = {
  renamed: "Our newest scan reports this under another check's name. Look for it on the Findings page.",
  unknown: "We don't hold a live record for this item, so its progress can't be tracked here.",
};
/** What a person may say about a threat. Only a check confirms a fix. */
const THREAT_STEPS: Array<[ExposureStatus, string]> = [["open", "Not started"], ["in_progress", "In progress"], ["patched_unverified", "Patched, please check"]];

export function ReportItemWork({ title, item, work, token }: { title: string; item: ItemWork; work: ReportWork; token: string }) {
  const id = useId();
  const [panel, setPanel] = useState<"work" | "accept" | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const people = work.data && work.data !== "error" ? work.data.people : [];
  const about = <span className="sr-only"> for {title}</span>;
  const { exposure } = item;

  async function send(url: string, method: "PUT" | "PATCH" | "POST", body: unknown, done: string) {
    setBusy(true);
    setNotice(null);
    const res = await callApi(token, url, method, body);
    if (res.ok) await work.reload();
    setNotice(res.ok ? { ok: true, text: done } : { ok: false, text: res.error });
    setBusy(false);
  }
  const assign = (who: string | null) => {
    const done = who ? "Assigned." : "Nobody is assigned now.";
    if (exposure) return send(`/api/threats/exposures/${exposure.id}`, "PATCH", { assignee: who }, done);
    return send("/api/findings/assign", "PUT", { items: [{ targetHost: item.host, checkId: item.checkId }], assigneeId: who, titles: [title.slice(0, 300)] }, done);
  };
  const ticketUrl = exposure ? `/api/threats/exposures/${exposure.id}/ticket` : item.ticketScanId ? `/api/scans/${item.ticketScanId}/create-ticket` : null;
  const moved = async (text: string) => {
    setPanel(null);
    await work.reload();
    setNotice({ ok: true, text });
  };

  const live = item.kind === "finding" || item.kind === "threat";
  const decided = item.state === "risk_accepted" || item.state === "not_affected" || item.state === "confirmed_fixed" || item.state === "no_longer_seen";
  const actionable = live && !decided;
  const label = exposure ? STATUS_LABELS[exposure.status] : item.state === "assigned" || !item.status || item.status === "open" ? item.state && FIX_STATE_LABELS[item.state] : FINDING_STATUS_LABELS[item.status];
  const threatStep = THREAT_STEPS.find(([s]) => s === exposure?.status)?.[0];

  return (
    <section aria-label={`Progress on ${title}`} className="mt-3 space-y-3 border-t border-cyberborder pt-3 print:hidden">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-cybermuted">
        {label && (
          <span>
            Today: <span className="font-semibold text-cybertext">{label}</span>
            {item.kind === "closed" && item.since && `, ${dayText(item.since)}`}
          </span>
        )}
        {actionable && item.dueAt && <span className={cn(item.overdue && "font-semibold text-danger")}>{item.overdue ? "Overdue since" : "Due"} {dayText(item.dueAt)}</span>}
        {item.ticket && (
          <a href={item.ticket.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-6 items-center gap-1 break-all text-neon hover:underline">
            Ticket {item.ticket.key}
            <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
          </a>
        )}
        {NOTE[item.kind]}
      </p>
      {item.stillDetected && <p className="text-xs text-warning">Our last check still found this after it was marked.</p>}

      {live && (
        <div className="flex flex-wrap items-end gap-2">
          {actionable && people.length > 0 && (
            <label className="w-full space-y-1 text-xs text-cybermuted sm:w-56">
              Who is fixing it{about}
              <select className={SELECT_CLASS} disabled={busy} value={item.assignee?.id ?? ""} onChange={(e) => void assign(e.target.value || null)}>
                <option value="">Nobody yet</option>
                {people.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.email ?? "Team member"}
                  </option>
                ))}
              </select>
            </label>
          )}
          {exposure && actionable && threatStep && (
            <label className="w-full space-y-1 text-xs text-cybermuted sm:w-48">
              Where it stands{about}
              <select className={SELECT_CLASS} disabled={busy} value={threatStep} onChange={(e) => void send(`/api/threats/exposures/${exposure.id}`, "PATCH", { status: e.target.value }, "Updated.")}>
                {/* A patched one goes back through "In progress" (threatWatch/transitions.ts). */}
                {THREAT_STEPS.filter(([s]) => !(threatStep === "patched_unverified" && s === "open")).map(([s, text]) => (
                  <option key={s} value={s}>
                    {text}
                  </option>
                ))}
              </select>
            </label>
          )}
          {actionable && !item.ticket && ticketUrl && (
            <Button variant="secondary" size="sm" className="max-md:h-11" disabled={busy} onClick={() => void send(ticketUrl, "POST", exposure ? {} : { checkId: item.checkId }, "Ticket created.")}>
              Create ticket{about}
            </Button>
          )}
          {item.kind === "finding" && (
            <>
              <Button variant="secondary" size="sm" className="max-md:h-11" aria-expanded={panel === "work"} aria-controls={`${id}-work`} onClick={() => setPanel(panel === "work" ? null : "work")}>
                {panel === "work" ? "Hide status and comments" : "Status and comments"}{about}
              </Button>
              {actionable && panel !== "accept" && (
                <Button variant="ghost" size="sm" className="max-md:h-11" onClick={() => setPanel("accept")}>
                  Accept the risk{about}
                </Button>
              )}
            </>
          )}
          {exposure && (
            <Link href={exposure.href} className="inline-flex min-h-9 items-center text-sm text-neon hover:underline max-md:min-h-11">
              {actionable ? "Fix steps, or ask to accept the risk" : "Open the fix tracker"}{about}
            </Link>
          )}
        </div>
      )}

      {item.kind === "finding" && item.status && panel === "work" && (
        <FindingWorkPanel
          id={`${id}-work`}
          token={token}
          finding={{ host: item.host, checkId: item.checkId, title, status: item.status }}
          since={item.since}
          stillDetected={item.stillDetected}
          canAct
          onMoved={(m) => void moved(`Moved to ${FINDING_STATUS_LABELS[m.status]}.`)}
        />
      )}
      {item.kind === "finding" && item.status && panel === "accept" && (
        <div className="space-y-2">
          <p className="text-xs text-cybermuted">Accepting a risk means you know about it and have decided to live with it for now. It isn&apos;t a fix, and it stays on record.</p>
          <StatusMoveForm
            token={token}
            finding={{ host: item.host, checkId: item.checkId, title, status: item.status }}
            initialTarget="accepted_risk"
            onCancel={() => setPanel(null)}
            onMoved={(m) => void moved(`Moved to ${FINDING_STATUS_LABELS[m.status]}.`)}
          />
        </div>
      )}
      <p role="status" className={cn("text-xs", notice?.ok === false ? "text-danger" : "text-cybermuted")}>
        {notice?.text ?? ""}
      </p>
    </section>
  );
}
