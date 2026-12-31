"use client";

// The fix tracker for one asset (docs/THREAT-WATCH.md §3.4–§3.6, E-80 phase
// 5): where the fix stands and who has it, "Check it's fixed", accepting a
// risk, the after-patch checklist, the timeline and the history. The server
// decides what this person may do; this only shows what it says they can.
// "Fixed" is only ever said of a fix a check confirmed, and an accepted risk,
// a "not affected" statement and a resolved ticket always say they aren't one.

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { WITHIN_LABELS } from "@/lib/threatWatch/timeline";
import type { TrackerEvent, TrackerView } from "@/lib/threatWatch/tracker";
import { MAX_ACCEPTANCE_DAYS, SELF_APPROVE_PHRASE, STATUS_LABELS, type ExposureStatus } from "@/lib/threatWatch/transitions";
import { JUSTIFICATION_LABELS, NOT_AFFECTED_JUSTIFICATIONS, VEX_DETAIL_MAX, VEX_DETAIL_MIN, type NotAffectedJustification } from "@/lib/threatWatch/vexJustifications";
import { cn } from "@/lib/utils";
import { Notes } from "./Notes";
import { SecurityTests } from "./SecurityTests";

const DAY_MS = 24 * 60 * 60 * 1000;
export const RECHECK_POLL_MS = 15_000;

const dayFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const timeFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "Europe/London" });
const day = (iso: string | null) => (iso && !Number.isNaN(Date.parse(iso)) ? dayFormat.format(new Date(iso)) : "unknown");
const dayAndTime = (iso: string) => (Number.isNaN(Date.parse(iso)) ? "unknown" : timeFormat.format(new Date(iso)));
const isoDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);

const MOVE_LABELS: Record<TrackerView["nextStatuses"][number], string> = { open: "Back to open", in_progress: "Start work", patched_unverified: "I've patched it" };

const statusWord = (s: string | null) => (s && s in STATUS_LABELS ? STATUS_LABELS[s as ExposureStatus] : (s ?? "nothing"));
const VERDICT_WORDS: Record<string, string> = { exposed: "Exposed", possibly_exposed: "Possibly exposed", not_seen: "Not seen", error: "Couldn't check" };
const verdictWord = (v: string | null) => (v && VERDICT_WORDS[v]) || "not assessed";
const OUTCOME_WORDS: Record<string, string> = { fixed: "confirmed fixed", still_affected: "still affected", not_seen: "no longer seen, not confirmed fixed", couldnt_check: "couldn't check" };

/** One line of history in plain words. */
export function eventText(e: TrackerEvent, name: (id: string | null) => string): string {
  switch (e.kind) {
    case "opened":
      return "Found on this asset";
    case "reopened":
      return `Reopened (was ${statusWord(e.from)})`;
    case "verified":
      return "Confirmed fixed by a check";
    case "closed":
      return "No longer seen, not confirmed fixed";
    case "status_changed":
      if (e.detail.still_exposed) return "A check still found the problem, so it moved back to In progress";
      return `Moved from ${statusWord(e.from)} to ${statusWord(e.to)}`;
    case "assigned":
      return e.to ? `Assigned to ${name(e.to)}` : "Unassigned";
    case "patched_recorded":
      return typeof e.detail.patched_at === "string" ? `Patched date set to ${day(e.detail.patched_at)}${e.detail.source === "device_agent" ? ", from the device agent" : ""}` : e.detail.still_exposed ? "Patched date removed: a later check still found the problem" : "Patched date removed";
    case "risk_requested":
      return "Asked to accept the risk";
    case "risk_accepted":
      return "Risk accepted (not a fix)";
    case "risk_rejected":
      return "Risk acceptance refused, so it's open again";
    case "acceptance_expired":
      return "The accepted risk ran out, so it's open again";
    case "not_affected_requested":
      return "Asked to mark it not affected";
    case "not_affected_approved":
      return "Marked not affected (an approved statement, not a fix)";
    case "not_affected_rejected":
      return "\"Not affected\" refused, so it's open again";
    case "ticket_created":
      return `Ticket made${typeof e.detail.issue_key === "string" ? `: ${e.detail.issue_key}` : ""}`;
    case "ticket_resolved":
      return e.detail.outcome === "recheck_queued" ? "Ticket resolved in your tracker, so we asked for a check" : "Ticket resolved in your tracker";
    case "recheck_requested":
      return "Asked us to check it's fixed";
    case "rechecked":
      return `Checked: ${OUTCOME_WORDS[e.to ?? ""] ?? "couldn't check"}`;
    case "mitigation_recorded":
      return `Mitigation recorded (not a fix): ${String(e.detail.description ?? "")}`;
    case "mitigation_removed":
      return `Mitigation removed: ${String(e.detail.description ?? "")}`;
    case "deadline_missed":
      return "Passed its deadline";
    case "first_assessed":
      return `First checked: ${verdictWord(e.to)}`;
    case "verdict_changed":
      return `Verdict changed from ${verdictWord(e.from)} to ${verdictWord(e.to)}`;
    case "check_failed":
      return "A check failed. We kept the last result we could confirm";
    case "check_recovered":
      return "Checks are working again";
    case "threat_version":
      return "Checked again after we updated this threat";
    default:
      return "Evidence updated";
  }
}

type Api = { ok: true; body: Record<string, unknown> } | { ok: false; error: string };
type Act = (path: string, method: string, body: unknown, done: string) => Promise<boolean>;

export function FixTracker({ token, slug, exposureId, assetLabel, onStatus, onChanged }: { token: string; slug: string; exposureId: string; assetLabel: string; onStatus?: (label: string | null) => void; /** Something on this exposure was changed here. */ onChanged?: () => void }) {
  const ids = useId();
  const [tracker, setTracker] = useState<TrackerView | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [form, setForm] = useState<"patched" | "risk" | "statement" | "mitigation" | null>(null);
  const url = `/api/threats/exposures/${exposureId}`;

  // The row above shows the status too; tell it without re-running the loads below.
  const report = useRef(onStatus);
  useEffect(() => {
    report.current = onStatus;
  }, [onStatus]);
  const show = useCallback((t: TrackerView) => {
    setTracker(t);
    report.current?.(t.statusLabel);
  }, []);

  const send = useCallback(
    async (path: string, method: string, body?: unknown): Promise<Api> => {
      try {
        const res = await fetch(`${url}${path}`, {
          method,
          headers: { Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
        const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
        return res.ok ? { ok: true, body: json } : { ok: false, error: typeof json.error === "string" ? json.error : "Something went wrong." };
      } catch {
        return { ok: false, error: "We couldn't reach the server." };
      }
    },
    [url, token]
  );

  useEffect(() => {
    let cancelled = false;
    send("", "GET").then((r) => {
      if (cancelled) return;
      if (r.ok) show(r.body.tracker as TrackerView);
      else setLoadError(r.error);
    });
    return () => {
      cancelled = true;
    };
  }, [send, show, attempt]);

  // While a check is under way, look again until it has an answer.
  const latest = tracker?.recheck.latest ?? null;
  const checking = latest !== null && latest.state !== "done";
  useEffect(() => {
    if (!checking) return;
    let cancelled = false;
    const timer = setInterval(async () => {
      const r = await send("", "GET");
      if (!cancelled && r.ok) show(r.body.tracker as TrackerView);
    }, RECHECK_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [checking, send, show]);

  /** Make a change, then show the tracker as the server now has it. */
  const act: Act = async (path, method, body, done) => {
    setBusy(true);
    setProblem(null);
    setNotice("");
    const r = await send(path, method, body);
    // Refused or not, show what's true now: a refusal often means it changed.
    const fresh = r.ok && r.body.tracker ? r : await send("", "GET");
    if (fresh.ok && fresh.body.tracker) show(fresh.body.tracker as TrackerView);
    setBusy(false);
    if (!r.ok) {
      setProblem(r.error);
      return false;
    }
    setNotice(typeof r.body.message === "string" ? r.body.message : done);
    setForm(null);
    onChanged?.();
    return true;
  };

  if (loadError) {
    return (
      <Alert variant="danger" title="We couldn't load the fix tracker">
        <p>{loadError} Nothing has changed.</p>
        <Button variant="secondary" size="sm" className="mt-3" onClick={() => { setLoadError(null); setAttempt((a) => a + 1); }}>
          Try again
        </Button>
      </Alert>
    );
  }
  if (!tracker) return <Skeleton className="h-32 w-full" aria-busy="true" aria-label={`Loading the fix tracker for ${assetLabel}`} />;

  const name = (id: string | null) => (id === null ? "Hebrides Cyber" : (tracker.people.find((p) => p.id === id)?.email ?? "someone no longer on the account"));
  const t = tracker.timeline;
  const closed = t.state === "fixed" || t.state === "gone";
  const steps: Array<[string, string | null, string]> = [
    ["Disclosed", t.disclosedAt, "Date not given"],
    ["On CISA's exploited list", t.kevDateAdded, "Not listed"],
    ["Found on this asset", t.openedAt, ""],
    ["We alerted you", t.alertedAt, t.firstAlertedAt ? "Alerted, time not recorded" : "No alert sent"],
    ["You patched", t.patchedAt, "Not recorded"],
    ["Confirmed fixed", t.verifiedAt, "Not confirmed"],
  ];

  return (
    <section aria-label={`Fix tracker for ${assetLabel}`} className="space-y-5 wrap-anywhere">
      <div className="space-y-3">
        <p className="text-sm text-cybertext">
          <span className="font-semibold">{tracker.statusLabel ?? "Nothing to fix"}</span>
          {tracker.dueAt && (
            <span className={tracker.overdue ? "text-danger" : "text-cybermuted"}>
              {" · "}
              {tracker.overdue ? "Overdue: was due" : "Due"} {day(tracker.dueAt)}
            </span>
          )}
        </p>
        {tracker.status === "patched_unverified" && <p className="text-xs text-cybermuted">We count this as fixed once a check confirms it.</p>}

        <div className="flex flex-wrap items-end gap-3">
          {tracker.canAct ? (
            <div>
              <Label htmlFor={`${ids}-who`}>Who&apos;s fixing it</Label>
              <select
                id={`${ids}-who`}
                value={tracker.assignee ?? ""}
                disabled={busy}
                onChange={(e) => void act("", "PATCH", { assignee: e.target.value || null }, e.target.value ? `Assigned to ${name(e.target.value)}.` : "Unassigned.")}
                className="mt-1 flex h-8 w-full max-w-xs rounded-md max-md:h-11 border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
              >
                <option value="">Nobody yet</option>
                {tracker.people.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.email ?? p.role}
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <p className="text-sm text-cybermuted">With: {tracker.assignee ? name(tracker.assignee) : "nobody yet"}</p>
          )}
          {tracker.nextStatuses.map((to) =>
            to === "patched_unverified" ? (
              <Button key={to} size="sm" disabled={busy} aria-expanded={form === "patched"} onClick={() => setForm(form === "patched" ? null : "patched")}>
                {MOVE_LABELS[to]}
              </Button>
            ) : (
              <Button key={to} size="sm" variant="secondary" disabled={busy} onClick={() => void act("", "PATCH", { status: to }, `Moved to ${STATUS_LABELS[to]}.`)}>
                {to === "in_progress" && tracker.status === "patched_unverified" ? "Not patched after all" : MOVE_LABELS[to]}
              </Button>
            )
          )}
        </div>
        {form === "patched" && (
          <PatchedForm
            ids={ids}
            busy={busy}
            onCancel={() => setForm(null)}
            onSave={(patchedAt) => act("", "PATCH", { status: "patched_unverified", ...(patchedAt ? { patched_at: patchedAt } : {}) }, "Marked as patched. A check still has to confirm it.")}
          />
        )}
      </div>

      <Recheck tracker={tracker} busy={busy} assetLabel={assetLabel} onCheck={() => act("/recheck", "POST", undefined, "Queued.")} />

      <p role="status" className={cn("text-sm text-cybertext", !notice && "sr-only")}>
        {notice}
      </p>
      {problem && (
        <Alert variant="danger" title="That didn't go through">
          {problem}
        </Alert>
      )}

      <SecurityTests tests={tracker.tests} />

      <Risk tracker={tracker} slug={slug} ids={ids} busy={busy} name={name} open={form === "risk"} onOpen={(o) => setForm(o ? "risk" : null)} act={act} />

      <Statement tracker={tracker} ids={ids} busy={busy} name={name} open={form === "statement"} onOpen={(o) => setForm(o ? "statement" : null)} act={act} />

      <Ticket tracker={tracker} busy={busy} act={act} />

      <Mitigations tracker={tracker} ids={ids} busy={busy} name={name} open={form === "mitigation"} onOpen={(o) => setForm(o ? "mitigation" : null)} act={act} />

      <Notes notes={tracker.notes} canAct={tracker.canAct} ids={ids} busy={busy} name={name} when={dayAndTime} act={act} />

      {tracker.checklist && (
        <fieldset className="space-y-2">
          <legend className="text-sm font-semibold text-cybertext">After you&apos;ve patched</legend>
          <p className="text-xs text-cybermuted">This asset was exposed, and patching doesn&apos;t undo anything that happened before. This list is guidance, not proof that the system is clean.</p>
          <ul className="space-y-2">
            {tracker.checklist.map((item) => (
              <li key={item.position} className="flex items-start gap-3 text-sm">
                <input
                  id={`${ids}-step-${item.position}`}
                  type="checkbox"
                  checked={item.done !== null}
                  disabled={busy || !tracker.canAct}
                  onChange={(e) => void act("/checklist", "PUT", { position: item.position, done: e.target.checked }, e.target.checked ? "Step ticked." : "Step unticked.")}
                  className="mt-0.5 size-6 shrink-0 accent-neon"
                />
                <div>
                  <label htmlFor={`${ids}-step-${item.position}`} className="text-cybertext max-md:inline-block max-md:min-h-11">
                    {item.text}
                  </label>
                  {item.linkUrl && (
                    <>
                      {" "}
                      <a href={item.linkUrl} target="_blank" rel="noopener noreferrer" className="text-neon hover:underline">
                        Guidance<span className="sr-only"> for this step (opens in a new tab)</span>
                      </a>
                    </>
                  )}
                  {item.done && (
                    <span className="block text-xs text-cybermuted">
                      Done by {name(item.done.by)}, {dayAndTime(item.done.at)}
                    </span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </fieldset>
      )}

      <div className="space-y-2">
        <h3 className="text-sm font-semibold text-cybertext">Timeline</h3>
        <ol className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {steps.map(([label, at, missing]) => (
            <li key={label} className={cn("rounded-md border px-3 py-2", at ? "border-neon/40" : "border-dashed border-cyberborder")}>
              <span className="block text-xs text-cybermuted">{label}</span>
              <span className={cn("text-sm", at ? "text-cybertext" : "text-cybermuted")}>{at ? day(at) : missing}</span>
            </li>
          ))}
        </ol>
        <p className="text-xs text-cybermuted">
          Fixed within 14 days of us finding it: {WITHIN_LABELS[t.within14]}.{t.within14 === "unconfirmed" && !closed ? " We say yes once a check confirms the fix." : ""} Cyber Essentials counts its 14 days from the vendor&apos;s
          release, which may be earlier.
        </p>
      </div>

      {tracker.history.length > 0 && (
        <details className="text-sm">
          <summary className="min-h-6 cursor-pointer text-neon max-md:py-3">History</summary>
          <ul className="mt-2 space-y-1">
            {tracker.history.map((e, i) => (
              <li key={i} className="text-cybertext">
                <span className="text-cybermuted">{dayAndTime(e.at)} · </span>
                {eventText(e, name)}
                {e.actor && <span className="text-cybermuted"> · {name(e.actor)}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function PatchedForm({ ids, busy, onSave, onCancel }: { ids: string; busy: boolean; onSave: (patchedAt: string | null) => Promise<boolean>; onCancel: () => void }) {
  const [today] = useState(() => isoDay(Date.now()));
  const [date, setDate] = useState(today);
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        // Today means now, which the server fills in. Another day counts to its end.
        void onSave(date === today ? null : `${date}T23:59:59.000Z`);
      }}
    >
      <div>
        <Label htmlFor={`${ids}-patched`}>Patched on</Label>
        <Input id={`${ids}-patched`} type="date" value={date} max={today} required onChange={(e) => setDate(e.target.value)} className="mt-1 h-8 max-md:h-11" />
      </div>
      <Button type="submit" size="sm" disabled={busy || !date}>
        Save
      </Button>
      <Button size="sm" variant="ghost" onClick={onCancel}>
        Cancel
      </Button>
    </form>
  );
}

function Recheck({ tracker, busy, assetLabel, onCheck }: { tracker: TrackerView; busy: boolean; assetLabel: string; onCheck: () => Promise<boolean> }) {
  const { recheck } = tracker;
  const latest = recheck.latest;
  const checking = latest !== null && latest.state !== "done";
  const open = tracker.status !== null && tracker.timeline.state !== "fixed" && tracker.timeline.state !== "gone";
  const progress = !latest
    ? ""
    : latest.state === "queued"
      ? `Waiting to start. Asked for at ${dayAndTime(latest.requestedAt)}.`
      : latest.state === "running"
        ? "Checking now. This updates by itself."
        : `Last check, ${dayAndTime(latest.settledAt ?? latest.requestedAt)}: ${latest.outcomeLabel ?? "Couldn't check"}.${latest.note ? ` ${latest.note}` : ""}`;
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cybertext">Check it&apos;s fixed</h3>
      {recheck.kind === "scan" && recheck.available && (
        <>
          <p className="text-xs text-cybermuted">{recheck.description ? `${recheck.description} ` : ""}It only reads versions. It never tries the attack.</p>
          <Button size="sm" variant="secondary" disabled={busy || checking} aria-label={checking ? `Checking ${assetLabel}` : `Check it's fixed on ${assetLabel}`} onClick={() => void onCheck()}>
            {checking ? "Checking…" : "Check it's fixed"}
          </Button>
        </>
      )}
      {recheck.kind === "agent" && open && (
        <p className="text-sm text-cybermuted">
          The device agent reports once a day, and we can&apos;t ask it to report early.{" "}
          {recheck.nextReportAt ? `The next report is due around ${dayAndTime(recheck.nextReportAt)}.` : "We haven't heard from this device yet."} We check again when it arrives.
        </p>
      )}
      {recheck.kind === "kit" && open && <p className="text-sm text-cybermuted">We can&apos;t scan office kit. Update its version in Kit Watch and we&apos;ll check it against this threat again.</p>}
      <p role="status" className="text-sm text-cybertext">
        {progress}
      </p>
    </div>
  );
}

function Risk({ tracker, slug, ids, busy, name, open, onOpen, act }: {
  tracker: TrackerView;
  slug: string;
  ids: string;
  busy: boolean;
  name: (id: string | null) => string;
  open: boolean;
  onOpen: (open: boolean) => void;
  act: Act;
}) {
  const { accepted, canRequest, canDecide, selfApproval } = tracker.risk;
  // A pending "not affected" statement is <Statement>'s.
  const pending = tracker.risk.pending?.kind === "not_affected" ? null : tracker.risk.pending;
  const [reason, setReason] = useState("");
  const [bounds] = useState(() => {
    const now = Date.now();
    return { min: isoDay(now + DAY_MS), max: isoDay(now + (MAX_ACCEPTANCE_DAYS - 1) * DAY_MS), start: isoDay(now + 30 * DAY_MS) };
  });
  const [until, setUntil] = useState(bounds.start);
  const [phrase, setPhrase] = useState("");
  if (!pending && !accepted && !canRequest) return null;
  const notAFix = "An accepted risk isn't a fix. It never counts as patched for Cyber Essentials, and reports show it as accepted, not fixed.";
  const someoneElse = pending !== null && (!canDecide || (pending.mine && !selfApproval));

  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cybertext">Accepting the risk</h3>
      {accepted && (
        <Alert variant="warning" title={`Risk accepted until ${day(accepted.until)}`}>
          <p>{notAFix} On that day it opens again.</p>
          <p className="mt-1">
            Reason: {accepted.reason}{" "}
            {accepted.selfApproved ? `Asked for and self-approved by ${name(accepted.approver)}: nobody else was on the account.` : `Asked for by ${name(accepted.requester)}, approved by ${name(accepted.approver)}.`}
          </p>
        </Alert>
      )}
      {pending && (
        <div className="space-y-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-cybertext">
          <p>
            {name(pending.requester)} asked to accept this risk until {day(pending.until)}. Reason: {pending.reason}
          </p>
          <p className="text-xs">{notAFix}</p>
          {canDecide && !someoneElse && (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                void act("/risk", "POST", { action: "approve", ...(selfApproval ? { confirmation: phrase } : {}) }, "Risk accepted.");
              }}
            >
              {selfApproval && (
                <div>
                  <p id={`${ids}-self`}>Nobody else is on this account to approve it, so you can approve your own request. The record will say self-approved.</p>
                  <Label htmlFor={`${ids}-phrase`}>Type {SELF_APPROVE_PHRASE}</Label>
                  <Input id={`${ids}-phrase`} aria-describedby={`${ids}-self`} value={phrase} autoComplete="off" onChange={(e) => setPhrase(e.target.value)} className="mt-1 max-w-xs max-md:h-11" />
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button type="submit" size="sm" disabled={busy || (selfApproval && phrase.trim().toUpperCase() !== SELF_APPROVE_PHRASE)}>
                  Approve
                </Button>
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act("/risk", "POST", { action: "reject" }, "Refused. It's open again.")}>
                  Refuse
                </Button>
              </div>
            </form>
          )}
          {someoneElse && (
            <p>
              The account owner or a team admin has to approve it{pending.mine ? ", and not the person who asked" : ""}. Send them this page:{" "}
              <code className="break-all font-mono text-xs">{`${typeof window === "undefined" ? "" : window.location.origin}/dashboard/threats/${slug}?account=${tracker.ownerId}`}</code>
            </p>
          )}
          {canDecide && someoneElse && (
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act("/risk", "POST", { action: "reject" }, "Withdrawn. It's open again.")}>
              Withdraw
            </Button>
          )}
        </div>
      )}
      {canRequest && !open && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => onOpen(true)}>
          Can&apos;t fix it yet? Ask to accept the risk
        </Button>
      )}
      {canRequest && open && (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void act("/risk", "POST", { action: "request", reason: reason.trim(), until: `${until}T12:00:00.000Z` }, "Asked. It needs approving before it counts as accepted.").then((ok) => {
              if (ok) setReason("");
            });
          }}
        >
          <p className="text-sm text-cybermuted">{notAFix} A second person has to approve it, unless you&apos;re the only one on the account.</p>
          <div>
            <Label htmlFor={`${ids}-reason`}>Why it can&apos;t be fixed yet, and what you&apos;re doing meanwhile</Label>
            <Textarea id={`${ids}-reason`} value={reason} minLength={10} maxLength={1000} required onChange={(e) => setReason(e.target.value)} className="mt-1" />
          </div>
          <div>
            <Label htmlFor={`${ids}-until`}>Until ({MAX_ACCEPTANCE_DAYS} days at most)</Label>
            <Input id={`${ids}-until`} type="date" value={until} min={bounds.min} max={bounds.max} required onChange={(e) => setUntil(e.target.value)} className="mt-1 h-8 max-w-48 max-md:h-11" />
          </div>
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy || reason.trim().length < 10 || !until}>
              Ask for approval
            </Button>
            <Button size="sm" variant="ghost" onClick={() => onOpen(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

/**
 * "This asset isn't affected" (phase 7b): a statement with one of five
 * justifications, approved by a second person and never by whoever asked. It
 * goes into the VEX export, and opens again if a check finds the problem with
 * new evidence. Never a fix.
 */
function Statement({ tracker, ids, busy, name, open, onOpen, act }: { tracker: TrackerView; ids: string; busy: boolean; name: (id: string | null) => string; open: boolean; onOpen: (open: boolean) => void; act: Act }) {
  const { statement, canRequestNotAffected, canDecide } = tracker.risk;
  const pending = tracker.risk.pending?.kind === "not_affected" ? tracker.risk.pending : null;
  const [justification, setJustification] = useState<NotAffectedJustification | "">("");
  const [detail, setDetail] = useState("");
  if (!statement && !pending && !canRequestNotAffected) return null;
  const notAFix = "Not affected isn't a fix. It never counts as patched for Cyber Essentials, and reports show it as not affected, not fixed. If a later check finds the problem with new evidence, it opens again.";

  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cybertext">Not affected</h3>
      {statement && (
        <Alert variant="info" title={`Marked not affected: ${JUSTIFICATION_LABELS[statement.justification]}`}>
          <p>{statement.detail}</p>
          <p className="mt-1">
            Asked for by {name(statement.requester)}, approved by {name(statement.approver)}
            {statement.approvedAt ? ` on ${day(statement.approvedAt)}` : ""}
            {statement.selfApproved ? ", self-approved: nobody else on the account could approve it" : ""}.
          </p>
          <p className="mt-1 text-xs">{notAFix}</p>
        </Alert>
      )}
      {pending && (
        <div className="space-y-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-cybertext">
          <p>
            {name(pending.requester)} asked to mark this asset not affected: {pending.justification ? JUSTIFICATION_LABELS[pending.justification] : "no reason given"}. {pending.reason}
          </p>
          <p className="text-xs">{notAFix}</p>
          {canDecide && pending.mine && (
            <p>Nobody else on this account can approve it, so you can approve it yourself. It&apos;s recorded as self-approved, in the audit log and the VEX export.</p>
          )}
          {canDecide ? (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" disabled={busy} onClick={() => void act("/risk", "POST", { action: "approve" }, "Approved. It's marked not affected.")}>
                {pending.mine ? "Approve it myself" : "Approve"}
              </Button>
              <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act("/risk", "POST", { action: "reject" }, "Refused. It's open again.")}>
                Refuse
              </Button>
            </div>
          ) : (
            <p>The account owner or a team admin has to approve it{pending.mine ? ", and not the person who asked" : ""}.</p>
          )}
        </div>
      )}
      {canRequestNotAffected && !open && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => onOpen(true)}>
          Not affected? Say why
        </Button>
      )}
      {canRequestNotAffected && open && (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (!justification) return;
            void act("/risk", "POST", { action: "request_not_affected", justification, detail: detail.trim() }, "Asked. Someone else on the account has to approve it.").then((ok) => {
              if (ok) {
                setDetail("");
                setJustification("");
              }
            });
          }}
        >
          <p className="text-sm text-cybermuted">{notAFix} Someone else who can approve risks on this account has to approve it.</p>
          <div>
            <Label htmlFor={`${ids}-why`}>Why it isn&apos;t affected</Label>
            <select
              id={`${ids}-why`}
              value={justification}
              required
              onChange={(e) => setJustification(e.target.value as NotAffectedJustification | "")}
              className="mt-1 flex h-8 w-full max-w-md rounded-md max-md:h-11 border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
            >
              <option value="">Choose one</option>
              {NOT_AFFECTED_JUSTIFICATIONS.map((j) => (
                <option key={j} value={j}>
                  {JUSTIFICATION_LABELS[j]}
                </option>
              ))}
            </select>
          </div>
          <div>
            <Label htmlFor={`${ids}-detail`}>What you checked, in a sentence or two</Label>
            <Textarea id={`${ids}-detail`} value={detail} minLength={VEX_DETAIL_MIN} maxLength={VEX_DETAIL_MAX} required onChange={(e) => setDetail(e.target.value)} className="mt-1" />
          </div>
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy || !justification || detail.trim().length < VEX_DETAIL_MIN}>
              Ask for approval
            </Button>
            <Button size="sm" variant="ghost" onClick={() => onOpen(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

const PROVIDER_NAMES: Record<string, string> = { jira: "Jira", linear: "Linear", github: "GitHub", servicenow: "ServiceNow" };

/** The ticket in the account's tracker. Closing it there asks for a check; it never marks anything fixed. */
function Ticket({ tracker, busy, act }: { tracker: TrackerView; busy: boolean; act: Act }) {
  // Missing on an answer from a server older than phase 7b: nothing to show.
  const { available, link, canCreate } = tracker.ticket ?? { available: false, link: null, canCreate: false };
  if (!available || (!link && !canCreate)) return null;
  const open = link !== null && link.closedAt === null;
  return (
    <div className="space-y-1 text-sm">
      {link && (
        <p className="text-cybertext">
          Ticket{" "}
          <a href={link.issueUrl} target="_blank" rel="noopener noreferrer" className="text-neon hover:underline">
            {link.issueKey}
            <span className="sr-only"> (opens in a new tab)</span>
          </a>{" "}
          in {PROVIDER_NAMES[link.provider] ?? link.provider}
          {link.closedAt ? `, closed ${day(link.closedAt)}` : link.resolvedSeenAt ? `, resolved there ${day(link.resolvedSeenAt)}` : ""}.
        </p>
      )}
      {canCreate && !open && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act("/ticket", "POST", undefined, "Ticket made.")}>
          Make a ticket
        </Button>
      )}
      {open && <p className="text-xs text-cybermuted">When it&apos;s resolved in your tracker we check the asset again where we can. Only that check confirms the fix.</p>}
    </div>
  );
}

/** Controls that reduce the risk until it's fixed. Recorded, never counted as a fix. */
function Mitigations({ tracker, ids, busy, name, open, onOpen, act }: { tracker: TrackerView; ids: string; busy: boolean; name: (id: string | null) => string; open: boolean; onOpen: (open: boolean) => void; act: Act }) {
  const { active, canEdit } = tracker.mitigations;
  const [text, setText] = useState("");
  if (active.length === 0 && !canEdit) return null;
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cybertext">Mitigations</h3>
      <p className="text-xs text-cybermuted">Something that reduces the risk for now, like a firewall rule. It lowers the priority, but it isn&apos;t a fix: this stays open, on the same deadline.</p>
      {active.length > 0 && (
        <ul className="space-y-2">
          {active.map((m) => (
            <li key={m.id} className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-cyberborder px-3 py-2 text-sm text-cybertext">
              <div className="min-w-0">
                <p className="break-words">{m.description}</p>
                <p className="text-xs text-cybermuted">
                  Recorded by {m.by ? name(m.by) : "someone no longer on the account"}, {dayAndTime(m.at)}
                </p>
              </div>
              {tracker.canAct && (
                <Button size="sm" variant="ghost" disabled={busy} aria-label={`Remove the mitigation: ${m.description}`} onClick={() => void act("/mitigations", "DELETE", { id: m.id }, "Mitigation removed. It stays in the history.")}>
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {canEdit && !open && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => onOpen(true)}>
          Record a mitigation
        </Button>
      )}
      {canEdit && open && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void act("/mitigations", "POST", { description: text.trim() }, "Mitigation recorded. It's still open until it's fixed.").then((ok) => {
              if (ok) setText("");
            });
          }}
        >
          <Label htmlFor={`${ids}-mitigation`}>What&apos;s in place</Label>
          <Textarea id={`${ids}-mitigation`} value={text} minLength={3} maxLength={500} required onChange={(e) => setText(e.target.value)} placeholder="Blocked from the internet at the firewall" />
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy || text.trim().length < 3}>
              Record
            </Button>
            <Button size="sm" variant="ghost" onClick={() => onOpen(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
