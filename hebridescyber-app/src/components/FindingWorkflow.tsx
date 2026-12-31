"use client";

// Per-finding workflow controls (docs/FINDING-WORKFLOW.md), shared by the
// Findings Explorer and the findings board: the status badge, the "Move to…"
// form (PUT /api/findings/status) and the comments panel
// (/api/findings/comments). What a status means and which moves are allowed
// is decided in src/lib/findingStatus.ts; this file only asks and shows.
//
// Comments are plain text: rendered as React text with whitespace kept, never
// as HTML.
import { useEffect, useId, useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  FINDING_STATUS_HINTS,
  FINDING_STATUS_LABELS,
  allowedTargets,
  needsReason,
  type FindingStatus,
} from "@/lib/findingStatus";
import { SNOOZE_PRESET_DAYS, TRIAGE_REASON_MAX, TRIAGE_REASON_MIN, reasonLength } from "@/lib/findingTriage";
import { COMMENT_MAX, type FindingComment } from "@/lib/findingWork";
import type { FindingHistoryEntry } from "@/lib/findingHistory";
import type { FindingSeverity } from "@/lib/findingsView";
import { cn } from "@/lib/utils";
import { FindingFiles } from "./FindingFiles";

const SELECT_CLASS =
  "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40";

const DAY_MS = 24 * 60 * 60 * 1000;

/** "14 Dec 2026, 10:30", or the raw value when it isn't a date. */
export function formatWhen(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

export type FindingRef = { host: string; checkId: string; title: string; status: FindingStatus };

export type MovedItem = { targetHost: string; checkId: string; status: FindingStatus; since: string | null; stillDetected: boolean };

const STATUS_CLASS: Record<FindingStatus, string> = {
  open: "border-cyberborder text-cybertext/80",
  in_progress: "border-neon/30 text-neon",
  mitigated: "border-neon/30 text-neon",
  awaiting_validation: "border-warning/40 text-warning",
  accepted_risk: "border-neon/30 text-neon",
  false_positive: "border-neon/30 text-neon",
  snoozed: "border-neon/30 text-neon",
  not_applicable: "border-neon/30 text-neon",
  resolved: "border-neon/30 text-neon",
};

const SEVERITY_CLASS: Record<FindingSeverity, string> = {
  critical: "border-danger/40 text-danger",
  high: "border-danger/40 text-danger",
  medium: "border-warning/40 text-warning",
  low: "border-cyberborder text-cybermuted",
  info: "border-cyberborder text-cybermuted",
};

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  return (
    <span className={cn("rounded-sm border px-1.5 py-0.5 font-mono text-[11px] uppercase", SEVERITY_CLASS[severity])}>{severity}</span>
  );
}

export function StatusBadge({ status, className }: { status: FindingStatus; className?: string }) {
  return (
    <span className={cn("rounded-sm border px-1.5 py-0.5 text-[11px]", STATUS_CLASS[status], className)}>
      <span className="sr-only">Status: </span>
      {FINDING_STATUS_LABELS[status]}
    </span>
  );
}

/** "Still detected" wording for a work status a later scan still saw. */
export function stillDetectedText(status: FindingStatus): string {
  return status === "awaiting_validation"
    ? "A scan after this was marked still found the issue. The fix may not have worked."
    : "A scan after this status was set still found the issue.";
}

async function readError(res: Response, fallback: string): Promise<string> {
  const body = (await res.json().catch(() => null)) as { error?: string } | null;
  return body?.error ?? fallback;
}

export type StatusRequest = {
  host: string;
  checkId: string;
  from: FindingStatus;
  to: FindingStatus;
  reason?: string;
  expiresAt?: string;
  account?: string;
};

/** PUT /api/findings/status. Throws with the server's message on failure. */
export async function putFindingStatus(token: string, request: StatusRequest): Promise<MovedItem> {
  const res = await fetch("/api/findings/status", {
    method: "PUT",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      targetHost: request.host,
      checkId: request.checkId,
      status: request.to,
      from: request.from,
      ...(request.reason !== undefined ? { reason: request.reason } : {}),
      ...(request.expiresAt !== undefined ? { expiresAt: request.expiresAt } : {}),
      ...(request.account ? { account: request.account } : {}),
    }),
  });
  if (!res.ok) throw new Error(await readError(res, "Could not change the status"));
  return ((await res.json()) as { item: MovedItem }).item;
}

/**
 * Choose a new status, with a reason and expiry where one is needed, and
 * save it. `initialTarget` preselects a choice (a board drop). Focus moves to
 * the status select when it opens; Escape or Cancel closes it.
 */
export function StatusMoveForm({
  token,
  account,
  finding,
  initialTarget,
  onMoved,
  onCancel,
}: {
  token: string | null;
  account?: string;
  finding: FindingRef;
  initialTarget?: FindingStatus;
  onMoved: (item: MovedItem) => void;
  onCancel: () => void;
}) {
  const id = useId();
  const targets = allowedTargets(finding.status);
  const [to, setTo] = useState<FindingStatus | "">(initialTarget && targets.includes(initialTarget) ? initialTarget : "");
  const [reason, setReason] = useState("");
  const [days, setDays] = useState<number>(SNOOZE_PRESET_DAYS[1]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const selectRef = useRef<HTMLSelectElement>(null);

  useEffect(() => {
    selectRef.current?.focus();
  }, []);

  const reasonNeeded = to !== "" && needsReason(to);
  const length = reasonLength(reason.trim());
  const reasonOk = !reasonNeeded || (length >= TRIAGE_REASON_MIN && length <= TRIAGE_REASON_MAX);

  async function submit() {
    if (!to || !reasonOk || !token) return;
    setSaving(true);
    setError(null);
    try {
      const item = await putFindingStatus(token, {
        host: finding.host,
        checkId: finding.checkId,
        from: finding.status,
        to,
        ...(reasonNeeded ? { reason: reason.trim() } : {}),
        ...(to === "snoozed" ? { expiresAt: new Date(Date.now() + days * DAY_MS).toISOString() } : {}),
        account,
      });
      onMoved(item);
    } catch (err) {
      setError((err as Error).message);
      setSaving(false);
    }
  }

  if (targets.length === 0) {
    return <p className="text-xs text-cybermuted">{FINDING_STATUS_HINTS.resolved}</p>;
  }

  return (
    <form
      className="space-y-3 rounded-md border border-cyberborder p-3"
      aria-label={`Move ${finding.title} on ${finding.host}`}
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onCancel();
        }
      }}
    >
      <div className="space-y-1.5">
        <Label htmlFor={`${id}-to`}>Move to</Label>
        <select
          id={`${id}-to`}
          ref={selectRef}
          className={SELECT_CLASS}
          value={to}
          onChange={(e) => setTo(e.target.value as FindingStatus | "")}
          aria-describedby={to ? `${id}-hint` : undefined}
        >
          <option value="">Choose a status…</option>
          {targets.map((s) => (
            <option key={s} value={s}>
              {FINDING_STATUS_LABELS[s]}
            </option>
          ))}
        </select>
        {to && (
          <p id={`${id}-hint`} className="text-xs text-cybermuted">
            {FINDING_STATUS_HINTS[to]}
          </p>
        )}
      </div>
      {to === "snoozed" && (
        <div className="max-w-xs space-y-1.5">
          <Label htmlFor={`${id}-days`}>Snooze for</Label>
          <select id={`${id}-days`} className={SELECT_CLASS} value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {SNOOZE_PRESET_DAYS.map((d) => (
              <option key={d} value={d}>
                {d} days
              </option>
            ))}
          </select>
        </div>
      )}
      {reasonNeeded && (
        <div className="space-y-1.5">
          <Label htmlFor={`${id}-reason`}>Reason (recorded in your audit log)</Label>
          <Textarea
            id={`${id}-reason`}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={TRIAGE_REASON_MAX}
            aria-describedby={`${id}-reason-hint`}
            aria-invalid={reason.length > 0 && !reasonOk}
          />
          <p id={`${id}-reason-hint`} className="text-xs text-cybermuted">
            At least {TRIAGE_REASON_MIN} characters.
          </p>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={!to || !reasonOk || saving || !token}>
          {saving ? "Saving…" : "Move"}
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
      </div>
      {error && <Alert variant="danger">{error}</Alert>}
    </form>
  );
}

type CommentsState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; available: boolean; canAct: boolean; items: FindingComment[] };

/** A finding's comments, oldest first, with an add form and Delete on your own. */
export function FindingComments({
  token,
  account,
  host,
  checkId,
  title,
  onCountChange,
}: {
  token: string | null;
  account?: string;
  host: string;
  checkId: string;
  title: string;
  onCountChange?: (count: number) => void;
}) {
  const id = useId();
  const [state, setState] = useState<CommentsState>({ kind: "loading" });
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; message: string } | null>(null);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    const params = new URLSearchParams({ host, checkId });
    if (account) params.set("account", account);
    fetch(`/api/findings/comments?${params}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res) => {
        if (!res.ok) throw new Error(await readError(res, "Could not load the comments"));
        return res.json() as Promise<{ available: boolean; canAct: boolean; items: FindingComment[] }>;
      })
      .then((body) => {
        if (!cancelled) setState({ kind: "ready", available: body.available, canAct: body.canAct, items: body.items });
      })
      .catch((err: Error) => {
        if (!cancelled) setState({ kind: "error", message: err.message });
      });
    return () => {
      cancelled = true;
    };
  }, [token, account, host, checkId]);

  const items = state.kind === "ready" ? state.items : [];
  function setItems(next: FindingComment[]) {
    if (state.kind !== "ready") return;
    setState({ ...state, items: next });
    onCountChange?.(next.length);
  }

  async function add() {
    const body = draft.trim();
    if (!body || !token || state.kind !== "ready") return;
    setSaving(true);
    setNotice(null);
    try {
      const res = await fetch("/api/findings/comments", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ targetHost: host, checkId, body, ...(account ? { account } : {}) }),
      });
      if (!res.ok) throw new Error(await readError(res, "Could not save the comment"));
      const saved = (await res.json()) as { item: FindingComment };
      setItems([...items, saved.item]);
      setDraft("");
      setNotice({ kind: "ok", message: "Comment added." });
    } catch (err) {
      setNotice({ kind: "error", message: (err as Error).message });
    } finally {
      setSaving(false);
    }
  }

  async function remove(comment: FindingComment) {
    if (!token) return;
    setNotice(null);
    const params = new URLSearchParams({ id: comment.id });
    if (account) params.set("account", account);
    try {
      const res = await fetch(`/api/findings/comments?${params}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(await readError(res, "Could not delete the comment"));
      setItems(items.filter((c) => c.id !== comment.id));
      setNotice({ kind: "ok", message: "Comment deleted." });
    } catch (err) {
      setNotice({ kind: "error", message: (err as Error).message });
    }
  }

  const headingId = `${id}-heading`;
  return (
    <section aria-labelledby={headingId} className="space-y-2">
      <h3 id={headingId} className="text-xs font-semibold uppercase tracking-wide text-cybermuted">
        Comments{" "}<span className="sr-only">on {title} on {host}</span>
      </h3>
      {state.kind === "loading" && <p className="text-xs text-cybermuted">Loading comments…</p>}
      {state.kind === "error" && <Alert variant="danger">{state.message}</Alert>}
      {state.kind === "ready" && !state.available && <p className="text-xs text-cybermuted">Comments aren&apos;t enabled on this server yet.</p>}
      {state.kind === "ready" && state.available && (
        <>
          {items.length === 0 ? (
            <p className="text-xs text-cybermuted">No comments yet.</p>
          ) : (
            <ol className="space-y-2">
              {items.map((c) => (
                <li key={c.id} className="rounded-md border border-cyberborder p-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-cybermuted">
                    <span className="font-medium text-cybertext/90">{c.authorEmail ?? "A former team member"}</span>
                    <time dateTime={c.createdAt}>{formatWhen(c.createdAt)}</time>
                    {c.mine && (
                      <Button variant="ghost" size="sm" className="ml-auto h-7" onClick={() => void remove(c)}>
                        Delete{" "}<span className="sr-only">your comment from {formatWhen(c.createdAt)}</span>
                      </Button>
                    )}
                  </div>
                  <p className="mt-1 whitespace-pre-wrap break-words text-sm text-cybertext">{c.body}</p>
                </li>
              ))}
            </ol>
          )}
          {state.canAct ? (
            <form
              className="space-y-1.5"
              onSubmit={(e) => {
                e.preventDefault();
                void add();
              }}
            >
              <Label htmlFor={`${id}-new`}>Add a comment</Label>
              <Textarea
                id={`${id}-new`}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                maxLength={COMMENT_MAX}
                aria-describedby={`${id}-new-hint`}
              />
              <p id={`${id}-new-hint`} className="text-xs text-cybermuted">
                Plain text, up to {COMMENT_MAX.toLocaleString("en-GB")} characters. Visible to your account and its team.
              </p>
              <Button type="submit" size="sm" variant="secondary" disabled={!draft.trim() || saving}>
                {saving ? "Saving…" : "Add comment"}
              </Button>
            </form>
          ) : (
            <p className="text-xs text-cybermuted">Your team role can read comments here but not add them.</p>
          )}
        </>
      )}
      <p role="status" className={cn("text-xs", notice?.kind === "error" ? "text-danger" : "text-cybermuted")}>
        {notice?.message ?? ""}
      </p>
    </section>
  );
}

/**
 * The Explorer's expandable "Status and comments" panel for one finding: the
 * current status (with a warning if a later scan still saw it), a "Move to…"
 * form, and the comments.
 */
/** When scans found and lost this finding, and what people did about it. Loaded when opened. */
export function FindingHistory({ token, account, host, checkId, title, version }: { token: string | null; account?: string; host: string; checkId: string; title: string; /** Changes when the finding does, to load it again. */ version?: string }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<FindingHistoryEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !token) return;
    let cancelled = false;
    const params = new URLSearchParams({ host, checkId });
    if (account) params.set("account", account);
    fetch(`/api/findings/history?${params}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res) => {
        if (!res.ok) throw new Error(await readError(res, "Could not load the history"));
        const body = (await res.json()) as { items: FindingHistoryEntry[] };
        if (cancelled) return;
        setItems(body.items);
        setError(null);
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message);
      });
    return () => {
      cancelled = true;
    };
  }, [open, token, account, host, checkId, version]);

  return (
    <section className="space-y-2">
      <Button variant="ghost" size="sm" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        {open ? "Hide history" : "Show history"}{" "}<span className="sr-only">of {title} on {host}</span>
      </Button>
      <div id={id} hidden={!open} className="space-y-2">
        {error && <Alert variant="danger">{error}</Alert>}
        {!error && !items && <p className="text-xs text-cybermuted">Loading history…</p>}
        {!error && items && (
          <>
            {items.length === 0 && <p className="text-xs text-cybermuted">Nothing recorded yet.</p>}
            <ol className="space-y-1 border-l border-cyberborder pl-3">
              {items.map((e, i) => (
                <li key={i} className="text-xs text-cybertext/90">
                  <time dateTime={e.at} className="text-cybermuted">
                    {formatWhen(e.at)}
                  </time>{" "}
                  {e.text}
                  {e.by && <span className="break-all text-cybermuted"> by {e.by}</span>}
                  {e.reason && <span className="block whitespace-pre-wrap break-words text-cybermuted">{e.reason}</span>}
                </li>
              ))}
            </ol>
            <p className="text-xs text-cybermuted">Changes people made are kept for 12 months. Some assignments from before this history was added may be missing.</p>
          </>
        )}
      </div>
    </section>
  );
}

export function FindingWorkPanel({
  id,
  token,
  account,
  finding,
  since,
  stillDetected,
  canAct,
  onMoved,
}: {
  id: string;
  token: string | null;
  account?: string;
  finding: FindingRef;
  since: string | null;
  stillDetected: boolean;
  canAct: boolean;
  onMoved: (item: MovedItem) => void;
}) {
  const [moving, setMoving] = useState(false);
  const [comments, setComments] = useState(0);
  const [files, setFiles] = useState(0);
  const moveButton = useRef<HTMLButtonElement>(null);

  return (
    <div id={id} className="mt-2 space-y-3 rounded-md border border-cyberborder/70 bg-cyberbg/40 p-3">
      <div className="flex flex-wrap items-center gap-2 text-xs text-cybermuted">
        <StatusBadge status={finding.status} />
        {since && <span>since {formatWhen(since)}</span>}
        {canAct && !moving && (
          <Button ref={moveButton} variant="secondary" size="sm" onClick={() => setMoving(true)}>
            Move to…{" "}<span className="sr-only">a new status for {finding.title} on {finding.host}</span>
          </Button>
        )}
      </div>
      {stillDetected && (
        <Alert variant="warning" role="note">
          {stillDetectedText(finding.status)}
        </Alert>
      )}
      {moving && (
        <StatusMoveForm
          token={token}
          account={account}
          finding={finding}
          onCancel={() => {
            setMoving(false);
            requestAnimationFrame(() => moveButton.current?.focus());
          }}
          onMoved={(item) => {
            setMoving(false);
            requestAnimationFrame(() => moveButton.current?.focus());
            onMoved(item);
          }}
        />
      )}
      <FindingComments token={token} account={account} host={finding.host} checkId={finding.checkId} title={finding.title} onCountChange={setComments} />
      <FindingFiles token={token} account={account} host={finding.host} checkId={finding.checkId} title={finding.title} onCountChange={setFiles} />
      <FindingHistory token={token} account={account} host={finding.host} checkId={finding.checkId} title={finding.title} version={`${finding.status} ${since} ${comments} ${files}`} />
    </div>
  );
}
