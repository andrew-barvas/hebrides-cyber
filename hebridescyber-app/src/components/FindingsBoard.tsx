"use client";

// The findings board (docs/FINDING-WORKFLOW.md): the account's findings in
// columns by status, from GET /api/findings/board. Every card has a "Move
// to…" button that opens a form (keyboard and screen-reader friendly); a
// card can also be dragged to another column with the browser's own drag and
// drop, as a shortcut only. A drop on a column that needs a reason ("Closed
// without a fix") opens the same form rather than moving straight away.
//
// The "Resolved by a scan" column is read-only: only a scan resolves a
// finding (src/lib/findingStatus.ts).
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Columns3 } from "lucide-react";
import { FindingFiles } from "./FindingFiles";
import {
  FindingComments,
  FindingHistory,
  SeverityBadge,
  StatusBadge,
  StatusMoveForm,
  formatWhen,
  putFindingStatus,
  stillDetectedText,
  type MovedItem,
} from "@/components/FindingWorkflow";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import type { BoardCard, BoardColumnView } from "@/lib/findingBoard";
import { FINDING_STATUS_LABELS, needsReason, type BoardColumnId, type FindingStatus } from "@/lib/findingStatus";
import { cn } from "@/lib/utils";

type BoardResponse = {
  available: boolean;
  workAvailable: boolean;
  canAct: boolean;
  truncated: boolean;
  resolvedWindowDays: number;
  columns: BoardColumnView[];
};

/** The status a drop on `column` sets directly, or null when the move needs the form. */
export function dropTarget(column: BoardColumnId): FindingStatus | null {
  if (column === "closed" || column === "resolved") return null;
  return needsReason(column) ? null : column;
}

function BoardCardView({
  card,
  column,
  token,
  account,
  canAct,
  moveOpen,
  moveTarget,
  onOpenMove,
  onCloseMove,
  onMoved,
  onDragStart,
  onDragEnd,
}: {
  card: BoardCard;
  column: BoardColumnId;
  token: string | null;
  account?: string;
  canAct: boolean;
  moveOpen: boolean;
  moveTarget?: FindingStatus;
  onOpenMove: () => void;
  onCloseMove: () => void;
  onMoved: (item: MovedItem) => void;
  onDragStart: () => void;
  onDragEnd: () => void;
}) {
  const id = useId();
  const [commentsOpen, setCommentsOpen] = useState(false);
  const [comments, setComments] = useState(card.commentCount);
  const [files, setFiles] = useState(0);
  const moveButton = useRef<HTMLButtonElement>(null);
  const movable = canAct && column !== "resolved";

  return (
    <article
      aria-labelledby={`${id}-title`}
      data-card={card.key}
      draggable={movable}
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plain", card.key);
        e.dataTransfer.effectAllowed = "move";
        onDragStart();
      }}
      onDragEnd={onDragEnd}
      className={cn("space-y-2 rounded-md border border-cyberborder bg-cyberbg p-3", movable && "cursor-grab active:cursor-grabbing")}
    >
      <div className="flex items-start gap-2">
        <SeverityBadge severity={card.severity} />
        <h3 id={`${id}-title`} className="min-w-0 break-words text-sm font-medium text-cybertext">
          {card.title}
        </h3>
      </div>
      <p className="break-all text-xs text-cybermuted">
        {card.host} · first seen {formatWhen(card.firstSeenAt)}
      </p>
      <div className="flex flex-wrap gap-1.5">
        {column === "closed" && <StatusBadge status={card.status} />}
        {card.knownExploited && <span className="rounded-sm border border-danger/40 px-1.5 py-0.5 text-[11px] text-danger">Known exploited</span>}
        {card.stillDetected && <span className="rounded-sm border border-warning/40 px-1.5 py-0.5 text-[11px] text-warning">Still detected</span>}
        {card.assigneeEmail && <span className="rounded-sm border border-cyberborder px-1.5 py-0.5 text-[11px] text-cybertext/80">Assigned to {card.assigneeEmail}</span>}
      </div>
      {card.stillDetected && <p className="text-xs text-cybertext/80">{stillDetectedText(card.status)}</p>}
      {column === "closed" && card.reason && (
        <p className="break-words text-xs text-cybermuted">
          Reason: {card.reason}
          {card.expiresAt && <> · until {formatWhen(card.expiresAt)}</>}
        </p>
      )}
      {column === "resolved" && card.statusSince && (
        <p className="text-xs text-cybermuted">
          Resolved {formatWhen(card.statusSince)}
          {card.previous && <> · was {FINDING_STATUS_LABELS[card.previous]}</>}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-1.5">
        {movable && (
          <Button
            ref={moveButton}
            data-move-button
            variant="secondary"
            size="sm"
            aria-expanded={moveOpen}
            aria-controls={moveOpen ? `${id}-move` : undefined}
            onClick={() => (moveOpen ? onCloseMove() : onOpenMove())}
          >
            Move to…{" "}<span className="sr-only">a new status for {card.title} on {card.host}</span>
          </Button>
        )}
        <Button
          variant="ghost"
          size="sm"
          aria-expanded={commentsOpen}
          aria-controls={commentsOpen ? `${id}-comments` : undefined}
          onClick={() => setCommentsOpen((v) => !v)}
        >
          Comments ({comments}){" "}<span className="sr-only">on {card.title} on {card.host}</span>
        </Button>
        {card.scanId && (
          <a href={`/dashboard/scans/${card.scanId}`} className="text-xs text-neon hover:underline">
            Report{" "}<span className="sr-only">for {card.host}</span>
          </a>
        )}
      </div>
      {moveOpen && (
        <div id={`${id}-move`}>
          <StatusMoveForm
            token={token}
            account={account}
            finding={{ host: card.host, checkId: card.checkId, title: card.title, status: card.status }}
            initialTarget={moveTarget}
            onCancel={() => {
              onCloseMove();
              requestAnimationFrame(() => moveButton.current?.focus());
            }}
            onMoved={onMoved}
          />
        </div>
      )}
      {commentsOpen && (
        <div id={`${id}-comments`}>
          <FindingComments token={token} account={account} host={card.host} checkId={card.checkId} title={card.title} onCountChange={setComments} />
          <FindingFiles token={token} account={account} host={card.host} checkId={card.checkId} title={card.title} onCountChange={setFiles} />
          <FindingHistory token={token} account={account} host={card.host} checkId={card.checkId} title={card.title} version={`${card.status} ${card.assigneeEmail} ${comments} ${files}`} />
        </div>
      )}
    </article>
  );
}

export default function FindingsBoard({ token, account = "" }: { token: string | null; account?: string }) {
  const [data, setData] = useState<BoardResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloads, setReloads] = useState(0);
  const [move, setMove] = useState<{ key: string; target?: FindingStatus } | null>(null);
  const [announcement, setAnnouncement] = useState<{ kind: "ok" | "error"; message: string } | null>(null);
  const [dragKey, setDragKey] = useState<string | null>(null);
  const [dropColumn, setDropColumn] = useState<BoardColumnId | null>(null);
  const focusKey = useRef<string | null>(null);
  const boardRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    fetch(`/api/findings/board${account ? `?account=${encodeURIComponent(account)}` : ""}`, { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not load the board");
        setData(body as BoardResponse);
        setError(null);
      })
      .catch((err: Error) => {
        if (err.name !== "AbortError") setError(err.message);
      });
    return () => controller.abort();
  }, [token, account, reloads]);

  // After a move, put focus back on the moved card's "Move to…" button in
  // its new column, so a keyboard user carries on from where the card went.
  useEffect(() => {
    const key = focusKey.current;
    if (!key || !boardRef.current) return;
    focusKey.current = null;
    const card = [...boardRef.current.querySelectorAll<HTMLElement>("[data-card]")].find((el) => el.dataset.card === key);
    const target = card?.querySelector<HTMLElement>("[data-move-button]") ?? card?.querySelector<HTMLElement>("button");
    target?.focus();
  }, [data]);

  const cardByKey = useCallback(
    (key: string): { card: BoardCard; column: BoardColumnId } | null => {
      for (const column of data?.columns ?? []) {
        const card = column.cards.find((c) => c.key === key);
        if (card) return { card, column: column.id };
      }
      return null;
    },
    [data]
  );

  function moved(card: BoardCard, item: MovedItem) {
    setMove(null);
    setAnnouncement({ kind: "ok", message: `${card.title} on ${card.host}: moved to ${FINDING_STATUS_LABELS[item.status]}.` });
    focusKey.current = card.key;
    setReloads((n) => n + 1);
  }

  async function drop(column: BoardColumnId) {
    const key = dragKey;
    setDragKey(null);
    setDropColumn(null);
    const found = key ? cardByKey(key) : null;
    if (!found || !token || found.column === column || column === "resolved") return;
    const target = dropTarget(column);
    if (!target) {
      // Needs a reason (or a choice of which decision): ask with the form.
      setMove({ key: found.card.key });
      return;
    }
    try {
      const item = await putFindingStatus(token, { host: found.card.host, checkId: found.card.checkId, from: found.card.status, to: target, account: account || undefined });
      moved(found.card, item);
    } catch (err) {
      setAnnouncement({ kind: "error", message: (err as Error).message });
    }
  }

  if (error && !data) {
    return (
      <Alert variant="danger" title="Couldn't load the board">
        {error}{" "}
        <Button size="sm" variant="secondary" onClick={() => setReloads((n) => n + 1)}>
          Try again
        </Button>
      </Alert>
    );
  }
  if (!data) {
    return (
      <div className="flex gap-3" role="status" aria-label="Loading the board">
        <Skeleton className="h-64 w-72" />
        <Skeleton className="h-64 w-72" />
        <Skeleton className="h-64 w-72" />
      </div>
    );
  }
  if (!data.available) {
    return (
      <EmptyState
        icon={<Columns3 />}
        title="Finding tracking isn't switched on yet"
        description="The board needs the finding-lifecycle database migration (043). Once it's applied, your findings appear here after the next scan."
      />
    );
  }

  const canAct = data.canAct && data.workAvailable;
  return (
    <div className="space-y-4">
      {!data.workAvailable && <Alert>Statuses and comments aren&apos;t enabled on this server yet, so cards can&apos;t be moved.</Alert>}
      {data.workAvailable && !data.canAct && <Alert>Your team role can read this board but not move cards.</Alert>}
      {data.truncated && (
        <Alert variant="warning" title="Showing part of your findings">
          You have more open findings than one board can hold, so the least severe are left out.
        </Alert>
      )}
      <p role="status" className={cn("min-h-5 text-sm", announcement?.kind === "error" ? "text-danger" : "text-cybertext")}>
        {announcement?.message ?? ""}
      </p>
      {canAct && (
        <p className="text-xs text-cybermuted">
          Use a card&apos;s &ldquo;Move to…&rdquo; button to change its status. With a mouse you can also drag a card to another column.
        </p>
      )}
      <div ref={boardRef} className="flex gap-3 overflow-x-auto pb-3">
        {data.columns.map((column) => {
          const accepts = canAct && dragKey !== null && column.id !== "resolved" && cardByKey(dragKey)?.column !== column.id;
          return (
            <section
              key={column.id}
              aria-labelledby={`col-${column.id}`}
              className={cn(
                "w-72 shrink-0 space-y-3 rounded-lg border border-cyberborder bg-cyberpanel p-3",
                accepts && dropColumn === column.id && "border-neon"
              )}
              onDragOver={(e) => {
                if (!accepts) return;
                e.preventDefault();
                e.dataTransfer.dropEffect = "move";
                if (dropColumn !== column.id) setDropColumn(column.id);
              }}
              onDragLeave={() => setDropColumn((c) => (c === column.id ? null : c))}
              onDrop={(e) => {
                e.preventDefault();
                void drop(column.id);
              }}
            >
              <h2 id={`col-${column.id}`} className="flex items-baseline justify-between gap-2 text-sm font-semibold text-cybertext">
                <span>{column.label}</span>
                <span className="font-mono text-xs text-cybermuted">
                  {column.total}
                  {" "}<span className="sr-only">finding{column.total === 1 ? "" : "s"}</span>
                </span>
              </h2>
              {column.id === "resolved" && <p className="text-xs text-cybermuted">Last {data.resolvedWindowDays} days. Only a scan can move a finding here.</p>}
              {column.total > column.cards.length && (
                <p className="text-xs text-cybermuted">
                  Showing the {column.cards.length} {column.id === "resolved" ? "most recent" : "most urgent"} of {column.total}. <a href="/dashboard/findings" className="text-neon hover:underline">See them all in the list</a>
                </p>
              )}
              {column.cards.length === 0 ? (
                <p className="text-xs text-cybermuted">Nothing here.</p>
              ) : (
                <ul className="space-y-2">
                  {column.cards.map((card) => (
                    <li key={card.key}>
                      <BoardCardView
                        card={card}
                        column={column.id}
                        token={token}
                        account={account || undefined}
                        canAct={canAct}
                        moveOpen={move?.key === card.key}
                        moveTarget={move?.key === card.key ? move.target : undefined}
                        onOpenMove={() => setMove({ key: card.key })}
                        onCloseMove={() => setMove(null)}
                        onMoved={(item) => moved(card, item)}
                        onDragStart={() => setDragKey(card.key)}
                        onDragEnd={() => {
                          setDragKey(null);
                          setDropColumn(null);
                        }}
                      />
                    </li>
                  ))}
                </ul>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
