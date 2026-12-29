"use client";

// The cross-site findings view (E-74): every open finding across all sites,
// filterable, groupable by check ("missing HSTS on 7 sites") with multi-select
// and bulk triage. Data comes from GET /api/findings; triage is written
// through the existing bulk PUT /api/findings/triage — this component never
// decides what a triage state means (src/lib/findingTriage.ts does).
//
// "Fix first" is the estate priority rank (P1-2, estatePriority.ts): the same
// rows from ?sort=priority, each with its rank and a plain-English reason.
//
// Types only from findingsView.ts / estatePriority.ts: their loaders are server code.
import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import { Download, Search, ShieldCheck } from "lucide-react";
import { ExploitabilityChip, ExploitabilityPanel } from "@/components/ExploitabilityDetails";
import { FindingWorkPanel, SeverityBadge, StatusBadge } from "@/components/FindingWorkflow";
import { Alert } from "@/components/ui/alert";
import RecheckFinding from "@/components/RecheckFinding";
import { ReviewDateField, canHaveReviewDate } from "@/components/ReviewDateField";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { SegmentedControl } from "@/components/ui/segmented-control";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { SNOOZE_PRESET_DAYS, TRIAGE_BULK_MAX, TRIAGE_REASON_MAX, TRIAGE_REASON_MIN, TRIAGE_STATE_LABELS, reasonLength } from "@/lib/findingTriage";
import { SavedViews, savedKey, type ViewKey } from "@/components/SavedViews";
import type { Priority } from "@/lib/estatePriority";
import { rightsFor } from "@/lib/accountRights";
import { EMPTY_FINDING_FILTERS, SEARCH_MAX, STARTER_FINDING_VIEWS, type FindingViewFilters, type FindingViewSpec, type SavedFindingView } from "@/lib/findingViewSpec";
import type { Facets, FindingGroup, FindingRow, FindingSeverity } from "@/lib/findingsView";
import { FINDING_STATUS_LABELS, WORK_STATUSES, isWorkStatus } from "@/lib/findingStatus";
import { callApi, withAccount } from "@/components/threatWatch/api";
import { cn } from "@/lib/utils";

export type ViewMode = "grouped" | "rows" | "priority";

/** A row from ?sort=priority carries its estate rank. */
type ListRow = FindingRow & { priority?: Priority };

type FindingsResponse = {
  available: boolean;
  /** A team member viewing the owner's account: no selection or bulk actions. */
  readOnly?: boolean;
  triageAvailable: boolean;
  /** False before migration 091: no statuses or comments yet. */
  workAvailable?: boolean;
  slaEnabled: boolean;
  detailComplete: boolean;
  truncated: boolean;
  facets: Facets;
  view: "grouped" | "rows";
  sort?: "severity" | "priority";
  priorityComplete?: boolean;
  criticalityAvailable?: boolean;
  totalFindings: number;
  items: ListRow[];
  groups: FindingGroup[];
  page: number;
  pageSize: number;
  total: number;
  pageCount: number;
};

type Filters = FindingViewFilters;

/** "3 Nov 2026", or the raw value when it isn't a date (never "Invalid Date"). */
export function formatFirstSeen(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

const DEFAULT_FILTERS: Filters = EMPTY_FINDING_FILTERS;

type Assignee = { id: string; email: string | null; role: string };
type Account = { ownerId: string; email: string | null; role: string; own: boolean };

const ReadOnlyContext = createContext(false);

/** What a finding's "Status and comments" panel needs from the Explorer. */
const WorkflowContext = createContext<{
  account: string;
  workAvailable: boolean;
  /** Change its status. */
  canAct: boolean;
  canRecheck: boolean;
  /** Empty when there's nobody else to give it to, or this isn't the caller's to assign. */
  people: Assignee[];
  assign: (rows: FindingRow[], assigneeId: string | null) => void;
  reload: (message: string) => void;
}>({ account: "", workAvailable: false, canAct: false, canRecheck: false, people: [], assign: () => {}, reload: () => {} });
const assigneeLabel = (a: Assignee) => `${a.email ?? "Unknown user"}${a.role === "owner" ? " (you)" : ""}`;

const SEVERITY_OPTIONS: ReadonlyArray<{ value: "" | FindingSeverity; label: string }> = [
  { value: "", label: "Any severity" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "info", label: "Info" },
];

const SLA_LABEL = { breached: "SLA breached", due_soon: "SLA due soon", on_track: "On track" } as const;

type BulkChoice = "accepted_risk" | "false_positive" | "not_applicable" | "snoozed";

const BULK_ACTIONS: ReadonlyArray<{ value: BulkChoice; label: string }> = [
  { value: "accepted_risk", label: "Accept / authorise" },
  { value: "false_positive", label: "False positive" },
  { value: "not_applicable", label: "Not applicable" },
  { value: "snoozed", label: "Snooze" },
];

const DAY_MS = 24 * 60 * 60 * 1000;

const SELECT_CLASS =
  "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40";

/** Room for a thumb around a tick box on a phone, without moving the text beside it down. */
const PICK = "flex shrink-0 items-start max-md:-my-2 max-md:-ml-3 max-md:min-w-11 max-md:justify-center max-md:pt-2";

function buildQuery(filters: Filters, view: ViewMode, page: number, format?: "csv", account?: string): string {
  const p = new URLSearchParams();
  if (account) p.set("account", account);
  if (filters.site) p.set("site", filters.site);
  if (filters.severity) p.set("severity", filters.severity);
  if (filters.kev) p.set("kev", "1");
  if (filters.epssMin) p.set("epssMin", filters.epssMin);
  if (filters.category) p.set("category", filters.category);
  p.set("triage", filters.triage);
  if (filters.sla) p.set("sla", filters.sla);
  if (filters.minAgeDays) p.set("minAgeDays", filters.minAgeDays);
  if (filters.assignee) p.set("assignee", filters.assignee);
  if (filters.status) p.set("status", filters.status);
  if (filters.search.trim()) p.set("q", filters.search.trim());
  if (view === "priority") p.set("sort", "priority");
  if (format) {
    p.set("format", format);
  } else {
    p.set("view", view === "priority" ? "rows" : view);
    p.set("page", String(page));
  }
  return p.toString();
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: ReadonlyArray<{ value: string; label: string }>;
}) {
  const id = useId();
  return (
    <div className="min-w-36 flex-1 space-y-1.5">
      <Label htmlFor={id} className="text-xs text-cybermuted">
        {label}
      </Label>
      <select id={id} className={SELECT_CLASS} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
        {/* A saved view can filter on something with nothing open now. Say so, rather than show "All". */}
        {value !== "" && !options.some((o) => o.value === value) && <option value={value}>{value}</option>}
      </select>
    </div>
  );
}

/** Asks for the words once typing stops, or at once on Enter. */
function SearchBox({ value, onSearch }: { value: string; onSearch: (words: string) => void }) {
  const id = useId();
  const [text, setText] = useState(value);
  // Changed from outside: a saved view was opened, or the filters were reset.
  const [last, setLast] = useState(value);
  if (value !== last) {
    setLast(value);
    if (value !== text.trim()) setText(value);
  }
  const search = useRef(onSearch);
  useEffect(() => {
    search.current = onSearch;
  });
  useEffect(() => {
    const words = text.trim();
    if (words === value) return;
    const timer = setTimeout(() => search.current(words), 350);
    return () => clearTimeout(timer);
  }, [text, value]);

  return (
    <form
      role="search"
      className="space-y-1.5"
      onSubmit={(e) => {
        e.preventDefault();
        if (text.trim() !== value) onSearch(text.trim());
      }}
    >
      <Label htmlFor={id}>Search findings</Label>
      <div className="relative">
        <Search aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-cybermuted" />
        <Input id={id} type="search" value={text} maxLength={SEARCH_MAX} onChange={(e) => setText(e.target.value)} placeholder="Problem, site or CVE number" className="pl-9 max-md:h-11" />
      </div>
    </form>
  );
}

function Flags({ row }: { row: Pick<FindingRow, "knownExploited" | "ransomware" | "epss"> }) {
  return (
    <>
      {row.knownExploited && (
        <span className="rounded-sm border border-danger/40 px-1.5 py-0.5 text-[11px] font-semibold text-danger">
          {row.ransomware ? "Known exploited · ransomware" : "Known exploited"}
        </span>
      )}
      {row.epss !== null && (
        <span className="rounded-sm border border-cyberborder px-1.5 py-0.5 text-[11px] text-cybermuted">EPSS {Math.round(row.epss * 100)}%</span>
      )}
    </>
  );
}

function FindingLine({
  row,
  checked,
  onToggle,
  showTitle,
  token,
}: {
  row: ListRow;
  checked: boolean;
  onToggle: () => void;
  showTitle: boolean;
  token: string | null;
}) {
  const id = useId();
  const [whyOpen, setWhyOpen] = useState(false);
  const [workOpen, setWorkOpen] = useState(false);
  const readOnly = useContext(ReadOnlyContext);
  const workflow = useContext(WorkflowContext);
  const status = row.status ?? "open";
  const canAssign = workflow.people.length > 0;
  const about = `${row.title} on ${row.host}`;
  return (
    <li className="flex items-start gap-3 py-2">
      {!readOnly && (
        <label className={PICK}>
          <input
            id={id}
            type="checkbox"
            checked={checked}
            onChange={onToggle}
            aria-label={`Select ${row.title} on ${row.host}`}
            className="mt-1 size-4 shrink-0 accent-neon"
          />
        </label>
      )}
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {row.priority && (
            <span className="font-mono text-xs font-semibold text-neon">
              <span className="sr-only">Priority </span>#{row.priority.rank}
            </span>
          )}
          {showTitle && <SeverityBadge severity={row.severity} />}
          <span className="break-all text-sm font-medium text-cybertext">{showTitle ? row.title : row.host}</span>
          <Flags row={row} />
          {row.exploitabilityAssessment && <ExploitabilityChip summary={row.exploitabilityAssessment} />}
          {row.exploitabilityAssessment && row.scanId && (
            <Button variant="ghost" size="sm" aria-expanded={whyOpen} aria-controls={`${id}-why`} onClick={() => setWhyOpen((v) => !v)}>
              {whyOpen ? "Hide why" : "Why?"}
              <span className="sr-only"> this rating for {row.title} on {row.host}</span>
            </Button>
          )}
          {row.triage && (
            <span className="rounded-sm border border-neon/30 px-1.5 py-0.5 text-[11px] text-neon">{TRIAGE_STATE_LABELS[row.triage.state]}</span>
          )}
          {isWorkStatus(status) && <StatusBadge status={status} />}
          {isWorkStatus(status) && row.stillDetected && (
            <span className="rounded-sm border border-warning/40 px-1.5 py-0.5 text-[11px] text-warning">Still detected</span>
          )}
          {row.assignee && !canAssign && (
            <span className="rounded-sm border border-cyberborder px-1.5 py-0.5 text-[11px] text-cybertext/80">Assigned to {row.assignee.email ?? "a team member"}</span>
          )}
        </div>
        <p className="break-all text-xs text-cybermuted">
          {showTitle && <>{row.host} · </>}
          {row.checkId} · <span title={`First seen ${row.firstSeenAt}`}>first seen {formatFirstSeen(row.firstSeenAt)}, open {row.ageDays} day{row.ageDays === 1 ? "" : "s"}</span>
          {row.slaState && <> · {SLA_LABEL[row.slaState]}</>}
          {row.scanId && (
            <>
              {" · "}
              <a href={`/dashboard/scans/${row.scanId}`} className="text-neon hover:underline">
                Latest report<span className="sr-only"> for {row.host}</span>
              </a>
            </>
          )}
        </p>
        {row.priority && <p className="text-xs text-cybertext/80">Why here: {row.priority.reason}</p>}
        {row.triage && <p className="text-xs text-cybermuted">Reason: {row.triage.reason}</p>}
        <div className="flex flex-wrap items-center gap-2 pt-1 empty:hidden">
          {canAssign && (
            <select
              aria-label={`Assign ${about}`}
              className={cn(SELECT_CLASS, "h-8 w-auto max-w-56 text-xs max-md:h-11")}
              value={row.assignee?.id ?? ""}
              onChange={(e) => workflow.assign([row], e.target.value || null)}
            >
              <option value="">Nobody assigned</option>
              {workflow.people.map((a) => (
                <option key={a.id} value={a.id}>
                  {assigneeLabel(a)}
                </option>
              ))}
            </select>
          )}
          {workflow.workAvailable && (
            <Button variant="secondary" size="sm" className="max-md:h-11" aria-expanded={workOpen} aria-controls={`${id}-work`} onClick={() => setWorkOpen((v) => !v)}>
              {workOpen ? "Hide status and comments" : "Status and comments"}
              {" "}
              <span className="sr-only">for {about}</span>
            </Button>
          )}
          {workflow.canRecheck && token && row.seenScanId && !row.triage && (
            <RecheckFinding scanId={row.seenScanId} token={token} checkId={row.checkId} by={row.recheckBy} of={about} inList />
          )}
        </div>
        {whyOpen && row.scanId && <ExploitabilityPanel id={`${id}-why`} token={token} scanId={row.scanId} checkId={row.checkId} />}
        {workOpen && (
          <FindingWorkPanel
            id={`${id}-work`}
            token={token}
            account={workflow.account || undefined}
            finding={{ host: row.host, checkId: row.checkId, title: row.title, status }}
            since={row.statusSince ?? null}
            stillDetected={row.stillDetected === true}
            canAct={workflow.canAct}
            onMoved={(item) => workflow.reload(`${row.title} on ${row.host}: moved to ${FINDING_STATUS_LABELS[item.status]}.`)}
          />
        )}
      </div>
    </li>
  );
}

function GroupCard({
  group,
  selected,
  onToggleRow,
  onToggleGroup,
  token,
}: {
  group: FindingGroup;
  selected: ReadonlySet<string>;
  onToggleRow: (key: string) => void;
  onToggleGroup: (group: FindingGroup) => void;
  token: string | null;
}) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const chosen = group.rows.filter((r) => selected.has(r.key)).length;
  const all = chosen === group.rows.length;
  const checkboxRef = useRef<HTMLInputElement>(null);
  const readOnly = useContext(ReadOnlyContext);
  useEffect(() => {
    if (checkboxRef.current) checkboxRef.current.indeterminate = chosen > 0 && !all;
  }, [chosen, all]);

  return (
    <Card className="space-y-2">
      <div className="flex items-start gap-3">
        {!readOnly && (
          <label className={PICK}>
            <input
              ref={checkboxRef}
              type="checkbox"
              checked={all}
              onChange={() => onToggleGroup(group)}
              aria-label={`Select all ${group.count} findings for ${group.label}`}
              className="mt-1 size-4 shrink-0 accent-neon"
            />
          </label>
        )}
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={group.severity} />
            <h3 className="text-sm font-semibold text-cybertext">{group.label}</h3>
            <Flags row={{ knownExploited: group.knownExploited, ransomware: false, epss: group.maxEpss }} />
            {group.topExploitability && <ExploitabilityChip summary={group.topExploitability} />}
          </div>
          <p className="text-xs text-cybermuted">
            {group.siteCount === 1 ? `On ${group.sites[0]}` : `On ${group.siteCount} sites`} · {group.count} finding{group.count === 1 ? "" : "s"} ·{" "}
            {group.category}
          </p>
        </div>
        <Button variant="ghost" size="sm" aria-expanded={open} aria-controls={panelId} onClick={() => setOpen((v) => !v)}>
          {open ? "Hide" : "Show"}
          <span className="sr-only"> {group.count} findings for {group.label}</span>
        </Button>
      </div>
      {open && (
        <ul id={panelId} className="divide-y divide-cyberborder border-t border-cyberborder pl-7">
          {group.rows.map((r) => (
            <FindingLine key={r.key} row={r} checked={selected.has(r.key)} onToggle={() => onToggleRow(r.key)} showTitle={false} token={token} />
          ))}
        </ul>
      )}
    </Card>
  );
}

type BulkStatus = { kind: "idle" } | { kind: "saving" } | { kind: "error"; message: string } | { kind: "done"; message: string };

function BulkBar({
  count,
  disabled,
  status,
  onApply,
  onClear,
  assignees,
  onAssign,
}: {
  count: number;
  disabled: boolean;
  status: BulkStatus;
  onApply: (choice: BulkChoice, reason: string, endsInDays: number | null) => void;
  onClear: () => void;
  /** Empty when assigning isn't available on this server. */
  assignees: Assignee[];
  onAssign: (assigneeId: string | null) => void;
}) {
  const id = useId();
  const [assignTo, setAssignTo] = useState("");
  const [choice, setChoice] = useState<BulkChoice | null>(null);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState<number>(SNOOZE_PRESET_DAYS[1]);
  const [reviewDays, setReviewDays] = useState<number | null>(null);
  const length = reasonLength(reason.trim());
  const reasonOk = length >= TRIAGE_REASON_MIN && length <= TRIAGE_REASON_MAX;
  const saving = status.kind === "saving";

  if (count === 0) return null;
  return (
    <Card className="sticky bottom-4 z-10 space-y-3 shadow-glowsm">
      <div className="flex flex-wrap items-center gap-2">
        <p className="mr-auto text-sm font-medium text-cybertext" role="status">
          {count} finding{count === 1 ? "" : "s"} selected
        </p>
        {BULK_ACTIONS.map((a) => (
          <Button
            key={a.value}
            size="sm"
            variant={choice === a.value ? "primary" : "secondary"}
            aria-pressed={choice === a.value}
            disabled={disabled || saving}
            onClick={() => setChoice(choice === a.value ? null : a.value)}
          >
            {a.label}
          </Button>
        ))}
        <Button size="sm" variant="ghost" onClick={onClear} disabled={saving}>
          Clear selection
        </Button>
      </div>
      {assignees.length > 0 && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (assignTo) onAssign(assignTo === "unassign" ? null : assignTo);
          }}
        >
          <div className="min-w-56 space-y-1.5">
            <Label htmlFor={`${id}-assign`}>Assign to</Label>
            <select id={`${id}-assign`} className={SELECT_CLASS} value={assignTo} onChange={(e) => setAssignTo(e.target.value)}>
              <option value="">Choose a person…</option>
              {assignees.map((a) => (
                <option key={a.id} value={a.id}>
                  {assigneeLabel(a)}
                </option>
              ))}
              <option value="unassign">Nobody (unassign)</option>
            </select>
          </div>
          <Button type="submit" size="sm" variant="secondary" disabled={!assignTo || saving}>
            {assignTo === "unassign" ? "Unassign" : "Assign"}
          </Button>
        </form>
      )}
      {disabled && <p className="text-xs text-cybermuted">Triage isn&apos;t enabled on this server yet.</p>}
      {choice && !disabled && (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (reasonOk) onApply(choice, reason.trim(), choice === "snoozed" ? days : canHaveReviewDate(choice) ? reviewDays : null);
          }}
        >
          <p className="text-xs text-cybermuted">
            {choice === "accepted_risk" && "Takes the selected findings out of your open list and SLAs. Use it to authorise a third-party script too. They still count towards the score."}
            {choice === "false_positive" && "Not a real issue. The findings leave your open list and SLAs, and stop counting towards the score from the next scan."}
            {choice === "not_applicable" && "Real, but they don't apply here. The findings leave your open list and SLAs, but still count towards the score."}
            {choice === "snoozed" && "Hidden until the date, then back in your open list with their original SLA deadline."}
          </p>
          {canHaveReviewDate(choice) && <ReviewDateField value={reviewDays} onChange={setReviewDays} />}
          {choice === "snoozed" && (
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
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-reason`}>Reason (recorded in your audit log)</Label>
            <Textarea
              id={`${id}-reason`}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={TRIAGE_REASON_MAX}
              aria-describedby={`${id}-hint`}
              aria-invalid={reason.length > 0 && !reasonOk}
            />
            <p id={`${id}-hint`} className="text-xs text-cybermuted">
              At least {TRIAGE_REASON_MIN} characters.
            </p>
          </div>
          <Button type="submit" size="sm" disabled={!reasonOk || saving}>
            {saving ? "Saving…" : `Apply to ${count} finding${count === 1 ? "" : "s"}`}
          </Button>
        </form>
      )}
      {status.kind === "error" && <Alert variant="danger">{status.message}</Alert>}
    </Card>
  );
}

export default function FindingsExplorer({
  token,
  initialView = "grouped",
  initialAccount = "",
  initialAssignee = "",
}: {
  token: string | null;
  initialView?: ViewMode;
  /** A team owner's id from ?account= ("" = the caller's own account). */
  initialAccount?: string;
  /** "me", "unassigned" or a user id, from ?assignee=. */
  initialAssignee?: string;
}) {
  const [filters, setFilters] = useState<Filters>({ ...DEFAULT_FILTERS, assignee: initialAssignee });
  const [account, setAccount] = useState(initialAccount);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [view, setView] = useState<ViewMode>(initialView);
  const [page, setPage] = useState(1);
  const [data, setData] = useState<FindingsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [bulk, setBulk] = useState<BulkStatus>({ kind: "idle" });
  const [exportError, setExportError] = useState<string | null>(null);
  // The view the list was opened from. Null views = they couldn't be read.
  const [views, setViews] = useState<SavedFindingView[] | null>([]);
  const [viewKey, setViewKey] = useState<ViewKey>("");
  const [opened, setOpened] = useState<FindingViewSpec>({ filters, list: initialView });
  // A default view opens only on a plain visit, and never over a choice already made.
  const mayOpenDefault = useRef(initialView === "grouped" && !initialAssignee);
  const [reloads, setReloads] = useState(0);
  // After a status change the finding may leave the filtered list, taking
  // keyboard focus with it: then focus lands on the confirmation instead.
  const focusAfterReload = useRef(false);
  const announceRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (loading || !focusAfterReload.current) return;
    focusAfterReload.current = false;
    if (!document.activeElement || document.activeElement === document.body) announceRef.current?.focus();
  }, [loading, data]);
  // Keyed by account, so switching accounts never shows the last one's people.
  const [assigneesFor, setAssigneesFor] = useState<{ account: string; list: Assignee[] }>({ account: "", list: [] });
  const assignees = useMemo(() => (assigneesFor.account === account ? assigneesFor.list : []), [assigneesFor, account]);

  // Who findings can be assigned to (the owner and their team). Empty when
  // the server hasn't got migration 078, which hides the controls.
  useEffect(() => {
    if (!token) return;
    fetch(`/api/findings/assign${account ? `?account=${encodeURIComponent(account)}` : ""}`, { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { available?: boolean; assignees?: Assignee[] } | null) => {
        if (body?.available && Array.isArray(body.assignees)) setAssigneesFor({ account, list: body.assignees });
      })
      .catch(() => {});
  }, [token, account]);

  // Accounts this person can read: their own, then any team they're on.
  useEffect(() => {
    if (!token) return;
    fetch("/api/findings/accounts", { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { accounts?: Account[] } | null) => {
        if (Array.isArray(body?.accounts)) setAccounts(body.accounts);
      })
      .catch(() => {});
  }, [token]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    callApi<{ views?: SavedFindingView[] }>(token, withAccount("/api/findings/views", account)).then((r) => {
      if (cancelled) return;
      const list = r.ok && Array.isArray(r.body.views) ? r.body.views : null;
      setViews(list);
      const first = list?.find((v) => v.isDefault && v.broken === null);
      if (!first || !mayOpenDefault.current) return;
      mayOpenDefault.current = false;
      setFilters(first.filters);
      setView(first.list);
      setPage(1);
      setSelected(new Set());
      setOpened({ filters: first.filters, list: first.list });
      setViewKey(savedKey(first.id));
    });
    return () => {
      cancelled = true;
    };
  }, [token, account]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    fetch(`/api/findings?${buildQuery(filters, view, page, undefined, account)}`, { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not load your findings");
        setData(body as FindingsResponse);
        // The server clamps a page past the end; follow it.
        if (typeof body.page === "number" && body.page !== page) setPage(body.page);
      })
      .catch((err: Error) => {
        if (err.name !== "AbortError") setError(err.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [token, filters, view, page, reloads, account]);

  const rowsOnPage = useMemo(() => (data ? (data.view === "grouped" ? data.groups.flatMap((g) => g.rows) : data.items) : []), [data]);
  const byKey = useMemo(() => new Map(rowsOnPage.map((r) => [r.key, r])), [rowsOnPage]);

  function openView(key: ViewKey, next: FindingViewSpec) {
    mayOpenDefault.current = false;
    setViewKey(key);
    setOpened(next);
    setFilters(next.filters);
    setView(next.list);
    setPage(1);
    // A hidden row must never be acted on.
    setSelected(new Set());
    setBulk({ kind: "idle" });
  }

  function updateFilter<K extends keyof Filters>(name: K, value: Filters[K]) {
    mayOpenDefault.current = false;
    setFilters((f) => ({ ...f, [name]: value }));
    setPage(1);
    setSelected(new Set());
    setBulk({ kind: "idle" });
  }

  const toggleRow = useCallback((key: string) => {
    mayOpenDefault.current = false;
    setSelected((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  const toggleGroup = useCallback((group: FindingGroup) => {
    mayOpenDefault.current = false;
    setSelected((prev) => {
      const next = new Set(prev);
      const all = group.rows.every((r) => next.has(r.key));
      for (const r of group.rows) {
        if (all) next.delete(r.key);
        else next.add(r.key);
      }
      return next;
    });
  }, []);

  async function applyBulk(choice: BulkChoice, reason: string, endsInDays: number | null) {
    if (!token) return;
    const rows = [...selected].map((k) => byKey.get(k)).filter((r): r is FindingRow => Boolean(r));
    const expiresAt = endsInDays === null ? null : new Date(Date.now() + endsInDays * DAY_MS).toISOString();
    setBulk({ kind: "saving" });
    try {
      for (let i = 0; i < rows.length; i += TRIAGE_BULK_MAX) {
        const items = rows.slice(i, i + TRIAGE_BULK_MAX).map((r) => ({ targetHost: r.host, checkId: r.checkId, state: choice, reason, expiresAt }));
        const res = await fetch("/api/findings/triage", {
          method: "PUT",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ items }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not save the triage");
      }
      setSelected(new Set());
      setBulk({ kind: "done", message: `${rows.length} finding${rows.length === 1 ? "" : "s"} marked as ${TRIAGE_STATE_LABELS[choice].toLowerCase()}.` });
      setReloads((n) => n + 1);
    } catch (err) {
      setBulk({ kind: "error", message: (err as Error).message });
    }
  }

  const assignRows = useCallback(async (rows: FindingRow[], assigneeId: string | null) => {
    if (!token) return;
    setBulk({ kind: "saving" });
    try {
      for (let i = 0; i < rows.length; i += TRIAGE_BULK_MAX) {
        const chunk = rows.slice(i, i + TRIAGE_BULK_MAX);
        const res = await fetch("/api/findings/assign", {
          method: "PUT",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ items: chunk.map((r) => ({ targetHost: r.host, checkId: r.checkId })), titles: chunk.map((r) => r.title), assigneeId }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not assign the findings");
      }
      const who = assigneeId ? assignees.find((a) => a.id === assigneeId) : null;
      setSelected((prev) => new Set([...prev].filter((key) => !rows.some((r) => r.key === key))));
      setBulk({
        kind: "done",
        message: who
          ? `${rows.length} finding${rows.length === 1 ? "" : "s"} assigned to ${who.email ?? "a team member"}.`
          : `${rows.length} finding${rows.length === 1 ? "" : "s"} unassigned.`,
      });
      focusAfterReload.current = true;
      setReloads((n) => n + 1);
    } catch (err) {
      setBulk({ kind: "error", message: (err as Error).message });
    }
  }, [token, assignees]);

  async function exportCsv() {
    if (!token) return;
    setExportError(null);
    try {
      const res = await fetch(`/api/findings?${buildQuery(filters, view, page, "csv", account)}`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error("Could not export your findings");
      const url = URL.createObjectURL(await res.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "open-findings.csv";
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError((err as Error).message);
    }
  }

  const facets = data?.facets;
  const filtersActive = JSON.stringify(filters) !== JSON.stringify(DEFAULT_FILTERS);
  const readOnly = Boolean(data?.readOnly);
  const viewing = account ? accounts.find((a) => a.ownerId === account) : null;
  const workAvailable = data?.workAvailable === true;
  // On a team's account, only what the role allows, and nothing until it's known.
  const role = account ? (viewing ? (viewing.own ? "owner" : viewing.role) : null) : "owner";
  const { triage: canAct, retest: canRecheck } = rightsFor(role);
  const workflowValue = useMemo(
    () => ({
      account,
      workAvailable,
      canAct,
      canRecheck,
      people: readOnly || role !== "owner" || assignees.length < 2 ? [] : assignees,
      assign: (rows: FindingRow[], assigneeId: string | null) => void assignRows(rows, assigneeId),
      reload: (message: string) => {
        setBulk({ kind: "done", message });
        focusAfterReload.current = true;
        setReloads((n) => n + 1);
      },
    }),
    [account, workAvailable, canAct, canRecheck, readOnly, role, assignees, assignRows]
  );

  function switchAccount(value: string) {
    const own = accounts.find((a) => a.own);
    const next = own && value === own.ownerId ? "" : value;
    setAccount(next);
    // On a team's account the useful default is "what's mine to fix".
    const start = { ...DEFAULT_FILTERS, assignee: next ? "me" : "" };
    setFilters(start);
    setViews([]);
    setViewKey("");
    setOpened({ filters: start, list: view });
    mayOpenDefault.current = false;
    setPage(1);
    setSelected(new Set());
    setBulk({ kind: "idle" });
  }

  return (
    <ReadOnlyContext.Provider value={readOnly}>
    <WorkflowContext.Provider value={workflowValue}>
    <div className="space-y-4">
      {accounts.length > 1 && (
        <div className="max-w-md">
          <FilterSelect
            label="Account"
            value={account || (accounts.find((a) => a.own)?.ownerId ?? "")}
            onChange={switchAccount}
            options={accounts.map((a) => ({ value: a.ownerId, label: a.own ? "Your account" : `${a.email ?? "A team you're on"} (team)` }))}
          />
        </div>
      )}
      {readOnly && (
        <Alert>
          You&apos;re viewing {viewing?.email ?? "a team owner"}&apos;s findings as a team member.{" "}
          {canAct ? "You can change a finding's status, comment and check whether it's fixed. Only they can assign findings or change many at once." : "Only they can change them."}
        </Alert>
      )}
      {token && (
        <SavedViews<FindingViewSpec, SavedFindingView>
          key={account}
          api="/api/findings/views"
          allLabel="All findings"
          starters={STARTER_FINDING_VIEWS}
          specOf={(s) => ({ filters: s.filters, list: s.list })}
          cleared={(s) => ({ ...s, filters: DEFAULT_FILTERS })}
          token={token}
          account={account || undefined}
          views={views}
          current={viewKey}
          changed={JSON.stringify({ filters, list: view }) !== JSON.stringify(opened)}
          spec={{ filters, list: view }}
          canShare={!account || ["owner", "admin", "developer"].includes(viewing?.role ?? "")}
          onOpen={openView}
          onViews={setViews}
        />
      )}
      <section aria-label="Filters" className="space-y-3">
        <SearchBox value={filters.search} onSearch={(words) => updateFilter("search", words)} />
        <div className="flex flex-wrap gap-3">
          <FilterSelect
            label="Site"
            value={filters.site}
            onChange={(v) => updateFilter("site", v)}
            options={[{ value: "", label: "All sites" }, ...(facets?.sites ?? []).map((s) => ({ value: s.value, label: `${s.value} (${s.count})` }))]}
          />
          <FilterSelect label="Severity" value={filters.severity} onChange={(v) => updateFilter("severity", v as Filters["severity"])} options={SEVERITY_OPTIONS} />
          <FilterSelect
            label="Category"
            value={filters.category}
            onChange={(v) => updateFilter("category", v)}
            options={[{ value: "", label: "All categories" }, ...(facets?.categories ?? []).map((c) => ({ value: c.value, label: `${c.value} (${c.count})` }))]}
          />
          <FilterSelect
            label="Triage"
            value={filters.triage}
            onChange={(v) => updateFilter("triage", v as Filters["triage"])}
            options={[
              { value: "open", label: "Not triaged" },
              { value: "triaged", label: "Any triage" },
              { value: "accepted_risk", label: TRIAGE_STATE_LABELS.accepted_risk },
              { value: "false_positive", label: TRIAGE_STATE_LABELS.false_positive },
              { value: "snoozed", label: TRIAGE_STATE_LABELS.snoozed },
              { value: "not_applicable", label: TRIAGE_STATE_LABELS.not_applicable },
              { value: "all", label: "Everything" },
            ]}
          />
          {data?.workAvailable && (
            <FilterSelect
              label="Work status"
              value={filters.status}
              onChange={(v) => updateFilter("status", v as Filters["status"])}
              options={[
                { value: "", label: "Any" },
                { value: "open", label: "Not started" },
                ...WORK_STATUSES.map((s) => ({ value: s, label: FINDING_STATUS_LABELS[s] })),
              ]}
            />
          )}
          <FilterSelect
            label="Exploit likelihood (EPSS)"
            value={filters.epssMin}
            onChange={(v) => updateFilter("epssMin", v)}
            options={[
              { value: "", label: "Any" },
              { value: "0.1", label: "10% or more" },
              { value: "0.5", label: "50% or more" },
            ]}
          />
          <FilterSelect
            label="Open for"
            value={filters.minAgeDays}
            onChange={(v) => updateFilter("minAgeDays", v)}
            options={[
              { value: "", label: "Any time" },
              { value: "7", label: "7+ days" },
              { value: "30", label: "30+ days" },
              { value: "90", label: "90+ days" },
            ]}
          />
          {assignees.length > 0 && (
            <FilterSelect
              label="Assigned to"
              value={filters.assignee}
              onChange={(v) => updateFilter("assignee", v)}
              options={[
                { value: "", label: "Anyone" },
                ...(account ? [{ value: "me", label: "Me" }] : []),
                { value: "unassigned", label: "Nobody" },
                ...assignees.map((a) => ({ value: a.id, label: account && a.role === "owner" ? `${a.email ?? "Owner"} (owner)` : assigneeLabel(a) })),
              ]}
            />
          )}
          {data?.slaEnabled && (
            <FilterSelect
              label="SLA"
              value={filters.sla}
              onChange={(v) => updateFilter("sla", v as Filters["sla"])}
              options={[
                { value: "", label: "Any" },
                { value: "breached", label: "Breached" },
                { value: "due_soon", label: "Due soon" },
                { value: "on_track", label: "On track" },
              ]}
            />
          )}
        </div>
        <div className="flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-sm text-cybertext">
            <input
              type="checkbox"
              checked={filters.kev}
              onChange={(e) => updateFilter("kev", e.target.checked)}
              className="size-4 accent-neon"
            />
            Known exploited (CISA KEV) only
          </label>
          <SegmentedControl<ViewMode>
            aria-label="Group findings"
            value={view}
            onChange={(v) => {
              mayOpenDefault.current = false;
              setView(v);
              setPage(1);
              setSelected(new Set());
            }}
            options={[
              { value: "grouped", label: "Grouped by check" },
              { value: "rows", label: "All findings" },
              { value: "priority", label: "Fix first" },
            ]}
          />
          {filtersActive && (
            <Button variant="ghost" size="sm" onClick={() => { setFilters(DEFAULT_FILTERS); setPage(1); setSelected(new Set()); }}>
              Reset filters
            </Button>
          )}
          <Button variant="secondary" size="sm" className="ml-auto" onClick={exportCsv} disabled={!data || data.totalFindings === 0}>
            <Download aria-hidden="true" />
            Export CSV
          </Button>
        </div>
      </section>

      {exportError && <Alert variant="danger">{exportError}</Alert>}
      <div ref={announceRef} tabIndex={-1} className="outline-hidden">
        {bulk.kind === "done" && <Alert variant="success">{bulk.message}</Alert>}
        {/* With findings selected, the bar at the bottom says it. */}
        {bulk.kind === "error" && selected.size === 0 && <Alert variant="danger">{bulk.message}</Alert>}
      </div>
      {data && !data.detailComplete && (
        <Alert variant="warning" title="Some detail is missing">
          Exploit data (KEV / EPSS) couldn&apos;t be read from your latest scans, so those filters, and a search for a CVE number, may miss findings.
        </Alert>
      )}
      {data?.sort === "priority" && data.priorityComplete === false && (
        <Alert variant="warning" title="Ranking may be incomplete">
          Site criticality or exploit data couldn&apos;t be read, so some findings are ranked as if on a normal-criticality site.
        </Alert>
      )}
      {data?.sort === "priority" && data.priorityComplete !== false && (
        <p className="text-xs text-cybermuted">
          Ranked by severity and exploit data, weighted by how critical each site is (set it under Assets → monitored sites), whether the
          host is live, exposed services and WAF protection. Accepted, false-positive and snoozed findings are left out.
        </p>
      )}
      {data?.truncated && (
        <Alert variant="warning" title="Showing part of your findings">
          You have more open findings than one view can hold, so the least severe are left out, here and in the CSV export.
        </Alert>
      )}

      {error && (
        <Alert variant="danger" title="Couldn't load findings">
          {error}{" "}
          <Button size="sm" variant="secondary" onClick={() => setReloads((n) => n + 1)}>
            Try again
          </Button>
        </Alert>
      )}

      {loading && !data && !error && (
        <div className="space-y-3" role="status" aria-label="Loading findings">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-20 w-full" />
        </div>
      )}

      {data && !data.available && (
        <EmptyState
          icon={<ShieldCheck />}
          title="Finding tracking isn't switched on yet"
          description="This view needs the finding-lifecycle database migration (043). Once it's applied, your open findings appear here after the next scan."
        />
      )}

      {data && data.available && data.totalFindings === 0 && !error && (
        <EmptyState
          icon={<ShieldCheck />}
          title={filtersActive ? "No findings match these filters" : "No open findings"}
          description={filtersActive ? "Try widening or resetting the filters." : "Nothing is open across your sites. New findings show up here after each scan."}
        />
      )}

      {data && data.available && data.totalFindings > 0 && (
        <div className={cn("space-y-3", loading && "opacity-60")} aria-busy={loading}>
          <p className="text-sm text-cybermuted" aria-live="polite">
            {data.totalFindings} finding{data.totalFindings === 1 ? "" : "s"}
            {data.view === "grouped" && ` in ${data.total} group${data.total === 1 ? "" : "s"}`}
          </p>
          {rowsOnPage.some((r) => r.exploitabilityAssessment) && (
            <p className="text-xs text-cybermuted">Exploitability is rated for some finding types so far. No rating means not assessed, not safe.</p>
          )}
          {data.view === "grouped" ? (
            data.groups.map((g) => <GroupCard key={g.key} group={g} selected={selected} onToggleRow={toggleRow} onToggleGroup={toggleGroup} token={token} />)
          ) : (
            <Card>
              <ul className="divide-y divide-cyberborder" aria-label="Open findings">
                {data.items.map((r) => (
                  <FindingLine key={r.key} row={r} checked={selected.has(r.key)} onToggle={() => toggleRow(r.key)} showTitle token={token} />
                ))}
              </ul>
            </Card>
          )}
          {data.pageCount > 1 && (
            <nav aria-label="Pagination" className="flex items-center justify-between gap-3">
              <Button variant="secondary" size="sm" disabled={data.page <= 1} onClick={() => { setPage(data.page - 1); setSelected(new Set()); }}>
                Previous
              </Button>
              <p className="text-sm text-cybermuted">
                Page {data.page} of {data.pageCount}
              </p>
              <Button variant="secondary" size="sm" disabled={data.page >= data.pageCount} onClick={() => { setPage(data.page + 1); setSelected(new Set()); }}>
                Next
              </Button>
            </nav>
          )}
        </div>
      )}

      {!readOnly && (
        <BulkBar
          count={selected.size}
          disabled={Boolean(data && !data.triageAvailable)}
          status={bulk}
          onApply={applyBulk}
          onClear={() => setSelected(new Set())}
          assignees={assignees}
          onAssign={(who) => void assignRows([...selected].map((k) => byKey.get(k)).filter((r): r is FindingRow => Boolean(r)), who)}
        />
      )}
    </div>
    </WorkflowContext.Provider>
    </ReadOnlyContext.Provider>
  );
}
