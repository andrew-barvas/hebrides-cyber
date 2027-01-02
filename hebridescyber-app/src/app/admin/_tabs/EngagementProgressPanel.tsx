"use client";

// The Progress panels in the admin Engagements tab (/api/admin/engagement-progress,
// migration 111): tick off the test areas, confirm findings (from the window's
// scans or entered by hand), and keep the test log the customer checks against
// their own monitoring. A confirmed finding and a shared log entry are shown to
// the customer at once, and neither can be quietly taken back.
import { useCallback, useEffect, useState, type ReactNode } from "react";
import EvidenceFingerprint from "@/components/EvidenceFingerprint";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { MAX_FINDING_CVES, parseCveIds } from "@/lib/cveIds";
import { scoreCvss } from "@/lib/cvss";
import { COVERAGE_LABEL, COVERAGE_LISTS, COVERAGE_STATUSES, areaName, byList, coverageProgress, type CoverageEntry, type CoverageListId, type CoverageStatus } from "@/lib/engagementCoverage";
import { REPORT_ANCHORS } from "@/lib/engagementReportRules";
import { RESPONSE_LABEL, type DefenceSummary } from "@/lib/engagementDefence";
import type { ActivityEntry, LiveFinding } from "@/lib/engagementProgress";
import type { RuleOutShown } from "@/lib/ruleOut";
import type { Screenshot } from "@/lib/screenshotRules";
import { fromLocalInput } from "@/lib/engagementAdmin";
import { formatWhen } from "@/lib/engagementStatus";
import type { EngagementState } from "@/lib/exploitability/types";
import { toolOf } from "@/lib/toolImport/tools";
import { cn } from "@/lib/utils";
import { apiFetch } from "../_shared";
import EngagementChecklist from "./EngagementChecklist";
import { LibraryList, LibraryPicker, SaveToLibrary, type Library, type LibraryAct } from "./FindingLibrary";
import FindingScreenshots, { type ScreenshotAct } from "./FindingScreenshots";
import ImportResults, { roomNote } from "./ImportResults";
import RuleOutFinding from "./RuleOutFinding";
import ThreatLeads from "./ThreatLeads";

const SELECT = "h-10 rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
const LIBRARY = "/api/admin/finding-library";
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

type Finding = LiveFinding & { screenshots?: Screenshot[]; rule_out?: RuleOutShown | null; /** Ruling it out takes two admins. */ two_people?: boolean };
/** `mine` is only sent to a tester. */
type LogEntry = ActivityEntry & { mine?: boolean };
type Data = { coverage: CoverageEntry[]; lists: CoverageListId[]; findings: Finding[]; activity: LogEntry[]; defence: DefenceSummary };
type Notice = { variant: "success" | "danger"; text: string } | null;
/** Sends one action; true when it went through. */
type Act = (action: string, body: Record<string, unknown>, done: string | ((r: Record<string, number>) => string)) => Promise<boolean>;

export default function EngagementProgressPanel({ engagementId, state, hosts, token, tester = false }: { engagementId: string; state: EngagementState; hosts: string[]; token: string; /** Someone assigned to this engagement who isn't an admin: hides what they may not do. */ tester?: boolean }) {
  const [data, setData] = useState<Data | null>(null);
  const [notice, setNotice] = useState<Notice>(null);
  const [busy, setBusy] = useState(false);
  /** null: it couldn't be read, which mustn't stop work on the findings. */
  const [library, setLibrary] = useState<Library | null>({ entries: [], ready: [] });

  const load = useCallback(async () => {
    try {
      setData(await apiFetch<Data>(`/api/admin/engagement-progress?engagementId=${engagementId}`, token));
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load the engagement's progress: ${(e as Error).message}` });
    }
  }, [engagementId, token]);

  const loadLibrary = useCallback(async () => {
    try {
      setLibrary(await apiFetch<Library>(LIBRARY, token));
    } catch {
      setLibrary(null);
    }
  }, [token]);

  useEffect(() => {
    void load();
    void loadLibrary();
  }, [load, loadLibrary]);

  const send = async (url: string, body: Record<string, unknown>, done: string | ((r: Record<string, number>) => string), reload: () => Promise<void>) => {
    setBusy(true);
    setNotice(null);
    try {
      const r = await apiFetch<Record<string, number>>(url, token, { method: "POST", body: JSON.stringify(body) });
      setNotice({ variant: "success", text: typeof done === "string" ? done : done(r) });
      await reload();
      return true;
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      return false;
    } finally {
      setBusy(false);
    }
  };
  const act: Act = (action, body, done) => send("/api/admin/engagement-progress", { engagementId, action, ...body }, done, load);
  const screenshotAct: ScreenshotAct = (body, done) => send("/api/admin/engagement-screenshots", { engagementId, ...body }, done, load);
  const libraryAct: LibraryAct = (body, done) => send(LIBRARY, body, done, loadLibrary);

  if (!data) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  const recordable = state === "in_window" || state === "reported" || state === "aborted";
  return (
    <>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <CoverageForm key={JSON.stringify(data.coverage)} lists={data.lists} entries={data.coverage} disabled={busy} act={act} tester={tester} />
      {!tester && <EngagementChecklist engagementId={engagementId} token={token} coverage={data.coverage} />}
      <FindingsPanel engagementId={engagementId} findings={data.findings} hosts={hosts} library={library} busy={busy} disabled={busy || !recordable} act={act} libraryAct={libraryAct} token={token} screenshotAct={screenshotAct} tester={tester} />
      <ActivityPanel activity={data.activity} defence={data.defence} hosts={hosts} disabled={busy || !recordable} act={act} tester={tester} />
    </>
  );
}

function Panel({ id, title, hint, children }: { id?: string; title: string; hint: string; children: ReactNode }) {
  return (
    <section id={id} tabIndex={id ? -1 : undefined} className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">{title}</CardTitle>
      <p className="text-sm text-cybermuted">{hint}</p>
      {children}
    </section>
  );
}

/** Which lists of test areas the engagement is measured against. One always stays on. */
function ListPicker({ lists, disabled, unsaved, act }: { lists: CoverageListId[]; disabled: boolean; unsaved: boolean; act: Act }) {
  return (
    <Panel title="What kind of test" hint={unsaved ? "Save the test areas below before changing the lists." : "Turn on a list for each kind of system in scope. A list with progress recorded can't be turned off."}>
      <div className="flex flex-wrap gap-4 text-sm">
        {COVERAGE_LISTS.map((l) => {
          const on = lists.includes(l.id);
          return (
            <label key={l.id} className="flex items-center gap-2">
              <input type="checkbox" className="accent-neon" checked={on} disabled={disabled || (on && lists.length === 1)} onChange={() => void act("coverage_lists", { lists: on ? lists.filter((x) => x !== l.id) : [...lists, l.id] }, `${l.name} list turned ${on ? "off" : "on"}.`)} />
              {l.name}
            </label>
          );
        })}
      </div>
    </Panel>
  );
}

function CoverageForm({ lists, entries, disabled, act, tester }: { lists: CoverageListId[]; entries: CoverageEntry[]; disabled: boolean; act: Act; tester: boolean }) {
  const [rows, setRows] = useState(entries);
  const changed = rows.filter((r, i) => r.status !== entries[i].status || r.note !== entries[i].note);
  const { done, applicable } = coverageProgress(entries);
  const set = (area: string, change: Partial<CoverageEntry>) => setRows(rows.map((r) => (r.area === area ? { ...r, ...change } : r)));
  const groups = byList(rows);
  return (
    <>
    {/* Changing the lists loads the areas again, which would drop unsaved changes to them. */}
    {!tester && <ListPicker lists={lists} disabled={disabled || changed.length > 0} unsaved={changed.length > 0} act={act} />}
    <Panel id={REPORT_ANCHORS.areas} title="Test areas" hint={`${done} of ${applicable} done. The customer sees each area and its status. The report can't be published until every area is done or marked as not applying, with a reason.`}>
      {groups.map((g) => (
      <div key={g.id} className="space-y-2">
      {groups.length > 1 && <h4 className="text-sm font-medium">{g.name}</h4>}
      <ul className="space-y-2">
        {g.entries.map((r) => (
          <li key={r.area} className="flex flex-wrap items-center gap-2 text-sm">
            <span className="w-56">{r.name}</span>
            <select className={SELECT} value={r.status} disabled={disabled} aria-label={`${r.name} status`} onChange={(e) => set(r.area, { status: e.target.value as CoverageStatus })}>
              {COVERAGE_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {COVERAGE_LABEL[s]}
                </option>
              ))}
            </select>
            <Input value={r.note} maxLength={1000} disabled={disabled} aria-label={`${r.name} note`} placeholder={r.status === "not_applicable" ? "Why it doesn't apply (the customer sees this)" : "Note (only we see this)"} onChange={(e) => set(r.area, { note: e.target.value })} className="w-full max-w-md" />
          </li>
        ))}
      </ul>
      </div>
      ))}
      <Button variant="secondary" disabled={disabled || changed.length === 0} onClick={() => void act("coverage", { areas: changed.map(({ area, status, note }) => ({ area, status, note })) }, "Test areas saved.")}>
        Save test areas
      </Button>
    </Panel>
    </>
  );
}

type FindingDraft = { host: string; title: string; severity: string; area: string; cvssVector: string; cves: string; evidence: string; businessImpact: string; remediation: string };
const EMPTY: FindingDraft = { host: "", title: "", severity: "medium", area: "", cvssVector: "", cves: "", evidence: "", businessImpact: "", remediation: "" };
const draftOf = (f: LiveFinding): FindingDraft => ({
  host: f.host,
  title: f.title,
  severity: f.severity,
  area: f.area ?? "",
  cvssVector: f.cvss_vector ?? "",
  cves: (f.cve_ids ?? []).join(", "),
  evidence: f.evidence,
  businessImpact: f.business_impact,
  remediation: f.remediation,
});
/** What the API takes: empty choices as null, and the host only when creating. */
const bodyOf = ({ host: _host, ...d }: FindingDraft) => ({ ...d, area: d.area || null, cvssVector: d.cvssVector.trim() || null, cves: parseCveIds(d.cves).ids });
const cvesProblem = (typed: string): string | null => {
  const { ids, bad } = parseCveIds(typed);
  if (bad.length > 0) return `"${bad[0]}" isn't a CVE id. One looks like CVE-2026-12345.`;
  return ids.length > MAX_FINDING_CVES ? `${MAX_FINDING_CVES} at most.` : null;
};

function FindingFields({ id, value, onChange, disabled }: { id: string; value: FindingDraft; onChange: (v: FindingDraft) => void; disabled: boolean }) {
  const scored = value.cvssVector.trim() ? scoreCvss(value.cvssVector) : null;
  const set = (change: Partial<FindingDraft>) => onChange({ ...value, ...change });
  const area = (key: "evidence" | "businessImpact" | "remediation", label: string, max: number) => (
    <div className="space-y-1">
      <Label htmlFor={`${id}-${key}`}>{label}</Label>
      <Textarea id={`${id}-${key}`} rows={3} maxLength={max} value={value[key]} disabled={disabled} onChange={(e) => set({ [key]: e.target.value })} />
    </div>
  );
  return (
    <div className="space-y-3">
      <div className="space-y-1">
        <Label htmlFor={`${id}-title`}>Title</Label>
        <Input id={`${id}-title`} value={value.title} maxLength={300} disabled={disabled} onChange={(e) => set({ title: e.target.value })} />
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor={`${id}-severity`}>Severity</Label>
          <select id={`${id}-severity`} className={cn(SELECT, "block")} value={value.severity} disabled={disabled} onChange={(e) => set({ severity: e.target.value })}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <AreaSelect id={`${id}-area`} value={value.area} disabled={disabled} onChange={(v) => set({ area: v })} />
        <div className="w-full max-w-md space-y-1">
          <Label htmlFor={`${id}-cvss`}>CVSS vector, 3.1 or 4.0 (optional)</Label>
          <Input id={`${id}-cvss`} className="font-mono text-xs" value={value.cvssVector} disabled={disabled} aria-invalid={value.cvssVector.trim() !== "" && !scored} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" onChange={(e) => set({ cvssVector: e.target.value })} />
          {value.cvssVector.trim() !== "" && <p className={cn("text-xs", scored ? "text-cybermuted" : "text-danger")}>{scored ? `CVSS ${scored.version} base score ${scored.score.toFixed(1)} (${scored.rating})` : "Not a complete CVSS 3.1 or 4.0 base vector."}</p>}
        </div>
        <div className="w-full max-w-md space-y-1">
          <Label htmlFor={`${id}-cves`}>CVE ids, if it has any (optional)</Label>
          <Input id={`${id}-cves`} className="font-mono text-xs" value={value.cves} disabled={disabled} aria-invalid={cvesProblem(value.cves) !== null} aria-describedby={`${id}-cves-note`} placeholder="CVE-2026-12345, CVE-2026-23456" onChange={(e) => set({ cves: e.target.value })} />
          <p id={`${id}-cves-note`} className={cn("text-xs", cvesProblem(value.cves) ? "text-danger" : "text-cybermuted")}>
            {cvesProblem(value.cves) ?? "Links it to Threat Watch, and goes in the report."}
          </p>
        </div>
      </div>
      {area("evidence", "Evidence (what was seen, never working attack steps or real passwords)", 4000)}
      {area("businessImpact", "Why it matters", 2000)}
      {area("remediation", "How to fix it", 6000)}
    </div>
  );
}

function AreaSelect({ id, value, onChange, disabled }: { id: string; value: string; onChange: (v: string) => void; disabled: boolean }) {
  return (
    <div className="max-w-full space-y-1">
      <Label htmlFor={id}>Test area</Label>
      <select id={id} className={cn(SELECT, "block max-w-full")} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        <option value="">None</option>
        {COVERAGE_LISTS.map((l) => (
          <optgroup key={l.id} label={l.name}>
            {l.areas.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </div>
  );
}

function HostSelect({ id, hosts, value, onChange, disabled }: { id: string; hosts: string[]; value: string; onChange: (v: string) => void; disabled: boolean }) {
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>System</Label>
      <select id={id} className={cn(SELECT, "block")} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        <option value="">Choose one</option>
        {hosts.map((h) => (
          <option key={h} value={h}>
            {h}
          </option>
        ))}
      </select>
    </div>
  );
}

type LibraryProps = { engagementId: string; library: Library | null; /** The library can be used whatever state the engagement is in. */ busy: boolean; libraryAct: LibraryAct; token: string; screenshotAct: ScreenshotAct; tester: boolean };

function FindingsPanel({ findings, hosts, disabled, act, ...lib }: { findings: Finding[]; hosts: string[]; disabled: boolean; act: Act } & LibraryProps) {
  const [importing, setImporting] = useState(false);
  const [leads, setLeads] = useState(false);
  const [adding, setAdding] = useState<FindingDraft | null>(null);
  const valid = (d: FindingDraft) => d.title.trim() !== "" && (d.cvssVector.trim() === "" || scoreCvss(d.cvssVector) !== null) && cvesProblem(d.cves) === null;
  return (
    <Panel id={REPORT_ANCHORS.findings} title="Findings" hint={lib.tester ? "Add what you find as a draft. An admin checks each one, and the customer sees it once it is confirmed. You can't change it after that. If it's urgent, call us as well." : "Drafts are only for us. Confirming a finding shows it to the customer straight away, and it goes at the top of the report."}>
      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={disabled} onClick={() => void act("import_findings", {}, (r) => `${r.added} new finding${r.added === 1 ? "" : "s"} brought in as drafts.${roomNote(r.leftOut)}`)}>
          Bring in scan findings
        </Button>
        <Button variant="secondary" disabled={disabled} aria-expanded={importing} onClick={() => setImporting(!importing)}>
          Bring in another tool&apos;s results
        </Button>
        <Button variant="secondary" aria-expanded={leads} onClick={() => setLeads(!leads)}>
          What Threat Watch knows
        </Button>
        {!adding && (
          <Button variant="secondary" disabled={disabled} onClick={() => setAdding(EMPTY)}>
            Add a finding by hand
          </Button>
        )}
      </div>
      {importing && <ImportResults hosts={hosts} listed={findings} disabled={disabled} act={act} />}
      {leads && <ThreatLeads engagementId={lib.engagementId} token={lib.token} disabled={disabled} onAdd={(finding) => act("add_finding", { finding }, "Draft finding added. Check it before confirming.")} />}
      {lib.tester && lib.library ? null : lib.library ? <LibraryList entries={lib.library.entries} disabled={lib.busy} act={lib.libraryAct} /> : <p className="text-sm text-cybermuted">The finding library couldn&apos;t be loaded. Reload to try again.</p>}
      {adding && (
        <div className="space-y-3 rounded-md border border-cyberborder p-3">
          <HostSelect id="new-finding-host" hosts={hosts} value={adding.host} disabled={disabled} onChange={(host) => setAdding({ ...adding, host })} />
          <LibraryPicker id="new-finding" library={lib.library} disabled={disabled} onPick={(w) => setAdding({ ...adding, ...w })} />
          <FindingFields id="new-finding" value={adding} onChange={setAdding} disabled={disabled} />
          <div className="flex gap-2">
            <Button disabled={disabled || !adding.host || !valid(adding)} onClick={async () => (await act("add_finding", { finding: { host: adding.host, ...bodyOf(adding) } }, "Draft finding added.")) && setAdding(null)}>
              Add as draft
            </Button>
            <Button variant="ghost" onClick={() => setAdding(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {findings.length === 0 && <p className="text-sm text-cybermuted">No findings yet.</p>}
      {findings.map((f) => (
        <FindingRow key={`${f.id}-${f.updated_at}`} finding={f} hosts={hosts} disabled={disabled} valid={valid} act={act} {...lib} />
      ))}
    </Panel>
  );
}

function FindingRow({ finding: f, hosts, disabled, valid, act, engagementId, library, busy, libraryAct, token, screenshotAct, tester }: { finding: Finding; hosts: string[]; disabled: boolean; valid: (d: FindingDraft) => boolean; act: Act } & LibraryProps) {
  const [draft, setDraft] = useState(() => draftOf(f));
  const [reason, setReason] = useState("");
  const fixed = f.status === "withdrawn";
  const ruledOut = f.status === "ruled_out";
  const locked = ruledOut || (tester && f.status !== "draft");
  const tool = toolOf(f.check_id);
  const { host: _host, evidence: _evidence, cves: _cves, ...wording } = draft;
  const changed = JSON.stringify(draft) !== JSON.stringify(draftOf(f));
  const edit = (extra: Record<string, unknown>, done: string) => void act("edit_finding", { findingId: f.id, ...(changed ? { changes: bodyOf(draft) } : {}), ...extra }, done);
  return (
    <details className="rounded-md border border-cyberborder p-3">
      <summary className="cursor-pointer text-sm">
        <span className="font-medium">
          [{f.severity}] {f.title}
        </span>{" "}
        <span className="text-cybermuted">
          · {f.host} · {f.status === "confirmed" ? "Confirmed, customer can see it" : f.status === "withdrawn" ? "Withdrawn" : ruledOut ? "Ruled out" : f.rule_out ? "Draft, ruling out not settled" : "Draft"}
          {f.source === "manual" ? " · found by hand" : tool ? ` · from ${tool}` : ""}
        </span>
      </summary>
      <div className="mt-3 space-y-3">
        {fixed ? <p className="text-sm">{f.withdrawn_reason ? `Withdrawn: ${f.withdrawn_reason}` : "Withdrawn."}</p> : (
          <>
            {f.status === "draft" && <LibraryPicker id={f.id} library={library} disabled={disabled} onPick={(w) => setDraft({ ...draft, ...w })} />}
            <FindingFields id={f.id} value={draft} onChange={setDraft} disabled={disabled || locked} />
          </>
        )}
        <EvidenceFingerprint sha256={f.evidence_sha256} shownSha256={f.evidence_shown_sha256} changedAt={f.evidence_changed_at} />
        <FindingScreenshots findingId={f.id} status={f.status} engagementId={engagementId} shots={f.screenshots} token={token} disabled={disabled || busy} readOnly={locked} act={screenshotAct} />
        <div className="flex flex-wrap items-end gap-2">
          {!fixed && !locked && (
            <Button variant="secondary" disabled={disabled || !changed || !valid(draft)} onClick={() => edit({}, "Finding saved.")}>
              Save
            </Button>
          )}
          {!tester && !ruledOut && f.status !== "confirmed" && (
            <Button disabled={disabled || !valid(draft)} onClick={() => edit({ status: "confirmed", seen: f.updated_at }, "Confirmed. The customer can see it now.")}>
              {fixed ? "Confirm it again" : "Confirm and show the customer"}
            </Button>
          )}
          {!tester && f.status === "confirmed" && (
            <>
              <div className="w-full max-w-sm space-y-1">
                <Label htmlFor={`withdraw-${f.id}`}>Reason to withdraw (the customer sees this)</Label>
                <Input id={`withdraw-${f.id}`} value={reason} maxLength={500} disabled={disabled} onChange={(e) => setReason(e.target.value)} />
              </div>
              <Button variant="ghost" disabled={disabled || !reason.trim()} onClick={() => void act("edit_finding", { findingId: f.id, status: "withdrawn", withdrawnReason: reason.trim() }, "Finding withdrawn. The customer sees the reason.")}>
                Withdraw
              </Button>
            </>
          )}
          {(f.status === "draft" || ruledOut) && <RuleOutFinding findingId={f.id} seen={f.updated_at} answer={f.rule_out ?? null} twoPeople={Boolean(f.two_people)} tester={tester} disabled={disabled} unsaved={changed} act={act} />}
          {!fixed && !ruledOut && !tester && <SaveToLibrary id={f.id} engagementId={engagementId} wording={wording} hosts={hosts} disabled={busy} act={libraryAct} />}
        </div>
      </div>
    </details>
  );
}

function ActivityPanel({ activity, defence, hosts, disabled, act, tester }: { tester: boolean; activity: LogEntry[]; defence: DefenceSummary; hosts: string[]; disabled: boolean; act: Act }) {
  const [adding, setAdding] = useState<{ host: string; description: string; area: string; sourceIp: string; startedAt: string; endedAt: string } | null>(null);
  const unshared = activity.filter((a) => !a.shared_at);
  const startedAt = adding ? fromLocalInput(adding.startedAt) : null;
  return (
    <Panel
      id={REPORT_ANCHORS.log}
      title="Test log and defence check"
      hint={tester ? "What you ran, when, and against which system. An admin decides when to share it with the customer." : "What was run and when. Once shared, the customer looks for each entry in their own logs and says whether anything noticed. Share it after testing if the point is to see whether they notice unprompted. Sharing can't be undone."}
    >
      <p className="text-sm">
        {defence.shared} shared, {defence.answered} answered{defence.noticedPercent === null ? "." : `, ${defence.noticedPercent}% noticed.`}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={disabled} onClick={() => void act("import_activity", {}, (r) => `${r.added} scan${r.added === 1 ? "" : "s"} added to the log.${roomNote(r.leftOut)}`)}>
          Bring in scans
        </Button>
        {!adding && (
          <Button variant="secondary" disabled={disabled} onClick={() => setAdding({ host: "", description: "", area: "", sourceIp: "", startedAt: "", endedAt: "" })}>
            Add work done by hand
          </Button>
        )}
        {!tester && unshared.length > 0 && (
          <Button disabled={disabled} onClick={() => void act("share_activity", { activityIds: unshared.map((a) => a.id) }, (r) => `${r.shared} shared with the customer.`)}>
            Share {unshared.length} with the customer
          </Button>
        )}
      </div>
      {adding && (
        <div className="space-y-3 rounded-md border border-cyberborder p-3">
          <div className="space-y-1">
            <Label htmlFor="log-description">What was done, in plain words</Label>
            <Input id="log-description" value={adding.description} maxLength={300} onChange={(e) => setAdding({ ...adding, description: e.target.value })} placeholder="Repeated failed sign-ins to a test account" />
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <HostSelect id="log-host" hosts={hosts} value={adding.host} disabled={disabled} onChange={(host) => setAdding({ ...adding, host })} />
            <AreaSelect id="log-area" value={adding.area} disabled={disabled} onChange={(area) => setAdding({ ...adding, area })} />
            <div className="space-y-1">
              <Label htmlFor="log-start">Started</Label>
              <Input id="log-start" type="datetime-local" className="w-56" value={adding.startedAt} onChange={(e) => setAdding({ ...adding, startedAt: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="log-end">Ended (optional)</Label>
              <Input id="log-end" type="datetime-local" className="w-56" value={adding.endedAt} onChange={(e) => setAdding({ ...adding, endedAt: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="log-ip">From IP address (optional)</Label>
              <Input id="log-ip" className="w-48 font-mono text-xs" value={adding.sourceIp} onChange={(e) => setAdding({ ...adding, sourceIp: e.target.value })} />
            </div>
          </div>
          <div className="flex gap-2">
            <Button
              disabled={disabled || !adding.host || !adding.description.trim() || !startedAt}
              onClick={async () =>
                (await act(
                  "add_activity",
                  { entry: { host: adding.host, description: adding.description.trim(), area: adding.area || null, sourceIp: adding.sourceIp.trim() || null, startedAt, endedAt: fromLocalInput(adding.endedAt) } },
                  "Added to the log.",
                )) && setAdding(null)
              }
            >
              Add to the log
            </Button>
            <Button variant="ghost" onClick={() => setAdding(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {activity.length === 0 && <p className="text-sm text-cybermuted">Nothing in the log yet.</p>}
      <ul className="space-y-1 text-sm">
        {activity.map((a) => (
          <li key={a.id} className="flex flex-wrap items-center gap-x-3">
            <span>{formatWhen(a.started_at)}</span>
            <span className="font-mono text-xs">{a.host}</span>
            <span>
              {a.description}
              {areaName(a.area) ? ` (${areaName(a.area)})` : ""}
            </span>
            <span className="text-cybermuted">{a.response ? RESPONSE_LABEL[a.response] : a.shared_at ? "Shared, not answered" : "Not shared"}</span>
            {!a.shared_at && (!tester || a.mine) && (
              <Button variant="ghost" size="sm" disabled={disabled} aria-label={`Delete ${a.description}, ${a.host}`} onClick={() => void act("delete_activity", { activityId: a.id }, "Entry deleted.")}>
                Delete
              </Button>
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}
