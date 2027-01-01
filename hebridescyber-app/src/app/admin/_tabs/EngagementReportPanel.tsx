"use client";

// The Report panel in the admin Engagements tab: draft the engagement report from
// the window's findings, set each finding's outcome, evidence, impact, fix and
// retest status, write the executive summary, preview the PDF and publish
// (/api/admin/engagement-reports*, migration 106). The customer sees the report
// only once it is published.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { BAND_LABEL, ENGAGEMENT_OUTCOMES, OUTCOME_LABEL, REPORT_ANCHORS, RETEST_LABEL, RETEST_STATUSES, canDraftReport } from "@/lib/engagementReportRules";
import { SIGN_OFF_BLOCKED, SIGN_OFF_NOT_REQUIRED, type SignOffState } from "@/lib/reportSignOff";
import type { Problem, ReportCheck } from "@/lib/engagementReportCheck";
import type { EngagementState } from "@/lib/exploitability/types";
import { scannerResultsText, type ScannerResults } from "@/lib/ruleOut";
import { cn } from "@/lib/utils";
import { ApiError, apiFetch } from "../_shared";

const SELECT = "h-10 rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";

type Report = { id: string; status: "draft" | "published" | "acknowledged"; summary: string; updated_at?: string; published_at: string | null; acknowledged_at: string | null };
type Item = {
  id: string;
  host: string;
  severity: string;
  title: string;
  included: boolean;
  priority: number;
  outcome: string;
  exploitability_band: string | null;
  evidence: string;
  business_impact: string;
  remediation: string;
  analyst_note: string;
  retest_status: string;
  found_at: string | null;
};
type Edit = Partial<Pick<Item, "included" | "priority" | "outcome" | "evidence" | "business_impact" | "remediation" | "analyst_note" | "retest_status">>;
/** What a reviewer would send back. An error means it couldn't be read, which is never "nothing to fix". */
type Check = ReportCheck | { error: string } | null;
type Data = { report: Report | null; items: Item[]; sign_off?: SignOffState; check?: Check; scanner_results?: ScannerResults | null };
type Notice = { variant: "success" | "danger" | "info"; text: string } | null;

const TEXT_FIELDS: Array<[keyof Edit & ("evidence" | "business_impact" | "remediation" | "analyst_note"), string, number]> = [
  ["evidence", "Evidence", 4000],
  ["business_impact", "Why it matters", 2000],
  ["remediation", "How to fix it", 6000],
  ["analyst_note", "Engineer's note", 5000],
];

export default function EngagementReportPanel({ engagementId, state, token }: { engagementId: string; state: EngagementState; token: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [summary, setSummary] = useState("");
  const [edits, setEdits] = useState<Record<string, Edit>>({});
  const [notice, setNotice] = useState<Notice>(null);
  const [busy, setBusy] = useState(false);
  const [confirmingRebuild, setConfirmingRebuild] = useState(false);

  const load = useCallback(async () => {
    try {
      const got = await apiFetch<Data>(`/api/admin/engagement-reports?engagementId=${engagementId}`, token);
      setData(got);
      setSummary(got.report?.summary ?? "");
      setEdits({});
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load the report: ${(e as Error).message}` });
    }
  }, [engagementId, token]);

  useEffect(() => {
    void load();
  }, [load]);

  /** Only the check, so nothing typed is lost: what it reads can change in the panels above. */
  const recheck = useCallback(async () => {
    let check: Check;
    let scanner_results: ScannerResults | null = null;
    try {
      const read = await apiFetch<Data>(`/api/admin/engagement-reports?engagementId=${engagementId}`, token);
      check = read.check ?? null;
      scanner_results = read.scanner_results ?? null;
    } catch (e) {
      check = { error: (e as Error).message };
    }
    setData((d) => (d ? { ...d, check, scanner_results } : d));
  }, [engagementId, token]);

  async function run(path: string, init: RequestInit, done: string) {
    setBusy(true);
    setNotice(null);
    try {
      await apiFetch(path, token, init);
      setNotice({ variant: "success", text: done });
      setConfirmingRebuild(false);
      await load();
    } catch (e) {
      setNotice({ variant: "danger", text: e instanceof ApiError ? e.message : `Request failed: ${(e as Error).message}` });
      await recheck();
    } finally {
      setBusy(false);
    }
  }

  // A download, not a new tab: the render can take long enough that a browser
  // no longer counts window.open as the click's and blocks it as a pop-up.
  async function preview(reportId: string, board = false) {
    setNotice(null);
    const res = await fetch(`/api/admin/engagement-report-pdf?id=${reportId}${board ? "&version=board" : ""}`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) return setNotice({ variant: "danger", text: "The PDF preview failed. Try again." });
    const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "engagement-report.pdf";
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  if (!data) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  const { report, items } = data;
  const blocked = data.sign_off?.blocked ?? null;
  const draftable = canDraftReport(state);
  const check = data.check ?? null;
  const passes = check !== null && "must_fix" in check && check.must_fix.length === 0;

  if (!report) {
    return (
      <PanelSection>
        {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
        <p className="text-sm text-cybermuted">
          {draftable
            ? "No report yet. Drafting starts with the findings you confirmed, then adds the rest from completed scans of the in-scope systems inside the testing window."
            : "A report can be drafted once the testing window is open."}
        </p>
        <Button disabled={!draftable || busy} onClick={() => run("/api/admin/engagement-reports", { method: "POST", body: JSON.stringify({ engagementId }) }, "Draft created.")}>
          Draft report
        </Button>
      </PanelSection>
    );
  }

  const frozen = report.status === "acknowledged";
  const changedItems = Object.entries(edits).map(([id, edit]) => ({ id, ...edit }));
  const summaryChanged = summary !== report.summary;
  const unsaved = summaryChanged || changedItems.length > 0;
  const edit = (id: string, change: Edit) => setEdits((all) => ({ ...all, [id]: { ...all[id], ...change } }));
  const value = <K extends keyof Edit>(item: Item, key: K) => (edits[item.id]?.[key] ?? item[key]) as Item[K];

  function save() {
    const body: Record<string, unknown> = {};
    if (summaryChanged) body.summary = summary;
    if (changedItems.length > 0) body.items = changedItems;
    return run(`/api/admin/engagement-reports/${report!.id}`, { method: "PATCH", body: JSON.stringify(body) }, "Saved.");
  }

  return (
    <PanelSection unsaved={unsaved}>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <p className="text-sm text-cybermuted">
        {report.status === "draft" && "Draft: the customer can't see it yet."}
        {report.status === "published" && "Published: the customer can read and download it."}
        {report.status === "acknowledged" && `The customer confirmed they've read it${report.acknowledged_at ? ` on ${report.acknowledged_at.slice(0, 10)}` : ""}. It can no longer change.`}
      </p>

      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={busy} onClick={() => void preview(report.id)}>
          Preview PDF
        </Button>
        <Button variant="secondary" disabled={busy} onClick={() => void preview(report.id, true)}>
          Preview board summary
        </Button>
        {report.status === "draft" && (
          <Button disabled={busy || unsaved || blocked !== null || !passes} onClick={() => run(`/api/admin/engagement-reports/${report.id}`, { method: "PATCH", body: JSON.stringify({ status: "published", seen_updated_at: report.updated_at }) }, "Published to the customer.")}>
            Publish
          </Button>
        )}
        {report.status === "published" && (
          <Button variant="secondary" disabled={busy} onClick={() => run(`/api/admin/engagement-reports/${report.id}`, { method: "PATCH", body: JSON.stringify({ status: "draft" }) }, "Back to draft. The customer can't see it until you publish again.")}>
            Back to draft
          </Button>
        )}
        {report.status === "draft" && (
          <Button variant="secondary" disabled={busy} onClick={() => setConfirmingRebuild(true)}>
            Rebuild draft
          </Button>
        )}
      </div>
      {unsaved && report.status === "draft" && <p className="text-xs text-warning">Save your changes before publishing.</p>}
      {!unsaved && blocked && report.status === "draft" && <p className="text-xs text-warning">{SIGN_OFF_BLOCKED[blocked]}</p>}
      {data.sign_off?.required === false && report.status === "draft" && <p className="text-xs text-cybermuted">{SIGN_OFF_NOT_REQUIRED}</p>}

      {report.status === "draft" && scannerResultsText(data.scanner_results).length > 0 && (
        <div className="text-sm">
          <p className="text-cybermuted">If you publish now, the report will say:</p>
          <p>{scannerResultsText(data.scanner_results).join(" ")}</p>
        </div>
      )}

      {!frozen && <CheckResult check={check} published={report.status === "published"} unsaved={unsaved} busy={busy} onAgain={recheck} />}

      {confirmingRebuild && (
        <Alert variant="info">
          <p>Rebuilding replaces every item with your confirmed findings and the current scan findings from the testing window. Your edits to the items are lost; the summary is replaced with a fresh starting sentence.</p>
          <div className="mt-2 flex gap-2">
            <Button disabled={busy} onClick={() => run("/api/admin/engagement-reports", { method: "POST", body: JSON.stringify({ engagementId, replace: true }) }, "Draft rebuilt.")}>
              Yes, rebuild
            </Button>
            <Button variant="secondary" onClick={() => setConfirmingRebuild(false)}>
              Cancel
            </Button>
          </div>
        </Alert>
      )}

      <div className="space-y-1">
        <Label htmlFor={`report-summary-${report.id}`}>Executive summary</Label>
        <Textarea id={`report-summary-${report.id}`} rows={6} maxLength={20000} value={summary} disabled={frozen} onChange={(e) => setSummary(e.target.value)} />
      </div>

      <div className="space-y-2">
        <p className="text-sm font-medium">
          Findings ({items.filter((i) => value(i, "included")).length} of {items.length} included)
        </p>
        {items.length === 0 && <p className="text-sm text-cybermuted">No findings were recorded on the in-scope systems during the window.</p>}
        {items.map((item) => (
          <details key={item.id} className="rounded-md border border-cyberborder p-3">
            <summary className="cursor-pointer text-sm">
              <span className="font-medium">
                {item.priority}. [{item.severity}] {item.title}
              </span>{" "}
              <span className="text-cybermuted">
                · {item.host} · {OUTCOME_LABEL[value(item, "outcome")] ?? value(item, "outcome")}
                {value(item, "included") ? "" : " · left out"}
              </span>
            </summary>
            <div className="mt-3 space-y-3">
              <p className="text-xs text-cybermuted">
                {item.found_at ? `Found in the scan of ${item.found_at.slice(0, 10)}` : "Source scan unknown"}
                {item.exploitability_band ? ` · ${BAND_LABEL[item.exploitability_band] ?? item.exploitability_band}` : ""}
              </p>
              <label className="flex items-center gap-2 text-sm">
                <input id={`included-${item.id}`} type="checkbox" checked={value(item, "included")} disabled={frozen} onChange={(e) => edit(item.id, { included: e.target.checked })} />
                Include in the report
              </label>
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <Label htmlFor={`priority-${item.id}`}>Priority</Label>
                  <Input
                    id={`priority-${item.id}`}
                    type="number"
                    min={1}
                    max={1000}
                    value={value(item, "priority")}
                    disabled={frozen}
                    onChange={(e) => {
                      const n = Number.parseInt(e.target.value, 10);
                      if (Number.isInteger(n) && n >= 1 && n <= 1000) edit(item.id, { priority: n });
                    }}
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor={`outcome-${item.id}`}>Outcome</Label>
                  <select id={`outcome-${item.id}`} className={cn(SELECT, "block w-full")} value={value(item, "outcome")} disabled={frozen} onChange={(e) => edit(item.id, { outcome: e.target.value })}>
                    {ENGAGEMENT_OUTCOMES.map((o) => (
                      <option key={o} value={o}>
                        {OUTCOME_LABEL[o]}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor={`retest-${item.id}`}>Retest</Label>
                  <select id={`retest-${item.id}`} className={cn(SELECT, "block w-full")} value={value(item, "retest_status")} disabled={frozen} onChange={(e) => edit(item.id, { retest_status: e.target.value })}>
                    {RETEST_STATUSES.map((r) => (
                      <option key={r} value={r}>
                        {RETEST_LABEL[r]}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              {TEXT_FIELDS.map(([key, label, max]) => (
                <div key={key} className="space-y-1">
                  <Label htmlFor={`${key}-${item.id}`}>{label}</Label>
                  <Textarea id={`${key}-${item.id}`} rows={3} maxLength={max} value={value(item, key)} disabled={frozen} onChange={(e) => edit(item.id, { [key]: e.target.value })} />
                </div>
              ))}
            </div>
          </details>
        ))}
      </div>

      {!frozen && (
        <Button disabled={busy || !unsaved} onClick={() => void save()}>
          Save
        </Button>
      )}
    </PanelSection>
  );
}

/** Opens whatever the element is folded inside, then moves to it. */
function goTo(id: string) {
  const el = document.getElementById(id);
  if (!el) return;
  for (let box = el.closest("details"); box; box = box.parentElement?.closest("details") ?? null) box.open = true;
  el.scrollIntoView?.({ block: "center" });
  el.focus({ preventScroll: true });
}

const SHOWN = 20;

function Problems({ problems }: { problems: Problem[] }) {
  return (
    <ul className="list-disc space-y-1 pl-5">
      {problems.slice(0, SHOWN).map((p) => (
        <li key={p.key} className="break-words">
          <a
            href={`#${p.to}`}
            className="underline underline-offset-2 hover:text-neon"
            onClick={(e) => {
              e.preventDefault();
              goTo(p.to);
            }}
          >
            {p.text}
          </a>
        </li>
      ))}
      {problems.length > SHOWN && <li>And {problems.length - SHOWN} more.</li>}
    </ul>
  );
}

function CheckResult({ check, published, unsaved, busy, onAgain }: { check: Check; published: boolean; unsaved: boolean; busy: boolean; onAgain: () => Promise<void> }) {
  const again = (
    <Button variant="secondary" size="sm" disabled={busy} onClick={() => void onAgain()}>
      Check again
    </Button>
  );
  if (!check || "error" in check) {
    return (
      <Alert variant="danger">
        <p>The report couldn&apos;t be checked, so it can&apos;t be published{check ? ` (${check.error})` : ""}.</p>
        <div className="mt-2">{again}</div>
      </Alert>
    );
  }
  if (published) {
    return check.must_fix.length === 0 ? null : (
      <Alert variant="warning" title="If you take it back to draft, these must be fixed before the customer can have it again">
        <Problems problems={check.must_fix} />
      </Alert>
    );
  }
  return (
    <div className="space-y-3">
      {check.must_fix.length > 0 && (
        <Alert variant="danger" role="status" title={`Must fix before publishing (${check.must_fix.length})`}>
          <Problems problems={check.must_fix} />
        </Alert>
      )}
      {check.worth_a_look.length > 0 && (
        <Alert variant="warning" title={`Worth a look (${check.worth_a_look.length})`}>
          <p className="mb-1 text-cybermuted">These don&apos;t stop you publishing.</p>
          <Problems problems={check.worth_a_look} />
        </Alert>
      )}
      <div className="flex flex-wrap items-center gap-2 text-sm text-cybermuted">
        {check.must_fix.length + check.worth_a_look.length === 0 && <span>Nothing to fix.</span>}
        {unsaved && <span>This is the report as last saved.</span>}
        {again}
      </div>
    </div>
  );
}

function PanelSection({ unsaved = false, children }: { unsaved?: boolean; children: React.ReactNode }) {
  return (
    <section id={REPORT_ANCHORS.report} tabIndex={-1} className="space-y-3 border-t border-cyberborder pt-4">
      <div className="flex items-baseline gap-3">
        <CardTitle as="h3">Report</CardTitle>
        {unsaved && <span className="text-xs text-warning">Unsaved changes</span>}
      </div>
      {children}
    </section>
  );
}
