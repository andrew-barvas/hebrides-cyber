"use client";

// Admin: write Lookout reports (migration 075, src/lib/lookoutReports.ts).
// Pick a customer, create a draft (pre-filled from their ranking and the
// period's changes, with open major threats to choose from), edit the summary
// and each item's note, impact and order, then publish. The customer reads it at /dashboard/lookout/<id>.
import { useCallback, useEffect, useState } from "react";
import type { LookoutContact } from "@/lib/lookoutContacts";
import { noticeMessage, type ReportNotice } from "@/lib/lookoutReportNoticeText";
import type { DraftThreats } from "@/lib/lookoutReports";
import { isThreatItem } from "@/lib/lookoutThreatItems";
import { SIGN_OFF_BLOCKED, SIGN_OFF_NOT_REQUIRED, type SignOffState } from "@/lib/reportSignOff";
import { apiFetch } from "../_shared";
import { LookoutContactsList } from "./LookoutContactsList";
import { LookoutReportsDue } from "./LookoutReportsDue";

type ReportRow = { id: string; customer: string; customer_email?: string | null; period_start: string; period_end: string; status: string; published_at: string | null; acknowledged_at: string | null };
type Item = { id: string; host: string; check_id: string; severity: string; title: string; included: boolean; priority: number; analyst_note: string; business_impact: string; fix_owner: string };
type Detail = { report: ReportRow & { summary: string; updated_at?: string }; items: Item[]; sign_off?: SignOffState; contacts?: LookoutContact[] | null };

const FIX_OWNERS: Array<[string, string]> = [
  ["customer", "Customer"],
  ["it_supplier", "IT supplier"],
  ["hosting_provider", "Hosting provider"],
  ["unknown", "Unknown"],
];

function threatMessage(t: DraftThreats | undefined): string | null {
  if (!t) return null;
  if (!t.ok) return "We couldn't read Threat Watch, so this draft offers no major threats. Make a new draft later, or check Threat Watch yourself.";
  return t.open > t.offered ? `${t.open} Threat Watch flags are still open. This draft offers the ${t.offered} most urgent.` : null;
}

export default function LookoutReportsTab({ token }: { token: string }) {
  const [customer, setCustomer] = useState("");
  const [periodDays, setPeriodDays] = useState<7 | 30 | 90>(30);
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [detail, setDetail] = useState<Detail | null>(null);
  // Changed since it was opened. Only matters when a second person has to publish.
  const [dirty, setDirty] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadList = useCallback(() => {
    const q = customer.trim() ? `?customer=${encodeURIComponent(customer.trim())}` : "";
    apiFetch<{ reports: ReportRow[] }>(`/api/admin/lookout/reports${q}`, token)
      .then((r) => setReports(r.reports))
      .catch((e) => setMessage((e as Error).message));
  }, [customer, token]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  async function open(id: string) {
    setMessage(null);
    setDetail(await apiFetch<Detail>(`/api/admin/lookout/reports/${id}`, token));
    setDirty(false);
  }

  async function create() {
    setBusy(true);
    setMessage(null);
    try {
      const r = await apiFetch<{ report: ReportRow; threats?: DraftThreats }>("/api/admin/lookout/reports", token, { method: "POST", body: JSON.stringify({ customer: customer.trim(), period_days: periodDays }) });
      loadList();
      await open(r.report.id);
      setMessage(threatMessage(r.threats));
    } catch (e) {
      setMessage((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function save(status?: "published" | "draft") {
    if (!detail) return;
    setBusy(true);
    setMessage(null);
    try {
      const saved = await apiFetch<{ notice?: ReportNotice }>(`/api/admin/lookout/reports/${detail.report.id}`, token, {
        method: "PATCH",
        // A second person publishes exactly what they read, so nothing else goes with it.
        body: JSON.stringify(
          status && detail.sign_off?.required
            ? { status, seen_updated_at: detail.report.updated_at }
            : {
                summary: detail.report.summary,
                items: detail.items.map(({ id, included, priority, analyst_note, business_impact, fix_owner }) => ({ id, included, priority, analyst_note, business_impact, fix_owner })),
                ...(status ? { status } : {}),
              }
        ),
      });
      // Reopen first: open() clears the message, which wiped this
      // confirmation the moment it appeared (found by the admin e2e spec).
      await open(detail.report.id);
      setMessage(status === "published" ? `Published. The customer can now read it. ${noticeMessage(saved?.notice)}`.trim() : status === "draft" ? "Moved back to draft." : "Saved.");
      loadList();
    } catch (e) {
      setMessage((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  // The PDF exactly as the customer gets it (drafts marked DRAFT), with the estate gallery.
  async function previewPdf() {
    if (!detail) return;
    setBusy(true);
    setMessage(null);
    try {
      const res = await fetch(`/api/admin/lookout/report-pdf?id=${encodeURIComponent(detail.report.id)}`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error ?? `PDF failed (${res.status})`);
      const url = URL.createObjectURL(await res.blob());
      window.open(url, "_blank", "noopener");
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch (e) {
      setMessage((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const setItem = (id: string, patch: Partial<Item>) => {
    setDirty(true);
    setDetail((d) => (d ? { ...d, items: d.items.map((i) => (i.id === id ? { ...i, ...patch } : i)) } : d));
  };
  const needsSecond = detail?.sign_off?.required === true;
  const blocked = detail?.sign_off?.blocked ?? null;
  // With a second person required, a published report is corrected by taking it back to draft first.
  const locked = detail?.report.status === "acknowledged" || (needsSecond && detail?.report.status === "published");
  const frozen = detail?.report.status === "acknowledged";

  const findings = detail?.items.filter((i) => !isThreatItem(i.check_id)) ?? [];
  const threats = detail?.items.filter((i) => isThreatItem(i.check_id)) ?? [];

  const itemRow = (i: Item) => (
    <li key={i.id} className="rounded-md border border-cyberborder p-3 text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <input type="number" min={1} value={i.priority} disabled={locked} onChange={(e) => setItem(i.id, { priority: Number(e.target.value) || 1 })} className="w-16 rounded-md border border-cyberborder bg-cyberbg px-1 text-cybertext" aria-label={`Priority for ${i.title}`} />
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={i.included} disabled={locked} onChange={(e) => setItem(i.id, { included: e.target.checked })} /> include
        </label>
        <span className="font-mono text-[11px] uppercase">{i.severity}</span>
        <span className="font-semibold">{i.title}</span>
        <span className="break-all text-xs text-cybermuted">{i.host}</span>
      </div>
      <textarea value={i.analyst_note} disabled={locked} onChange={(e) => setItem(i.id, { analyst_note: e.target.value })} rows={2} placeholder="What this means for them and what to do" className="mt-2 w-full rounded-md border border-cyberborder bg-cyberbg p-2 text-cybertext" />
      <div className="mt-2 flex flex-wrap gap-3">
        <input value={i.business_impact} disabled={locked} onChange={(e) => setItem(i.id, { business_impact: e.target.value })} placeholder="Business impact, in one line" className="flex-1 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext" />
        <select value={i.fix_owner} disabled={locked} onChange={(e) => setItem(i.id, { fix_owner: e.target.value })} className="rounded-md border border-cyberborder bg-cyberbg px-2 text-cybertext" aria-label={`Who fixes ${i.title}`}>
          {FIX_OWNERS.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
      </div>
    </li>
  );

  return (
    <div className="space-y-6">
      <LookoutReportsDue token={token} reloadKey={detail?.report.id + ":" + detail?.report.status} onPick={setCustomer} />
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-sm">
          <span className="block text-cybermuted">Customer email or user id</span>
          <input value={customer} onChange={(e) => setCustomer(e.target.value)} className="mt-1 w-80 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 font-mono text-xs text-cybertext" placeholder="email or user id (blank lists every report)" />
        </label>
        <label className="text-sm">
          <span className="block text-cybermuted">Period</span>
          <select value={periodDays} onChange={(e) => setPeriodDays(Number(e.target.value) as 7 | 30 | 90)} className="mt-1 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext">
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
          </select>
        </label>
        <button type="button" onClick={create} disabled={busy || !/^([0-9a-f-]{36}|[^\s@]+@[^\s@]+\.[^\s@]+)$/i.test(customer.trim())} className="rounded-md bg-neon px-3 py-1.5 text-sm font-semibold text-cyberbg disabled:opacity-50">
          New draft report
        </button>
      </div>
      {message && (
        <p role="status" className="text-sm text-cybertext">
          {message}
        </p>
      )}

      <table className="w-full text-left text-sm">
        <thead className="text-cybermuted">
          <tr>
            <th className="py-1">Period</th>
            <th>Customer</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {reports.map((r) => (
            <tr key={r.id} className="border-t border-cyberborder">
              <td className="py-1">
                {r.period_start} to {r.period_end}
              </td>
              <td className="font-mono text-xs" title={r.customer}>{r.customer_email ?? r.customer}</td>
              <td>{r.status}</td>
              <td>
                <button type="button" onClick={() => open(r.id)} className="text-neon hover:underline">
                  Open
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {detail && (
        <section className="space-y-4 rounded-lg border border-cyberborder p-4">
          <h3 className="font-semibold">
            Report {detail.report.period_start} to {detail.report.period_end} · {detail.report.status}
          </h3>
          {frozen && <p className="text-sm text-warning">The customer has acknowledged this report, so it can no longer be changed.</p>}
          {detail.contacts !== undefined && <LookoutContactsList contacts={detail.contacts} />}
          <label className="block text-sm">
            <span className="text-cybermuted">Summary for the customer</span>
            <textarea value={detail.report.summary} disabled={locked} onChange={(e) => {
                setDirty(true);
                setDetail({ ...detail, report: { ...detail.report, summary: e.target.value } });
              }} rows={5} className="mt-1 w-full rounded-md border border-cyberborder bg-cyberbg p-2 text-cybertext" />
          </label>
          <ol className="space-y-3">
            {findings.map(itemRow)}
          </ol>
          {threats.length > 0 && (
            <section aria-labelledby="threat-items-heading" className="space-y-3">
              <h4 id="threat-items-heading" className="font-semibold">
                Major threats still open
              </h4>
              <p className="text-sm text-cybermuted">
                From Threat Watch, when this draft was made. They stay out of &quot;What to fix, in order&quot; unless you tick them. The report lists every major threat in the period in its own section either way.
              </p>
              <ol className="space-y-3">{threats.map(itemRow)}</ol>
            </section>
          )}
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={previewPdf} disabled={busy} className="rounded-md border border-cyberborder px-3 py-1.5 text-sm">
              Preview PDF (saved version)
            </button>
          </div>
          {needsSecond && detail.report.status === "draft" && (dirty || blocked) && (
            <p className="text-sm text-warning">{dirty ? "Save your changes. Someone else then has to read the report and publish it." : SIGN_OFF_BLOCKED[blocked!]}</p>
          )}
          {detail.sign_off?.required === false && detail.report.status === "draft" && <p className="text-sm text-cybermuted">{SIGN_OFF_NOT_REQUIRED}</p>}
          {!frozen && (
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => save()} disabled={busy || locked} className="rounded-md border border-cyberborder px-3 py-1.5 text-sm">
                Save
              </button>
              {detail.report.status === "draft" ? (
                <button type="button" onClick={() => save("published")} disabled={busy || blocked !== null || (needsSecond && dirty)} className="rounded-md bg-neon px-3 py-1.5 text-sm font-semibold text-cyberbg disabled:opacity-50">
                  {needsSecond ? "Publish" : "Save and publish"}
                </button>
              ) : (
                <button type="button" onClick={() => save("draft")} disabled={busy} className="rounded-md border border-warning px-3 py-1.5 text-sm text-warning">
                  Unpublish to correct
                </button>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
