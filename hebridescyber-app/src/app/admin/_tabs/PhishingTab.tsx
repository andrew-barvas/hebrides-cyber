"use client";

// Admin: phishing awareness, phase 1 (docs/PHISHING-AWARENESS-DESIGN.md).
// Our engineer writes and reviews templates (ours, or a customer's own),
// records the customer's written authorisation, builds a campaign, previews
// it and sends a test to themselves, and reads the results. Live sending is
// off until PHISHING_ENABLED and a simulation domain are set (OT-59, OT-60),
// so a campaign can be built but not scheduled.
import { useCallback, useEffect, useRef, useState } from "react";
import { apiFetch, AdminInput, AdminSelect, AdminTextarea } from "../_shared";
import { CampaignResultsView } from "@/components/phishing/CampaignResultsView";
import { EMPTY_FIELDS, fieldsFromTemplate, TemplateEditor, type EditorFields } from "@/components/phishing/TemplateEditor";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { AuthorizationRow, CampaignResults, CampaignRow } from "@/lib/phishing/campaignStore";
import type { Starter } from "@/lib/phishing/starters";
import type { TemplateRow } from "@/lib/phishing/templateStore";

type Overview = {
  config: { enabled: boolean; liveSending: boolean; simulationDomains: string[]; linkSigning: boolean };
  starters: Starter[];
  library: TemplateRow[];
  customer: { id: string; email: string | null } | null;
  templates: TemplateRow[];
  authorizations: AuthorizationRow[];
  campaigns: CampaignRow[];
};

const fromStarter = (s: Starter): EditorFields => ({ name: s.name, subject: s.subject, senderName: s.sender_name, senderLocalPart: s.sender_local_part, bodyHtml: s.body_html, lessonClues: s.lesson_clues, difficulty: s.difficulty, landing: "lesson" });
const dateInput = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
const DONE: Record<string, string> = { schedule: "scheduled", pause: "paused", resume: "resumed", cancel: "cancelled" };
const current = (a: AuthorizationRow) => !a.revoked_at && new Date(a.expires_at) > new Date();

export default function PhishingTab({ token }: { token: string }) {
  const [customer, setCustomer] = useState("");
  const [data, setData] = useState<Overview | null>(null);
  const [message, setMessage] = useState<{ kind: "info" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{ template: TemplateRow | null; owner: "library" | "customer"; fields: EditorFields; previewHtml: string | null; key: number } | null>(null);
  const editorKey = useRef(0);
  const [results, setResults] = useState<{ campaign: CampaignRow; results: CampaignResults } | null>(null);

  const load = useCallback(async (who: string) => {
    try {
      setData(await apiFetch<Overview>(`/api/admin/phishing${who ? `?customer=${encodeURIComponent(who)}` : ""}`, token));
    } catch (e) {
      setMessage({ kind: "danger", text: (e as Error).message });
    }
  }, [token]);

  useEffect(() => {
    void load("");
  }, [load]);

  async function run<T>(fn: () => Promise<T>, ok?: (r: T) => string | null, keepMessage = false) {
    setBusy(true);
    if (!keepMessage) setMessage(null);
    try {
      const r = await fn();
      const text = ok?.(r);
      if (text) setMessage({ kind: "info", text });
      return r;
    } catch (e) {
      setMessage({ kind: "danger", text: (e as Error).message });
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function openTemplate(id: string, keepMessage = false) {
    const r = await run(() => apiFetch<{ template: TemplateRow; previewHtml: string }>(`/api/admin/phishing/templates/${id}`, token), undefined, keepMessage);
    if (r) setEditing({ template: r.template, owner: r.template.owner ? "customer" : "library", fields: fieldsFromTemplate(r.template), previewHtml: r.previewHtml, key: ++editorKey.current });
  }

  async function saveTemplate(fields: EditorFields) {
    if (!editing) return;
    if (editing.template) {
      const r = await run(() => apiFetch<{ template: TemplateRow; newVersion: boolean }>(`/api/admin/phishing/templates/${editing.template?.id}`, token, { method: "PATCH", body: JSON.stringify(fields) }), (x) => (x.newVersion ? `Saved as version ${x.template.version}, a new draft.` : "Saved and checked."));
      if (r) await openTemplate(r.template.id, true);
    } else {
      const body = { ...fields, customer: editing.owner === "customer" ? data?.customer?.id : null };
      const r = await run(() => apiFetch<{ template: TemplateRow }>("/api/admin/phishing/templates", token, { method: "POST", body: JSON.stringify(body) }), () => "Draft saved and checked.");
      if (r) await openTemplate(r.template.id, true);
    }
    await load(customer.trim());
  }

  async function templateAction(action: "approve" | "retire" | "test") {
    if (!editing?.template) return;
    const id = editing.template.id;
    const r = await run(
      () => apiFetch<{ template?: TemplateRow; sentTo?: string }>(`/api/admin/phishing/templates/${id}`, token, { method: "POST", body: JSON.stringify({ action }) }),
      (x) => (x.sentTo ? `Test preview sent to ${x.sentTo}. It isn't counted anywhere.` : action === "approve" ? `Now: ${x.template?.status === "approved" ? "approved" : "waiting for our review"}.` : "Retired."),
    );
    if (r) {
      await openTemplate(id, true);
      await load(customer.trim());
    }
  }

  // ── Authorisation form ──
  const [auth, setAuth] = useState(() => {
    const now = new Date();
    return { name: "", email: "", domains: "", scope: "listed", signedAt: dateInput(now), windowStart: dateInput(now), windowEnd: dateInput(new Date(now.getTime() + 30 * 86_400_000)), expiresAt: dateInput(new Date(now.getTime() + 90 * 86_400_000)), notes: "" };
  });
  async function recordAuthorization() {
    const body = {
      customer: data?.customer?.id,
      authorisedByName: auth.name,
      authorisedByEmail: auth.email,
      domains: auth.domains.split(/[,\s]+/).filter(Boolean),
      scope: auth.scope,
      signedAt: new Date(auth.signedAt).toISOString(),
      windowStart: new Date(auth.windowStart).toISOString(),
      windowEnd: new Date(auth.windowEnd).toISOString(),
      expiresAt: new Date(auth.expiresAt).toISOString(),
      notes: auth.notes || null,
    };
    const r = await run(() => apiFetch("/api/admin/phishing/authorizations", token, { method: "POST", body: JSON.stringify(body) }), () => "Authorisation recorded.");
    if (r) await load(customer.trim());
  }
  async function revoke(id: string) {
    const reason = window.prompt("Why is this authorisation being revoked?");
    if (!reason) return;
    const r = await run(() => apiFetch("/api/admin/phishing/authorizations", token, { method: "POST", body: JSON.stringify({ action: "revoke", id, reason }) }), () => "Revoked. Unfinished campaigns under it were cancelled.");
    if (r) await load(customer.trim());
  }

  // ── Campaign form ──
  const [camp, setCamp] = useState(() => {
    const now = new Date();
    return { name: "", authorizationId: "", templateId: "", windowStart: dateInput(now), windowEnd: dateInput(new Date(now.getTime() + 7 * 86_400_000)), recipients: "" };
  });
  async function createCampaign() {
    const body = { customer: data?.customer?.id, ...camp, windowStart: new Date(camp.windowStart).toISOString(), windowEnd: new Date(camp.windowEnd).toISOString() };
    const r = await run(
      () => apiFetch<{ recipients: number; rejected: Array<{ line: number; text: string; reason: string }> }>("/api/admin/phishing/campaigns", token, { method: "POST", body: JSON.stringify(body) }),
      (x) => `Draft campaign created for ${x.recipients} people.${x.rejected.length ? ` Left out: ${x.rejected.map((l) => `${l.text} (${l.reason})`).join("; ")}.` : ""}`,
    );
    if (r) await load(customer.trim());
  }
  async function openResults(id: string, keepMessage = false) {
    const r = await run(() => apiFetch<{ campaign: CampaignRow; results: CampaignResults }>(`/api/admin/phishing/campaigns/${id}`, token), undefined, keepMessage);
    if (r) setResults(r);
  }
  async function campaignAction(id: string, action: string, recipientId?: string) {
    const r = await run(() => apiFetch(`/api/admin/phishing/campaigns/${id}`, token, { method: "POST", body: JSON.stringify({ action, recipientId }) }), () => (action === "mark_reported" ? "Recorded as reported." : `Campaign ${DONE[action] ?? "updated"}.`));
    if (r) {
      await load(customer.trim());
      if (results?.campaign.id === id) await openResults(id, true);
    }
  }

  const approvedTemplates = [...(data?.library ?? []), ...(data?.templates ?? [])].filter((t) => t.status === "approved");

  return (
    <div className="space-y-8">
      {data && !data.config.liveSending && (
        <Alert variant="warning" title="Live sending is off">
          Campaigns can be built, previewed and tested on yourself, but not scheduled, until PHISHING_ENABLED and a simulation sending domain are set (OT-59, OT-60).
          {!data.config.linkSigning && " PHISHING_TOKEN_SECRET isn't set either, so tests and campaigns can't include their link yet."}
        </Alert>
      )}
      {message && <Alert variant={message.kind === "danger" ? "danger" : "info"}>{message.text}</Alert>}

      <div className="flex flex-wrap items-end gap-3">
        <label className="text-sm">
          <span className="block text-cybermuted">Customer email or user id</span>
          <AdminInput value={customer} onChange={(e) => setCustomer(e.target.value)} className="mt-1 w-80 font-mono text-xs" placeholder="blank shows our library only" />
        </label>
        <Button type="button" variant="secondary" disabled={busy} onClick={() => void load(customer.trim())}>
          Load
        </Button>
        <AdminSelect
          aria-label="New template"
          value=""
          onChange={(e) => {
            const [where, starterId] = e.target.value.split(":");
            if (!where) return;
            const s = data?.starters.find((x) => x.id === starterId);
            setEditing({ template: null, owner: where === "customer" ? "customer" : "library", fields: s ? fromStarter(s) : EMPTY_FIELDS, previewHtml: null, key: ++editorKey.current });
          }}
        >
          <option value="">New template…</option>
          <option value="library:">Library: blank</option>
          {data?.starters.map((s) => <option key={`l${s.id}`} value={`library:${s.id}`}>{`Library: from "${s.name}"`}</option>)}
          {data?.customer && <option value="customer:">{`For ${data.customer.email ?? "this customer"}: blank`}</option>}
          {data?.customer && data.starters.map((s) => <option key={`c${s.id}`} value={`customer:${s.id}`}>{`For this customer: from "${s.name}"`}</option>)}
        </AdminSelect>
      </div>

      <section className="space-y-2">
        <h2 className="text-lg font-semibold">Templates</h2>
        <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder">
          {[...(data?.library ?? []).map((t) => ({ t, where: "Library" })), ...(data?.templates ?? []).map((t) => ({ t, where: "Customer" }))].map(({ t, where }) => (
            <li key={t.id} className="flex items-center justify-between gap-3 px-4 py-2 text-sm">
              <span>
                <span className="text-cybermuted">{where} · </span>
                {t.name} <span className="text-cybermuted">v{t.version} · {t.status}</span>
              </span>
              <Button type="button" size="sm" variant="ghost" onClick={() => void openTemplate(t.id)}>
                Open
              </Button>
            </li>
          ))}
          {!data?.library.length && !data?.templates.length && <li className="px-4 py-3 text-sm text-cybermuted">No templates yet.</li>}
        </ul>
      </section>

      {editing && (
        <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
          <h2 className="mb-4 text-lg font-semibold">{editing.template ? editing.template.name : `New ${editing.owner} template`}</h2>
          <TemplateEditor
            key={editing.key}
            initial={editing.fields}
            template={editing.template}
            previewHtml={editing.previewHtml}
            busy={busy}
            onSave={(f) => void saveTemplate(f)}
            onApprove={() => void templateAction("approve")}
            onRetire={() => void templateAction("retire")}
            onTest={() => void templateAction("test")}
            approveLabel={editing.template?.status === "in_review" ? "Approve after review" : "Approve"}
          />
        </section>
      )}

      {data?.customer && (
        <>
          <section className="space-y-3">
            <h2 className="text-lg font-semibold">Written authorisations</h2>
            <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder text-sm">
              {data.authorizations.map((a) => (
                <li key={a.id} className="flex items-center justify-between gap-3 px-4 py-2">
                  <span>
                    {a.authorised_by_name} ({a.authorised_by_email}) · {a.domains.join(", ")} · window {new Date(a.window_start).toLocaleDateString("en-GB")}–{new Date(a.window_end).toLocaleDateString("en-GB")} ·{" "}
                    {a.revoked_at ? <span className="text-danger">revoked</span> : current(a) ? <span className="text-neon">current</span> : <span className="text-cybermuted">expired</span>}
                  </span>
                  {!a.revoked_at && (
                    <Button type="button" size="sm" variant="danger" disabled={busy} onClick={() => void revoke(a.id)}>
                      Revoke
                    </Button>
                  )}
                </li>
              ))}
              {data.authorizations.length === 0 && <li className="px-4 py-3 text-cybermuted">None recorded.</li>}
            </ul>
            <details className="rounded-xl border border-cyberborder p-4">
              <summary className="cursor-pointer text-sm font-semibold">Record a signed authorisation</summary>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <AdminInput aria-label="Signed by (name)" placeholder="Signed by (name)" value={auth.name} onChange={(e) => setAuth({ ...auth, name: e.target.value })} />
                <AdminInput aria-label="Signatory email" placeholder="Signatory email" value={auth.email} onChange={(e) => setAuth({ ...auth, email: e.target.value })} />
                <AdminInput aria-label="Staff email domains" placeholder="Staff email domains (comma separated)" value={auth.domains} onChange={(e) => setAuth({ ...auth, domains: e.target.value })} />
                <AdminSelect aria-label="Scope" value={auth.scope} onChange={(e) => setAuth({ ...auth, scope: e.target.value })}>
                  <option value="listed">Listed staff</option>
                  <option value="all_staff">All staff from the connection</option>
                </AdminSelect>
                {(["signedAt", "windowStart", "windowEnd", "expiresAt"] as const).map((k) => (
                  <label key={k} className="text-xs text-cybermuted">
                    {{ signedAt: "Signed", windowStart: "Window opens", windowEnd: "Window closes", expiresAt: "Expires" }[k]}
                    <AdminInput type="datetime-local" className="mt-1 w-full" value={auth[k]} onChange={(e) => setAuth({ ...auth, [k]: e.target.value })} />
                  </label>
                ))}
                <AdminTextarea aria-label="Notes" placeholder="Notes (where the signed copy is kept)" className="sm:col-span-2" value={auth.notes} onChange={(e) => setAuth({ ...auth, notes: e.target.value })} />
              </div>
              <Button type="button" className="mt-3" disabled={busy} onClick={() => void recordAuthorization()}>
                Record authorisation
              </Button>
            </details>
          </section>

          <section className="space-y-3">
            <h2 className="text-lg font-semibold">Campaigns</h2>
            <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder text-sm">
              {data.campaigns.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                  <span>
                    {c.name} · {c.status} · {new Date(c.window_start).toLocaleString("en-GB")}–{new Date(c.window_end).toLocaleString("en-GB")}
                  </span>
                  <span className="flex gap-1">
                    <Button type="button" size="sm" variant="ghost" onClick={() => void openResults(c.id)}>
                      Results
                    </Button>
                    {c.status === "draft" && (
                      <Button type="button" size="sm" variant="secondary" disabled={busy || !data.config.liveSending} onClick={() => void campaignAction(c.id, "schedule")}>
                        Schedule
                      </Button>
                    )}
                    {(c.status === "scheduled" || c.status === "sending") && (
                      <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void campaignAction(c.id, "pause")}>
                        Pause
                      </Button>
                    )}
                    {c.status === "paused" && (
                      <Button type="button" size="sm" variant="secondary" disabled={busy || !data.config.liveSending} onClick={() => void campaignAction(c.id, "resume")}>
                        Resume
                      </Button>
                    )}
                    {["draft", "scheduled", "sending", "paused"].includes(c.status) && (
                      <Button type="button" size="sm" variant="danger" disabled={busy} onClick={() => void campaignAction(c.id, "cancel")}>
                        Cancel
                      </Button>
                    )}
                  </span>
                </li>
              ))}
              {data.campaigns.length === 0 && <li className="px-4 py-3 text-cybermuted">No campaigns yet.</li>}
            </ul>
            <details className="rounded-xl border border-cyberborder p-4">
              <summary className="cursor-pointer text-sm font-semibold">Build a campaign</summary>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <AdminInput aria-label="Campaign name" placeholder="Campaign name" value={camp.name} onChange={(e) => setCamp({ ...camp, name: e.target.value })} />
                <AdminSelect aria-label="Authorisation" value={camp.authorizationId} onChange={(e) => setCamp({ ...camp, authorizationId: e.target.value })}>
                  <option value="">Authorisation…</option>
                  {data.authorizations.filter(current).map((a) => (
                    <option key={a.id} value={a.id}>{`${a.authorised_by_name}: ${a.domains.join(", ")}`}</option>
                  ))}
                </AdminSelect>
                <AdminSelect aria-label="Template" value={camp.templateId} onChange={(e) => setCamp({ ...camp, templateId: e.target.value })} className="sm:col-span-2">
                  <option value="">Approved template…</option>
                  {approvedTemplates.map((t) => (
                    <option key={t.id} value={t.id}>{`${t.owner ? "Customer" : "Library"}: ${t.name} (v${t.version})`}</option>
                  ))}
                </AdminSelect>
                <label className="text-xs text-cybermuted">
                  Starts
                  <AdminInput type="datetime-local" className="mt-1 w-full" value={camp.windowStart} onChange={(e) => setCamp({ ...camp, windowStart: e.target.value })} />
                </label>
                <label className="text-xs text-cybermuted">
                  Ends
                  <AdminInput type="datetime-local" className="mt-1 w-full" value={camp.windowEnd} onChange={(e) => setCamp({ ...camp, windowEnd: e.target.value })} />
                </label>
                <AdminTextarea aria-label="Recipients" rows={6} className="font-mono text-xs sm:col-span-2" placeholder="email, first name, last name, department (one person per line)" value={camp.recipients} onChange={(e) => setCamp({ ...camp, recipients: e.target.value })} />
              </div>
              <Button type="button" className="mt-3" disabled={busy || !camp.authorizationId || !camp.templateId} onClick={() => void createCampaign()}>
                Create draft campaign
              </Button>
            </details>
          </section>

          {results && (
            <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
              <h2 className="mb-4 text-lg font-semibold">Results: {results.campaign.name}</h2>
              <CampaignResultsView results={results.results} busy={busy} onMarkReported={(rid) => void campaignAction(results.campaign.id, "mark_reported", rid)} />
            </section>
          )}
        </>
      )}
    </div>
  );
}
