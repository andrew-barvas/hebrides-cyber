"use client";

// The customer's phishing awareness page (design §6.7, §6.8): campaign
// results, their own practice-email templates, training rules with the
// research beside them, and the training assignment list with waivers and
// exports. What each person sees depends on their role (access.ts).
import { useCallback, useEffect, useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import PlanUpsell, { type Plan } from "@/components/PlanUpsell";
import { CampaignResultsView } from "./CampaignResultsView";
import { EMPTY_FIELDS, fieldsFromTemplate, TemplateEditor, type EditorFields } from "./TemplateEditor";
import type { AwarenessPermissions } from "@/lib/phishing/access";
import type { CampaignResults, CampaignRow } from "@/lib/phishing/campaignStore";
import type { TemplateRow } from "@/lib/phishing/templateStore";
import type { TrainingRule } from "@/lib/phishing/trainingRules";
import { ASSIGNMENT_STATUS_LABELS, assignmentStatus, type CompletionStats } from "@/lib/phishing/trainingSchedule";
import type { AssignmentRow } from "@/lib/phishing/trainingStore";

type Overview = {
  liveSending: boolean;
  account: { ownerId: string; isOwner: boolean; role: string | null; isComplianceContact: boolean; can: AwarenessPermissions };
  accounts: Array<{ ownerId: string; email: string | null; role: string }>;
  templates: TemplateRow[];
  rules: TrainingRule[];
  assignments: AssignmentRow[];
  stats: CompletionStats | null;
  campaigns: CampaignRow[];
  courses: Array<{ id: string; title: string; minutes: number; summary: string }>;
  triggers: Array<{ id: string; label: string }>;
  researchNote: string;
};

type RuleForm = { id: string | null; trigger: string; course_id: string; required: boolean; due_days: string; reminder_days: string; skip_if_reported: boolean; escalate_to_name: string; escalate_to_email: string; enabled: boolean };
const EMPTY_RULE: RuleForm = { id: null, trigger: "clicked", course_id: "practice-email-refresher", required: false, due_days: "", reminder_days: "", skip_if_reported: true, escalate_to_name: "", escalate_to_email: "", enabled: true };
const ruleForm = (r: TrainingRule): RuleForm => ({ id: r.id, trigger: r.trigger, course_id: r.course_id, required: r.required, due_days: r.due_days ? String(r.due_days) : "", reminder_days: r.reminder_days.join(", "), skip_if_reported: r.skip_if_reported, escalate_to_name: r.escalate_to_name ?? "", escalate_to_email: r.escalate_to_email ?? "", enabled: r.enabled });
const field = "mt-1 w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext";
const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString("en-GB") : "–");

class ApiError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
  }
}

export function AwarenessDashboard({ token, plan }: { token: string; plan: Plan }) {
  const [account, setAccount] = useState("");
  const [data, setData] = useState<Overview | null>(null);
  const [planRequired, setPlanRequired] = useState(false);
  const [message, setMessage] = useState<{ kind: "info" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{ template: TemplateRow | null; fields: EditorFields; previewHtml: string | null; key: number } | null>(null);
  const [results, setResults] = useState<{ campaign: CampaignRow; results: CampaignResults } | null>(null);
  const [rule, setRule] = useState<RuleForm | null>(null);
  const [waiving, setWaiving] = useState<{ id: string; reason: string } | null>(null);
  const editorKey = useRef(0);
  const [now] = useState(() => new Date());

  const api = useCallback(
    async <T,>(path: string, opts: RequestInit = {}, acct = account): Promise<T> => {
      const sep = path.includes("?") ? "&" : "?";
      const res = await fetch(`${path}${acct ? `${sep}account=${encodeURIComponent(acct)}` : ""}`, { ...opts, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(opts.headers ?? {}) } });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new ApiError((body as { error?: string }).error ?? `Request failed (${res.status})`, (body as { code?: string }).code);
      return body as T;
    },
    [token, account],
  );

  const load = useCallback(
    async (acct: string) => {
      try {
        setData(await api<Overview>("/api/awareness", {}, acct));
        setPlanRequired(false);
      } catch (e) {
        if ((e as ApiError).code === "plan_required") setPlanRequired(true);
        else setMessage({ kind: "danger", text: (e as Error).message });
      }
    },
    [api],
  );

  // Runs again when the account changes (load is rebuilt with it).
  useEffect(() => {
    void load(account);
  }, [load, account]);

  async function run<T>(fn: () => Promise<T>, ok?: (r: T) => string | null, keepMessage = false): Promise<T | null> {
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

  const reload = () => load(account);

  async function openTemplate(id: string, keepMessage = false) {
    const r = await run(() => api<{ template: TemplateRow; previewHtml: string }>(`/api/awareness/templates/${id}`), undefined, keepMessage);
    if (r) setEditing({ template: r.template, fields: fieldsFromTemplate(r.template), previewHtml: r.previewHtml, key: ++editorKey.current });
  }

  async function saveTemplate(fields: EditorFields) {
    const current = editing?.template;
    const r = current
      ? await run(() => api<{ template: TemplateRow; newVersion: boolean }>(`/api/awareness/templates/${current.id}`, { method: "PATCH", body: JSON.stringify(fields) }), (x) => (x.newVersion ? `Saved as version ${x.template.version}, a new draft.` : "Saved and checked."))
      : await run(() => api<{ template: TemplateRow }>("/api/awareness/templates", { method: "POST", body: JSON.stringify(fields) }), () => "Draft saved and checked.");
    if (r) {
      await openTemplate(r.template.id, true);
      await reload();
    }
  }

  async function templateAction(action: "approve" | "retire" | "test") {
    const id = editing?.template?.id;
    if (!id) return;
    const r = await run(
      () => api<{ template?: TemplateRow; sentTo?: string }>(`/api/awareness/templates/${id}`, { method: "POST", body: JSON.stringify({ action }) }),
      (x) =>
        x.sentTo
          ? `A test was sent to ${x.sentTo}. Only you get it, and it isn't counted anywhere.`
          : action === "approve"
            ? x.template?.status === "approved"
              ? "Approved."
              : "Approved on your side. Our engineer reviews it next, then it can be used."
            : "Retired.",
    );
    if (r) {
      await openTemplate(id, true);
      await reload();
    }
  }

  async function saveRule() {
    if (!rule) return;
    const body = {
      ...(rule.id ? { id: rule.id } : {}),
      trigger: rule.trigger,
      course_id: rule.course_id,
      required: rule.required,
      due_days: rule.due_days.trim() ? Number(rule.due_days) : null,
      reminder_days: rule.reminder_days.split(/[,\s]+/).filter(Boolean).map(Number),
      skip_if_reported: rule.skip_if_reported,
      escalate_to_name: rule.escalate_to_name,
      escalate_to_email: rule.escalate_to_email,
      enabled: rule.enabled,
    };
    const r = await run(() => api("/api/awareness/rules", { method: rule.id ? "PATCH" : "POST", body: JSON.stringify(body) }), () => "Rule saved. It applies from the next campaign that finishes.");
    if (r) {
      setRule(null);
      await reload();
    }
  }

  async function deleteRule(id: string) {
    const r = await run(() => api("/api/awareness/rules", { method: "DELETE", body: JSON.stringify({ id }) }), () => "Rule removed.");
    if (r) await reload();
  }

  async function waive() {
    if (!waiving) return;
    const r = await run(() => api(`/api/awareness/assignments/${waiving.id}`, { method: "POST", body: JSON.stringify({ action: "waive", reason: waiving.reason }) }), () => "Waived, with your reason recorded.");
    if (r) {
      setWaiving(null);
      await reload();
    }
  }

  async function download(format: "csv" | "pdf") {
    await run(async () => {
      const res = await fetch(`/api/awareness/export?format=${format}${account ? `&account=${encodeURIComponent(account)}` : ""}`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "The export failed. Try again.");
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = (res.headers.get("Content-Disposition") ?? "").match(/filename="([^"]+)"/)?.[1] ?? `training.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  async function openResults(id: string, keepMessage = false) {
    const r = await run(() => api<{ campaign: CampaignRow; results: CampaignResults }>(`/api/awareness/campaigns/${id}`), undefined, keepMessage);
    if (r) setResults(r);
  }

  if (planRequired) return <PlanUpsell plan={plan} />;
  if (!data) return message ? <Alert variant="danger">{message.text}</Alert> : <p className="text-sm text-cybermuted">Loading…</p>;
  const can = data.account.can;
  const courseTitle = (id: string) => data.courses.find((c) => c.id === id)?.title ?? id;
  const triggerLabel = (id: string) => data.triggers.find((t) => t.id === id)?.label ?? id;

  return (
    <div className="space-y-10">
      {!data.liveSending && (
        <Alert variant="info" title="Practice emails aren't being sent yet">
          You can write templates and set training rules now. Nothing is sent to your staff until our engineers run a campaign with you, under your written authorisation.
        </Alert>
      )}
      {message && <Alert variant={message.kind === "danger" ? "danger" : "info"}>{message.text}</Alert>}

      {data.accounts.length > 0 && (
        <label className="block max-w-sm text-sm">
          <span className="text-cybermuted">Account</span>
          <select
            aria-label="Account"
            value={account}
            onChange={(e) => {
              setAccount(e.target.value);
              setEditing(null);
              setResults(null);
              setRule(null);
              setWaiving(null);
            }}
            className={field}
          >
            <option value="">My own account</option>
            {data.accounts.map((a) => (
              <option key={a.ownerId} value={a.ownerId}>{`${a.email ?? a.ownerId} (${a.role})`}</option>
            ))}
          </select>
        </label>
      )}

      {can.viewResults && (
        <section className="space-y-3" aria-labelledby="campaigns-heading">
          <h2 id="campaigns-heading" className="text-xl font-semibold">
            Practice campaigns
          </h2>
          {data.campaigns.length === 0 ? (
            <p className="text-sm text-cybermuted">No campaigns yet.</p>
          ) : (
            <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder text-sm">
              {data.campaigns.map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 px-4 py-2">
                  <span>
                    {c.name} <span className="text-cybermuted">· {c.status} · {day(c.window_start)}–{day(c.window_end)}</span>
                  </span>
                  <Button type="button" size="sm" variant="ghost" onClick={() => void openResults(c.id)}>
                    Results
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {results && (
            <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
              <h3 className="mb-4 font-semibold">{results.campaign.name}</h3>
              <CampaignResultsView results={results.results} />
            </div>
          )}
        </section>
      )}

      {can.manageTemplates && (
        <section className="space-y-3" aria-labelledby="templates-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="templates-heading" className="text-xl font-semibold">
              Your practice emails
            </h2>
            <Button type="button" variant="secondary" size="sm" onClick={() => setEditing({ template: null, fields: EMPTY_FIELDS, previewHtml: null, key: ++editorKey.current })}>
              Write a new one
            </Button>
          </div>
          <p className="text-sm text-cybermuted">
            Write one that looks like the emails your staff really get. Each one needs two people on your account to approve it (or records that you&apos;re the only one), then our engineer reviews it before it can be used. Real brands can&apos;t be imitated.
          </p>
          {data.templates.length > 0 && (
            <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder text-sm">
              {data.templates.map((t) => (
                <li key={t.id} className="flex items-center justify-between gap-3 px-4 py-2">
                  <span>
                    {t.name} <span className="text-cybermuted">v{t.version} · {t.status.replace("_", " ")}</span>
                  </span>
                  <Button type="button" size="sm" variant="ghost" onClick={() => void openTemplate(t.id)}>
                    Open
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {editing && (
            <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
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
                approveLabel="Approve"
              />
            </div>
          )}
        </section>
      )}

      <section className="space-y-3" aria-labelledby="rules-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="rules-heading" className="text-xl font-semibold">
            Training rules
          </h2>
          {can.editRules && (
            <Button type="button" variant="secondary" size="sm" onClick={() => setRule(EMPTY_RULE)}>
              Add a rule
            </Button>
          )}
        </div>
        <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
          <div className="space-y-3">
            {data.rules.length === 0 ? (
              <p className="text-sm text-cybermuted">No rules yet. Without one, nobody is set training after a campaign.</p>
            ) : (
              <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder text-sm">
                {data.rules.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                    <span>
                      {triggerLabel(r.trigger)} → {courseTitle(r.course_id)}
                      <span className="block text-xs text-cybermuted">
                        {r.required ? `Required, due in ${r.due_days} days; overdue goes to ${r.escalate_to_name ?? r.escalate_to_email}` : "Optional"}
                        {r.reminder_days.length ? ` · reminders on days ${r.reminder_days.join(", ")}` : ""}
                        {r.trigger !== "everyone" && r.skip_if_reported ? " · skips anyone who reported it" : ""}
                        {r.enabled ? "" : " · switched off"}
                      </span>
                    </span>
                    {can.editRules && (
                      <span className="flex gap-1">
                        <Button type="button" size="sm" variant="ghost" onClick={() => setRule(ruleForm(r))}>
                          Edit
                        </Button>
                        <Button type="button" size="sm" variant="danger" disabled={busy} onClick={() => void deleteRule(r.id)}>
                          Remove
                        </Button>
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {rule && (
              <div className="space-y-3 rounded-xl border border-cyberborder bg-cyberpanel p-5">
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="text-sm">
                    <span className="text-cybermuted">When</span>
                    <select aria-label="When" value={rule.trigger} onChange={(e) => setRule({ ...rule, trigger: e.target.value })} className={field}>
                      {data.triggers.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="text-sm">
                    <span className="text-cybermuted">Course</span>
                    <select aria-label="Course" value={rule.course_id} onChange={(e) => setRule({ ...rule, course_id: e.target.value })} className={field}>
                      {data.courses.map((c) => (
                        <option key={c.id} value={c.id}>{`${c.title} (${c.minutes} min)`}</option>
                      ))}
                    </select>
                  </label>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={rule.required} onChange={(e) => setRule({ ...rule, required: e.target.checked })} />
                    Required, with a due date
                  </label>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={rule.skip_if_reported} onChange={(e) => setRule({ ...rule, skip_if_reported: e.target.checked })} />
                    Skip anyone who reported the email
                  </label>
                  <label className="text-sm">
                    <span className="text-cybermuted">Due after (days)</span>
                    <input aria-label="Due after (days)" inputMode="numeric" value={rule.due_days} onChange={(e) => setRule({ ...rule, due_days: e.target.value })} className={field} />
                  </label>
                  <label className="text-sm">
                    <span className="text-cybermuted">Reminders on days (for example 3, 7)</span>
                    <input aria-label="Reminder days" value={rule.reminder_days} onChange={(e) => setRule({ ...rule, reminder_days: e.target.value })} className={field} />
                  </label>
                  <label className="text-sm">
                    <span className="text-cybermuted">Compliance contact&apos;s name</span>
                    <input aria-label="Compliance contact name" value={rule.escalate_to_name} onChange={(e) => setRule({ ...rule, escalate_to_name: e.target.value })} className={field} />
                  </label>
                  <label className="text-sm">
                    <span className="text-cybermuted">Compliance contact&apos;s email</span>
                    <input aria-label="Compliance contact email" value={rule.escalate_to_email} onChange={(e) => setRule({ ...rule, escalate_to_email: e.target.value })} className={field} />
                  </label>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={rule.enabled} onChange={(e) => setRule({ ...rule, enabled: e.target.checked })} />
                    Switched on
                  </label>
                </div>
                <div className="flex gap-2">
                  <Button type="button" disabled={busy} onClick={() => void saveRule()}>
                    Save rule
                  </Button>
                  <Button type="button" variant="ghost" onClick={() => setRule(null)}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}
          </div>
          <aside className="rounded-xl border border-cyberborder p-4 text-sm text-cybertext/90" aria-label="What the research says">
            <p className="mb-2 font-semibold">What the research says</p>
            <p>{data.researchNote}</p>
          </aside>
        </div>
      </section>

      {can.viewAssignments && (
        <section className="space-y-3" aria-labelledby="assignments-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="assignments-heading" className="text-xl font-semibold">
              Training
            </h2>
            <span className="flex gap-2">
              <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void download("csv")}>
                Export CSV
              </Button>
              <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void download("pdf")}>
                Export PDF
              </Button>
            </span>
          </div>
          {data.stats && (
            <p className="text-sm text-cybertext/90">
              {data.stats.completed} of {data.stats.assigned - data.stats.waived} completed{data.stats.rate === null ? "" : ` (${data.stats.rate}%)`} · {data.stats.open} to do
              {data.stats.overdue ? ` · ${data.stats.overdue} past the due date` : ""} · {data.stats.waived} waived
            </p>
          )}
          {data.assignments.length === 0 ? (
            <p className="text-sm text-cybermuted">No training has been set yet.</p>
          ) : (
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-cybermuted">
                <tr>
                  <th className="py-1">Person</th>
                  <th>Course</th>
                  <th>Due</th>
                  <th>Status</th>
                  {can.waive && <th />}
                </tr>
              </thead>
              <tbody>
                {data.assignments.map((a) => {
                  const status = assignmentStatus(a, now);
                  return (
                    <tr key={a.id} className="border-t border-cyberborder align-top">
                      <td className="py-1">
                        {a.recipient_name ?? a.recipient_email}
                        {a.recipient_name && <span className="block text-xs text-cybermuted">{a.recipient_email}</span>}
                      </td>
                      <td>{courseTitle(a.course_id)}</td>
                      <td>{day(a.due_at)}</td>
                      <td className={status === "overdue" ? "text-warning" : status === "completed" ? "text-neon" : ""}>
                        {ASSIGNMENT_STATUS_LABELS[status]}
                        {a.waived_reason && <span className="block text-xs text-cybermuted">{a.waived_reason}</span>}
                      </td>
                      {can.waive && (
                        <td className="text-right">
                          {(status === "due" || status === "overdue" || status === "optional") &&
                            (waiving?.id === a.id ? (
                              <span className="flex flex-col items-end gap-1">
                                <input aria-label="Reason for the waiver" placeholder="Reason, for example long-term leave" value={waiving.reason} onChange={(e) => setWaiving({ id: a.id, reason: e.target.value })} className="w-56 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-xs text-cybertext" />
                                <span className="flex gap-1">
                                  <Button type="button" size="sm" disabled={busy || waiving.reason.trim().length < 5} onClick={() => void waive()}>
                                    Waive
                                  </Button>
                                  <Button type="button" size="sm" variant="ghost" onClick={() => setWaiving(null)}>
                                    Cancel
                                  </Button>
                                </span>
                              </span>
                            ) : (
                              <Button type="button" size="sm" variant="ghost" onClick={() => setWaiving({ id: a.id, reason: "" })}>
                                Waive
                              </Button>
                            ))}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}
