"use client";

// Admin Threats tab (docs/THREAT-WATCH.md §4.1): curate the Threat Watch
// catalogue. KEV and vendor-advisory auto-drafts (§20, newest first), then published and retired
// threats; an editor for the draft; a dry run (counts only); publish, which
// snapshots an immutable version; retire; and the kill switches. The list
// shows each threat's sources, vendor score and whether it is exploited, and
// the editor shows what each advisory says (§20.10), for the curator only.
//
// Curator rule: no exploit, payload or attack detail in any field, and no
// link to exploit code (the server refuses exploit-archive links).

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { apiFetch } from "../_shared";
import type { ThreatListItem, ThreatCveRow, ThreatRow, VersionRow } from "@/lib/threatWatch/store";
import type { ThreatDraft } from "@/lib/threatWatch/catalogue";
import type { DryRunCounts } from "@/lib/threatWatch/dryRun";
import { NO_FILTER, filterThreats, type AdvisoryFactRow, type ListFilter } from "@/lib/threatWatch/advisoryFacts";
import { draftDue, dueText } from "@/lib/threatWatch/draftDue";
import { AdvisoryFactsPanel } from "@/components/threatWatch/AdvisoryFactsPanel";
import { EMPTY_FORM, draftFromForm, formFromDraft, type EditorForm } from "@/lib/threatWatch/editorText";
import { advisoryUrl } from "@/lib/threatWatch/advisoryText";

type Switch = { name: string; label: string; help: string; disabled: boolean };
type RunLine = { stale: boolean; message: string; lastError: string | null };
type ListResponse = {
  enabled: boolean;
  switches: Switch[];
  switchesReadable: boolean;
  threats: ThreatListItem[];
  /** Why the vendor scores are missing, when they couldn't be read. */
  factsNote?: string | null;
  /** The exposure engine's last run (null before migration 093). */
  engine?: RunLine | null;
  /** Each list we download, the same way. `lastError` is from the last try, so it can be there before the list is late. */
  sources?: Array<RunLine & { key: string }> | null;
};
type Detail = { threat: ThreatRow; draft: ThreatDraft; cves: ThreatCveRow[]; versions: VersionRow[]; problems: string[]; safeCheckAllowlist: string[]; facts: AdvisoryFactRow[]; factsNote: string | null };

const STATUS_HEADINGS: Record<ThreatListItem["status"], string> = { draft: "Drafts", published: "Published", retired: "Retired" };
const inputClass = "w-full max-md:min-h-11 rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext focus-visible:outline-2 focus-visible:outline-neon";
const buttonClass = "min-h-8 max-md:min-h-11 rounded-md border px-3 py-1.5 text-sm font-medium transition-colors disabled:opacity-40";

function Field({ label, hint, children }: { label: string; hint?: string; children: (id: string) => React.ReactNode }) {
  const id = useId();
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-xs font-medium text-cybertext/80">
        {label}
      </label>
      {children(id)}
      {hint && <p className="text-xs text-cybermuted">{hint}</p>}
    </div>
  );
}

function DraftDueBadge({ waitingDays, daysLeft }: { waitingDays: number; daysLeft: number }) {
  return (
    <span title={`Waiting ${waitingDays} day${waitingDays === 1 ? "" : "s"}`} className={`rounded border px-1.5 ${daysLeft < 0 ? "border-warning/40 bg-warning/10 text-warning" : "border-cyberborder text-cybermuted"}`}>
      {dueText(daysLeft)}
    </span>
  );
}

export default function ThreatsTab({ token }: { token: string }) {
  const [list, setList] = useState<ListResponse | null>(null);
  const [selected, setSelected] = useState<string | "new" | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [form, setForm] = useState<EditorForm>(EMPTY_FORM);
  const [filter, setFilter] = useState<ListFilter>(NO_FILTER);
  const [changeNote, setChangeNote] = useState("");
  const [retireReason, setRetireReason] = useState("");
  const [counts, setCounts] = useState<DryRunCounts | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadList = useCallback(() => {
    apiFetch<ListResponse>("/api/admin/threats", token)
      .then(setList)
      .catch((e) => setErr((e as Error).message));
  }, [token]);
  useEffect(() => {
    loadList();
  }, [loadList]);

  // Below lg the editor sits under the whole list, so picking a threat near the
  // top would look as if nothing had happened. Bring the editor into view.
  const editor = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (selected && window.matchMedia?.("(max-width: 1023px)").matches) editor.current?.scrollIntoView({ block: "start" });
  }, [selected]);

  const open = useCallback(
    async (id: string) => {
      setSelected(id);
      setErr(null);
      setNotice(null);
      setCounts(null);
      try {
        const d = await apiFetch<Detail>(`/api/admin/threats/${id}`, token);
        setDetail(d);
        setForm(formFromDraft(d.draft));
      } catch (e) {
        setErr((e as Error).message);
      }
    },
    [token]
  );

  const startNew = () => {
    setSelected("new");
    setDetail(null);
    setForm(EMPTY_FORM);
    setCounts(null);
    setErr(null);
    setNotice(null);
  };

  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setErr(null);
    setNotice(null);
    try {
      await fn();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const save = () =>
    run("save", async () => {
      const parsed = draftFromForm(form);
      if (!parsed.ok) throw new Error(parsed.error);
      if (selected === "new") {
        const { id } = await apiFetch<{ id: string }>("/api/admin/threats", token, { method: "POST", body: JSON.stringify({ draft: parsed.draft }) });
        loadList();
        await open(id);
        setNotice("Draft created.");
      } else if (selected) {
        await apiFetch(`/api/admin/threats/${selected}`, token, { method: "PUT", body: JSON.stringify({ draft: parsed.draft }) });
        loadList();
        await open(selected);
        setNotice("Draft saved. Customers still see the last published version until you publish.");
      }
    });

  const dryRun = () =>
    run("dry-run", async () => {
      const { counts: c } = await apiFetch<{ counts: DryRunCounts }>(`/api/admin/threats/${selected}/dry-run`, token);
      setCounts(c);
    });

  // Publishing also puts the threat on the public site (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
  const publish = () => {
    if (!confirm(`Publish this threat? It goes live for customers and on the public site at ${advisoryUrl(publicSlug)}.`)) return;
    return run("publish", async () => {
      const { version } = await apiFetch<{ version: number }>(`/api/admin/threats/${selected}/publish`, token, { method: "POST", body: JSON.stringify({ changeNote: changeNote || null }) });
      setChangeNote("");
      loadList();
      await open(selected as string);
      setNotice(`Published as version ${version}.`);
    });
  };

  const retire = () =>
    run("retire", async () => {
      await apiFetch(`/api/admin/threats/${selected}/retire`, token, { method: "POST", body: JSON.stringify({ reason: retireReason || null }) });
      setRetireReason("");
      loadList();
      await open(selected as string);
      setNotice("Retired: it is off the board.");
    });

  const toggleSwitch = (s: Switch) =>
    run(`switch:${s.name}`, async () => {
      await apiFetch("/api/admin/threats/switches", token, { method: "PATCH", body: JSON.stringify({ name: s.name, disabled: !s.disabled }) });
      loadList();
    });

  const set = (key: keyof EditorForm) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) =>
    setForm((f) => ({ ...f, [key]: e.target.value }));

  const all = list?.threats ?? [];
  const shown = filterThreats(all, filter);
  const groups = (["draft", "published", "retired"] as const).map((status) => ({ status, items: shown.filter((t) => t.status === status) }));
  const now = new Date();
  const lateDrafts = shown.filter((t) => t.status === "draft" && draftDue(t, now).daysLeft < 0).length;
  const sourceNames = [...new Set(all.flatMap((t) => t.sources))].sort();
  const status = detail?.threat.status;
  const publicSlug = detail?.threat.slug ?? detail?.draft.slug ?? form.slug;

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5 text-sm">
        <h2 className="font-mono text-xs uppercase tracking-wide text-cybermuted">{"// threat watch"}</h2>
        {list && !list.enabled && (
          <p className="mt-2 text-warning">
            Threat Watch is off (THREAT_WATCH_ENABLED isn&apos;t &quot;true&quot;): customers see no board and the 6-hourly run drafts nothing. You can still curate here.
          </p>
        )}
        <p className="mt-2 text-xs text-cybermuted">
          Write in plain English for a practice manager. No exploit, payload or attack detail, and no links to exploit code. Never promise a response time.
        </p>
        <div className="mt-3 grid gap-2 sm:grid-cols-2">
          {(list?.switches ?? []).map((s) => (
            <div key={s.name} className="flex items-center justify-between gap-3 rounded-lg border border-cyberborder px-3 py-2">
              <div>
                <p className="text-sm text-cybertext">{s.label}</p>
                <p className="text-xs text-cybermuted">{s.help}</p>
              </div>
              <button
                type="button"
                onClick={() => toggleSwitch(s)}
                disabled={busy === `switch:${s.name}`}
                aria-pressed={!s.disabled}
                className={`${buttonClass} ${s.disabled ? "border-danger/40 text-danger" : "border-neon/40 text-neon"}`}
              >
                {s.disabled ? "Off" : "On"}
                <span className="sr-only"> ({s.label})</span>
              </button>
            </div>
          ))}
        </div>
        {list && !list.switchesReadable && <p className="mt-2 text-xs text-danger">The kill switches couldn&apos;t be read.</p>}
        {list?.engine && (
          <p role={list.engine.stale ? "alert" : undefined} className={`mt-2 text-xs ${list.engine.stale ? "text-danger" : "text-cybermuted"}`}>
            {list.engine.message}
            {list.engine.stale && list.engine.lastError ? ` Last error: ${list.engine.lastError}` : ""}
          </p>
        )}
        {list?.sources?.map((s) => (
          <p key={s.key} role={s.stale ? "alert" : undefined} className={`mt-2 text-xs ${s.stale ? "text-danger" : s.lastError ? "text-warning" : "text-cybermuted"}`}>
            {s.message}
            {s.lastError ? ` The last try failed: ${s.lastError}` : ""}
          </p>
        ))}
      </div>

      {err && (
        <p role="alert" className="text-sm text-danger">
          {err}
        </p>
      )}
      {notice && (
        <p role="status" className="text-sm text-neon">
          {notice}
        </p>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <nav aria-label="Threats" className="space-y-4">
          <button type="button" onClick={startNew} className={`${buttonClass} w-full border-neon/40 text-neon hover:bg-neon/10`}>
            New threat
          </button>
          <div role="search" aria-label="Filter threats" className="space-y-2">
            <input
              type="search"
              aria-label="Name or CVE"
              placeholder="Name or CVE"
              className={inputClass}
              value={filter.text}
              onChange={(e) => setFilter((f) => ({ ...f, text: e.target.value }))}
            />
            <div className="grid grid-cols-2 gap-2">
              <select aria-label="Source" className={inputClass} value={filter.source} onChange={(e) => setFilter((f) => ({ ...f, source: e.target.value }))}>
                <option value="">All sources</option>
                {sourceNames.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              <select aria-label="Sort" className={inputClass} value={filter.sort} onChange={(e) => setFilter((f) => ({ ...f, sort: e.target.value as ListFilter["sort"] }))}>
                <option value="newest">Newest first</option>
                <option value="score">Highest score</option>
                <option value="due">Drafts due first</option>
              </select>
            </div>
            <label className="flex items-center gap-2 max-md:min-h-11 text-sm text-cybertext">
              <input type="checkbox" className="size-4 accent-neon" checked={filter.exploitedOnly} onChange={(e) => setFilter((f) => ({ ...f, exploitedOnly: e.target.checked }))} />
              Exploited only
            </label>
            <p role="status" className="text-xs text-cybermuted">
              Showing {shown.length} of {all.length}
            </p>
            {list?.factsNote && <p className="text-xs text-danger">{list.factsNote}</p>}
          </div>
          {groups.map((g) => (
            <div key={g.status}>
              <h3 className="mb-1 font-mono text-xs uppercase tracking-wide text-cybermuted">
                {STATUS_HEADINGS[g.status]} ({g.items.length}){g.status === "draft" && lateDrafts > 0 ? `, ${lateDrafts} late` : ""}
              </h3>
              <ul className="space-y-1">
                {g.items.map((t) => (
                  <li key={t.id}>
                    <button
                      type="button"
                      onClick={() => open(t.id)}
                      aria-current={selected === t.id ? "true" : undefined}
                      className={`w-full rounded-md px-2 py-1.5 text-left text-sm ${selected === t.id ? "bg-neon/10 text-neon" : "text-cybertext hover:bg-cyberborder/50"}`}
                    >
                      <span className="block truncate">{t.name}</span>
                      <span className="block truncate font-mono text-xs text-cybermuted">
                        {t.cves.join(", ") || "no CVE"}
                        {t.kevDateAdded ? ` · KEV ${t.kevDateAdded}` : ""}
                        {t.origin === "kev_auto" ? " · auto" : t.origin === "advisory_auto" ? " · auto (advisory)" : ""}
                        {t.current_version > 0 ? ` · v${t.current_version}` : ""}
                      </span>
                      <span className="mt-1 flex flex-wrap gap-1 text-xs">
                        {t.exploited && <span className="rounded border border-danger/40 bg-danger/10 px-1.5 text-danger">Exploited</span>}
                        {t.status === "draft" && <DraftDueBadge {...draftDue(t, now)} />}
                        {t.score !== null && <span className="rounded border border-cyberborder px-1.5 text-cybertext">CVSS {t.score.toFixed(1)}</span>}
                        {t.sources.map((s) => (
                          <span key={s} className="rounded border border-cyberborder px-1.5 text-cybermuted">
                            {s}
                          </span>
                        ))}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        {selected ? (
          <form
            ref={editor}
            aria-label="Threat editor"
            className="scroll-mt-4 space-y-4 rounded-xl border border-cyberborder bg-cyberpanel p-5"
            onSubmit={(e) => {
              e.preventDefault();
              save();
            }}
          >
            <p className="text-sm text-cybermuted">
              {selected === "new" ? "New curated threat (saved as a draft)." : `Status: ${status}${detail ? ` · version ${detail.threat.current_version} live` : ""}`}
            </p>
            {detail && <AdvisoryFactsPanel cves={detail.cves} facts={detail.facts} note={detail.factsNote} />}
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Name">{(id) => <input id={id} className={inputClass} value={form.name} onChange={set("name")} required maxLength={120} />}</Field>
              <Field
                label="Slug"
                hint={detail && detail.threat.current_version > 0 ? "Fixed once published: it is the public page's address." : "The page address: lowercase letters, digits and hyphens."}
              >
                {(id) => <input id={id} className={inputClass} value={form.slug} onChange={set("slug")} required maxLength={80} readOnly={Boolean(detail && detail.threat.current_version > 0)} />}
              </Field>
              <Field label="Severity">
                {(id) => (
                  <select id={id} className={inputClass} value={form.severity} onChange={set("severity")}>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                  </select>
                )}
              </Field>
              <Field label="Disclosed on (YYYY-MM-DD)">{(id) => <input id={id} className={inputClass} value={form.disclosedAt} onChange={set("disclosedAt")} placeholder="2026-12-08" />}</Field>
              <Field label="Blog slug (optional)" hint="Links the card to /blog/<slug>.">
                {(id) => <input id={id} className={inputClass} value={form.blogSlug} onChange={set("blogSlug")} />}
              </Field>
              <Field label="CVEs, one per line">{(id) => <textarea id={id} className={`${inputClass} font-mono`} rows={2} value={form.cves} onChange={set("cves")} />}</Field>
            </div>
            <Field label="Plain-English summary">{(id) => <textarea id={id} className={inputClass} rows={4} value={form.summary} onChange={set("summary")} maxLength={2000} />}</Field>
            <Field label="What's affected (as the vendor advisory says)">
              {(id) => <textarea id={id} className={inputClass} rows={3} value={form.affectedText} onChange={set("affectedText")} maxLength={2000} />}
            </Field>
            <Field label="The fix">{(id) => <textarea id={id} className={inputClass} rows={3} value={form.fixText} onChange={set("fixText")} maxLength={2000} />}</Field>
            <Field label="Official interim mitigation (optional)">
              {(id) => <textarea id={id} className={inputClass} rows={2} value={form.mitigationText} onChange={set("mitigationText")} maxLength={2000} />}
            </Field>
            <Field label="Fix steps, one per line" hint='Add a link with " | https://…" at the end of a line.'>
              {(id) => <textarea id={id} className={inputClass} rows={4} value={form.fixSteps} onChange={set("fixSteps")} />}
            </Field>
            <Field label="After you update (checklist), one per line">
              {(id) => <textarea id={id} className={inputClass} rows={3} value={form.afterPatch} onChange={set("afterPatch")} />}
            </Field>
            <Field label="Sources, one per line" hint="kind (vendor, cisa, ncsc, nvd, blog) | https://link | title | date checked (optional)">
              {(id) => <textarea id={id} className={`${inputClass} font-mono`} rows={4} value={form.sources} onChange={set("sources")} />}
            </Field>
            <Field label="Match rules (JSON array)" hint="The exposure engine reads these from the published version (rule shapes: docs/THREAT-WATCH.md §5.2).">
              {(id) => <textarea id={id} className={`${inputClass} font-mono`} rows={6} value={form.rules} onChange={set("rules")} spellCheck={false} />}
            </Field>
            <Field
              label="Safe checks, one per line"
              hint={detail && detail.safeCheckAllowlist.length > 0 ? `Allowed: ${detail.safeCheckAllowlist.join(", ")}` : "No safe checks are allowlisted yet (they arrive in a later phase)."}
            >
              {(id) => <textarea id={id} className={`${inputClass} font-mono`} rows={2} value={form.safeChecks} onChange={set("safeChecks")} />}
            </Field>

            <div className="flex flex-wrap gap-2">
              <button type="submit" disabled={busy !== null} className={`${buttonClass} border-neon/40 bg-neon/10 text-neon`}>
                {selected === "new" ? "Create draft" : "Save draft"}
              </button>
              {selected !== "new" && (
                <button type="button" onClick={dryRun} disabled={busy !== null} className={`${buttonClass} border-cyberborder text-cybertext`}>
                  Dry run
                </button>
              )}
            </div>

            {counts && (
              <p role="status" className="text-sm text-cybertext">
                This version would make {counts.exposed} asset{counts.exposed === 1 ? "" : "s"} Exposed and {counts.possiblyExposed} Possibly exposed across {counts.accounts} account
                {counts.accounts === 1 ? "" : "s"}.{" "}
                <span className="text-cybermuted">
                  From the exposure engine: the saved draft&apos;s rules against the {counts.assetsEvaluated} asset{counts.assetsEvaluated === 1 ? "" : "s"} they apply to, as the engine last recorded them. Accounts
                  the engine hasn&apos;t evaluated yet aren&apos;t counted.
                  {counts.truncatedDevices > 0 &&
                    ` ${counts.truncatedDevices} device${counts.truncatedDevices === 1 ? " has" : "s have"} a software list too long to store in full, so the counts may be low.`}
                </span>
              </p>
            )}

            {detail && (
              <div className="space-y-4 border-t border-cyberborder pt-4">
                <p className="rounded-md border border-warning/40 bg-warning/10 p-2 text-sm text-warning">
                  Publishing makes this public at www.hebridescyber.co.uk/threats/{publicSlug}. Write it for anyone to read.
                </p>
                {status === "published" && (
                  <a href={`/threats/${publicSlug}`} target="_blank" rel="noopener noreferrer" className="text-sm text-neon underline-offset-2 hover:underline">
                    View public page
                  </a>
                )}
                {detail.problems.length > 0 && (
                  <div className="text-sm text-warning">
                    <p className="font-medium">Before it can be published (saved draft):</p>
                    <ul className="list-disc pl-5">
                      {detail.problems.map((p) => (
                        <li key={p}>{p}</li>
                      ))}
                    </ul>
                  </div>
                )}
                <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
                  <Field label="Change note (optional, shown in the version history)">
                    {(id) => <input id={id} className={inputClass} value={changeNote} onChange={(e) => setChangeNote(e.target.value)} maxLength={500} />}
                  </Field>
                  <button type="button" onClick={publish} disabled={busy !== null} className={`${buttonClass} border-neon/40 bg-neon text-cyberbg`}>
                    Publish saved draft
                  </button>
                </div>
                {status === "published" && (
                  <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
                    <Field label="Reason for retiring (optional)">
                      {(id) => <input id={id} className={inputClass} value={retireReason} onChange={(e) => setRetireReason(e.target.value)} maxLength={500} />}
                    </Field>
                    <button type="button" onClick={retire} disabled={busy !== null} className={`${buttonClass} border-danger/40 text-danger`}>
                      Retire
                    </button>
                  </div>
                )}
                {detail.cves.length > 0 && (
                  <div className="text-xs text-cybermuted">
                    <p className="font-medium text-cybertext">Intel (refreshed by the 6-hourly run)</p>
                    <ul>
                      {detail.cves.map((c) => (
                        <li key={c.cve_id} className="font-mono">
                          {c.cve_id}: KEV {c.kev_date_added ?? "no"} · EPSS {c.epss ?? "?"} · public exploit code {c.public_exploit_seen_at ? "yes" : c.intel_refreshed_at ? "no" : "?"}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {detail.versions.length > 0 && (
                  <div className="text-xs text-cybermuted">
                    <p className="font-medium text-cybertext">Published versions</p>
                    <ul>
                      {detail.versions.map((v) => (
                        <li key={v.version}>
                          v{v.version} · {v.published_at.slice(0, 16).replace("T", " ")} {v.change_note ? `· ${v.change_note}` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </form>
        ) : (
          <p className="text-sm text-cybermuted">Pick a threat to edit, or start a new one.</p>
        )}
      </div>
    </div>
  );
}
