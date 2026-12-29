"use client";

// Software parts lists (SBOMs): upload, results, check again, delete. The file
// is read here in the browser (softwareListParse.ts); only names and versions
// are sent.
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { MAX_LIST_BYTES, parseSoftwareList, type ParsedSoftwareList, type SkippedParts } from "@/lib/softwareListParse";
import type { SoftwareFlaw, SoftwareListRow } from "@/lib/softwareLists";

const SHOWN = 25;
const FORMAT_LABELS = { cyclonedx: "CycloneDX", spdx: "SPDX" } as const;
const SKIPPED_LABELS: ReadonlyArray<[keyof SkippedParts, string]> = [
  ["unidentified", "don't say exactly what they are"],
  ["noVersion", "have no version"],
  ["unsupported", "come from somewhere we can't look up"],
  ["overLimit", "are past the most one list can hold"],
];

const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const parts = (n: number) => `${n.toLocaleString("en-GB")} part${n === 1 ? "" : "s"}`;

function Flaw({ flaw, exploitedKnown }: { flaw: SoftwareFlaw; exploitedKnown: boolean }) {
  return (
    <li>
      <a href={`https://osv.dev/vulnerability/${encodeURIComponent(flaw.id)}`} target="_blank" rel="noopener noreferrer" className="font-mono text-neon hover:underline">
        {flaw.cves[0] ?? flaw.id}
        <span className="sr-only"> (opens in a new tab)</span>
      </a>{" "}
      <span className="text-cybermuted">{flaw.severity ?? "severity not known"}</span>
      {exploitedKnown && flaw.exploited && <span className="ml-1 font-semibold text-danger">being exploited</span>}
      {flaw.summary && <span className="text-cybertext/80">: {flaw.summary}</span>}
    </li>
  );
}

function Result({ list }: { list: SoftwareListRow }) {
  const [all, setAll] = useState(false);
  const r = list.result;
  if (!r) return <p className="text-sm text-warning">Not checked yet: the check couldn&apos;t be completed, so this doesn&apos;t mean the parts are safe. We try again every few hours, or you can now.</p>;
  const exploited = Object.values(r.flaws).filter((f) => f.exploited).length;
  const shown = all ? r.affected : r.affected.slice(0, SHOWN);
  return (
    <div className="space-y-3 text-sm">
      <p className="text-cybertext">
        {r.affected.length === 0 ? `No known flaws in the ${parts(r.checked)} we could check.` : `${r.affected.length.toLocaleString("en-GB")} of the ${parts(r.checked)} checked ${r.affected.length === 1 ? "has" : "have"} known flaws.`}
        {exploited > 0 && <strong className="text-danger"> {exploited === 1 ? "One flaw is" : `${exploited} flaws are`} being exploited.</strong>}
      </p>
      {!r.exploitedKnown && <p className="text-cybermuted">The list of exploited flaws couldn&apos;t be read, so none are marked as exploited.</p>}
      {shown.length > 0 && (
        <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {shown.map((p) => (
            <li key={`${p.e}|${p.n}|${p.v}`} className="space-y-1 px-3 py-2">
              <p>
                <span className="break-all font-mono text-cybertext">
                  {p.n} {p.v}
                </span>{" "}
                <span className="text-cybermuted">({p.e})</span>
                {p.fixed ? <span className="text-cybertext">, fixed in {p.fixed}</span> : <span className="text-cybermuted">, no single fixed version known</span>}
              </p>
              <ul className="space-y-0.5 pl-4">
                {p.flaws.map((id) => (
                  <Flaw key={id} flaw={r.flaws[id]} exploitedKnown={r.exploitedKnown} />
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
      {r.affected.length > SHOWN && !all && (
        <Button size="sm" variant="ghost" onClick={() => setAll(true)}>
          Show all {r.affected.length}
        </Button>
      )}
    </div>
  );
}

export function SoftwareLists({ token }: { token: string }) {
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [lists, setLists] = useState<SoftwareListRow[] | "failed" | null>(null);
  const [chosen, setChosen] = useState<ParsedSoftwareList | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);

  const call = useCallback(
    async (path: string, method: string, body?: unknown): Promise<{ ok: boolean; body: { lists?: SoftwareListRow[]; list?: SoftwareListRow; error?: string } }> => {
      const r = await fetch(`/api/threats/software${path}`, { method, headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) }).catch(() => null);
      return { ok: Boolean(r?.ok), body: (await r?.json().catch(() => null)) ?? {} };
    },
    [token]
  );

  useEffect(() => {
    let cancelled = false;
    void call("", "GET").then((r) => {
      if (!cancelled) setLists(r.ok && r.body.lists ? r.body.lists : "failed");
    });
    return () => {
      cancelled = true;
    };
  }, [call]);

  const put = (next: SoftwareListRow) => setLists((now) => [...(Array.isArray(now) ? now.filter((l) => l.id !== next.id) : []), next].sort((a, b) => a.name.localeCompare(b.name)));

  async function choose(file: File | undefined) {
    setMessage(null);
    setChosen(null);
    if (!file) return;
    if (file.size > MAX_LIST_BYTES) return setMessage({ ok: false, text: "That file is larger than 10 MB." });
    const text = await file.text().catch(() => null);
    const parsed = text === null ? ({ ok: false, error: "That file couldn't be read." } as const) : parseSoftwareList(text);
    if (!parsed.ok) return setMessage({ ok: false, text: parsed.error });
    setChosen(parsed.list);
    setName((now) => now || file.name.replace(/(\.(cdx|spdx|bom|sbom))?\.json$/i, "").slice(0, 120));
  }

  async function upload(e: React.FormEvent) {
    e.preventDefault();
    if (!chosen) return setMessage({ ok: false, text: "Choose a file first." });
    setBusy("upload");
    setMessage(null);
    const r = await call("", "POST", { name, format: chosen.format, parts: chosen.parts, total: chosen.total, skipped: chosen.skipped });
    setBusy(null);
    if (!r.ok || !r.body.list) return setMessage({ ok: false, text: r.body.error ?? "That list couldn't be saved. Try again in a minute." });
    put(r.body.list);
    setChosen(null);
    setName("");
    if (fileRef.current) fileRef.current.value = "";
    setMessage({ ok: true, text: r.body.list.result ? `${r.body.list.name} is saved and checked.` : `${r.body.list.name} is saved, but couldn't be checked just now.` });
  }

  async function check(l: SoftwareListRow) {
    setBusy(l.id);
    setMessage(null);
    const r = await call(`/${l.id}`, "POST");
    setBusy(null);
    if (!r.ok || !r.body.list) return setMessage({ ok: false, text: r.body.error ?? "That check couldn't be run. Try again in a minute." });
    put(r.body.list);
    setMessage(r.body.list.check_failed_at ? { ok: false, text: `${l.name} couldn't be checked just now.` } : { ok: true, text: `${l.name} is checked.` });
  }

  async function remove(l: SoftwareListRow) {
    setBusy(l.id);
    setMessage(null);
    const r = await call(`/${l.id}`, "DELETE");
    setBusy(null);
    setConfirming(null);
    if (!r.ok) return setMessage({ ok: false, text: r.body.error ?? "That list couldn't be deleted. Try again in a minute." });
    setLists((now) => (Array.isArray(now) ? now.filter((x) => x.id !== l.id) : now));
    setMessage({ ok: true, text: `${l.name} is deleted.` });
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <form onSubmit={upload} className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor={`${id}-file`}>Parts list</Label>
              <Input id={`${id}-file`} ref={fileRef} type="file" accept=".json,application/json" aria-describedby={`${id}-help`} onChange={(e) => void choose(e.target.files?.[0])} />
              <p id={`${id}-help`} className="text-xs text-cybermuted">
                CycloneDX or SPDX 2, in JSON, up to 10 MB. The file stays on your device: we read it here and send only each part&apos;s name and version.
              </p>
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${id}-name`}>Name</Label>
              <Input id={`${id}-name`} required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="Till software, version 4" />
              <p className="text-xs text-cybermuted">Use the same name again to replace a list with a newer one.</p>
            </div>
          </div>
          {chosen && (
            <p className="text-sm text-cybertext">
              {FORMAT_LABELS[chosen.format]}: {parts(chosen.parts.length)} to check, of {chosen.total.toLocaleString("en-GB")} listed.
            </p>
          )}
          <Button type="submit" disabled={busy !== null}>
            {busy === "upload" ? "Checking…" : "Upload and check"}
          </Button>
        </form>
      </Card>

      {message && (
        <p role={message.ok ? "status" : "alert"} className={`text-sm ${message.ok ? "text-cybermuted" : "text-danger"}`}>
          {message.text}
        </p>
      )}

      {lists === null && <p className="text-sm text-cybermuted">Loading…</p>}
      {lists === "failed" && <p className="text-sm text-danger">Your lists couldn&apos;t be loaded just now.</p>}
      {Array.isArray(lists) && lists.length === 0 && <p className="text-sm text-cybermuted">No lists yet. Ask a software supplier for their SBOM, or export one from your own build.</p>}
      {Array.isArray(lists) &&
        lists.map((l) => {
          const skipped = SKIPPED_LABELS.filter(([k]) => l.skipped[k] > 0);
          return (
            <Card key={l.id} className="space-y-3 p-5" role="region" aria-label={l.name}>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h2 className="break-words font-semibold text-cybertext">{l.name}</h2>
                  <p className="text-xs text-cybermuted">
                    {FORMAT_LABELS[l.format]}, {parts(l.total_parts)}
                    {l.checked_at && `, checked ${when(l.checked_at)}`}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" disabled={busy !== null} aria-label={`Check ${l.name} again`} onClick={() => void check(l)}>
                    {busy === l.id ? "Working…" : "Check again"}
                  </Button>
                  {confirming === l.id ? (
                    <>
                      <Button size="sm" variant="danger" disabled={busy !== null} aria-label={`Delete ${l.name} for good`} onClick={() => void remove(l)}>
                        Delete for good
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setConfirming(null)}>
                        Keep it
                      </Button>
                    </>
                  ) : (
                    <Button size="sm" variant="ghost" disabled={busy !== null} aria-label={`Delete ${l.name}`} onClick={() => setConfirming(l.id)}>
                      Delete
                    </Button>
                  )}
                </div>
              </div>
              {l.check_failed_at && l.checked_at && <p className="text-sm text-warning">The latest check, {when(l.check_failed_at)}, couldn&apos;t be completed. This is the result from {when(l.checked_at)}.</p>}
              <Result list={l} />
              {skipped.length > 0 && <p className="text-xs text-cybermuted">Not checked: {skipped.map(([k, label]) => `${l.skipped[k].toLocaleString("en-GB")} ${label}`).join("; ")}.</p>}
            </Card>
          );
        })}
      <p className="text-xs text-cybermuted">Checked about once a day against OSV.dev and CISA&apos;s list of exploited flaws. A part with no known flaw today can have one tomorrow, and a listed flaw may not be reachable in how the software uses the part.</p>
    </div>
  );
}
