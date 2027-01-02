"use client";

// Software parts lists (SBOMs): upload, results, flaws set aside, check again, delete. The file
// is read here in the browser (softwareListParse.ts); only names and versions
// are sent.
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { MAX_LIST_BYTES, parseSoftwareList, type ParsedSoftwareList, type SkippedParts } from "@/lib/softwareListParse";
import { placeFlaws, type FlawStatement, type PlacedFlaw } from "@/lib/softwareFlawStatements";
import type { SiteClients } from "@/lib/clients";
import type { AffectedPart, SoftwareListResult, SoftwareListRow } from "@/lib/softwareLists";
import { SoftwareSearch } from "./SoftwareSearch";
import { SoftwareFlaw, type FlawCall } from "./SoftwareFlaw";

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

function PartRow({ part, list, place, call, onSaid, onWithdrawn }: { part: AffectedPart; list: SoftwareListResult; place: (p: AffectedPart, flawId: string) => PlacedFlaw } & FlawHandlers) {
  return (
    <li className="space-y-1 px-3 py-2">
      <p>
        <span className="break-all font-mono text-cybertext">
          {part.n} {part.v}
        </span>{" "}
        <span className="text-cybermuted">({part.e})</span>
        {part.fixed ? <span className="text-cybertext">, fixed in {part.fixed}</span> : <span className="text-cybermuted">, no single fixed version known</span>}
      </p>
      <ul className="space-y-1 pl-4">
        {part.flaws.map((id) => (
          <SoftwareFlaw key={id} part={part} flaw={list.flaws[id]} placed={place(part, id)} exploitedKnown={list.exploitedKnown} call={call} onSaid={onSaid} onWithdrawn={onWithdrawn} />
        ))}
      </ul>
    </li>
  );
}

type FlawHandlers = { /** null: may only read. */ call: FlawCall | null; onSaid: (s: FlawStatement) => void; onWithdrawn: (id: string) => void };

function Result({ list, statements, ...handlers }: { list: SoftwareListRow; statements: readonly FlawStatement[] } & FlawHandlers) {
  const [all, setAll] = useState(false);
  const r = list.result;
  if (!r) return <p className="text-sm text-warning">Not checked yet: the check couldn&apos;t be completed, so this doesn&apos;t mean the parts are safe. We try again every few hours, or you can now.</p>;
  const { place, openParts, counted, setAside } = placeFlaws(list.id, r, statements, new Date());
  const exploited = [...counted].filter((id) => r.flaws[id].exploited).length;
  const isOpen = (p: AffectedPart) => p.flaws.some((id) => place(p, id).state !== "set_aside");
  const open = r.affected.filter(isOpen);
  const quiet = r.affected.filter((p) => !isOpen(p));
  const shown = all ? open : open.slice(0, SHOWN);
  const row = (p: AffectedPart) => <PartRow key={`${p.e}|${p.n}|${p.v}`} part={p} list={r} place={place} {...handlers} />;
  return (
    <div className="space-y-3 text-sm">
      <p className="text-cybertext">
        {r.affected.length === 0
          ? `No known flaws in the ${parts(r.checked)} we could check.`
          : openParts === 0
            ? `Every known flaw in the ${parts(r.checked)} checked is set aside as not affecting you.`
            : `${openParts.toLocaleString("en-GB")} of the ${parts(r.checked)} checked ${openParts === 1 ? "has" : "have"} known flaws.`}
        {exploited > 0 && <strong className="text-danger"> {exploited === 1 ? "One flaw is" : `${exploited} flaws are`} being exploited.</strong>}
        {setAside.length > 0 && openParts > 0 && <span className="text-cybermuted"> {setAside.length === 1 ? "One more flaw is" : `${setAside.length} more flaws are`} set aside.</span>}
      </p>
      {!r.exploitedKnown && <p className="text-cybermuted">The list of exploited flaws couldn&apos;t be read, so none are marked as exploited.</p>}
      {shown.length > 0 && <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">{shown.map(row)}</ul>}
      {open.length > SHOWN && !all && (
        <Button size="sm" variant="ghost" onClick={() => setAll(true)}>
          Show all {open.length}
        </Button>
      )}
      {quiet.length > 0 && (
        <details>
          <summary className="cursor-pointer text-cybermuted">{parts(quiet.length)} with nothing left to look at, all set aside</summary>
          <ul className="mt-2 divide-y divide-cyberborder rounded-lg border border-cyberborder">{quiet.map(row)}</ul>
        </details>
      )}
    </div>
  );
}

type ClientName = SiteClients["clients"][number];
const SELECT = "h-9 w-full min-w-0 rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11";
const NOBODY = "none";

/** `account`: a team's you're on. `client`: the one to start with, from the address. */
export function SoftwareLists({ token, account = "", client = "" }: { token: string; account?: string; client?: string }) {
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [lists, setLists] = useState<SoftwareListRow[] | "failed" | null>(null);
  // The server decides on every request; these only leave out what would fail.
  const [canAct, setCanAct] = useState(false);
  const [clients, setClients] = useState<ClientName[] | null>(null);
  const [only, setOnly] = useState(client);
  const [statements, setStatements] = useState<FlawStatement[]>([]);
  const [chosen, setChosen] = useState<ParsedSoftwareList | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);

  const call = useCallback(
    async (path: string, method: string, body?: unknown): Promise<{ ok: boolean; body: { lists?: SoftwareListRow[]; list?: SoftwareListRow; statements?: FlawStatement[]; statement?: FlawStatement; canAct?: boolean; clients?: ClientName[] | null; error?: string } }> => {
      const r = await fetch(`/api/threats/software${path}${account ? `?account=${encodeURIComponent(account)}` : ""}`, { method, headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) }).catch(() => null);
      return { ok: Boolean(r?.ok), body: (await r?.json().catch(() => null)) ?? {} };
    },
    [token, account]
  );

  useEffect(() => {
    let cancelled = false;
    void call("", "GET").then((r) => {
      if (cancelled) return;
      setStatements(r.body.statements ?? []);
      setCanAct(r.body.canAct === true);
      setClients(r.body.clients ?? null);
      setLists(r.ok && r.body.lists ? r.body.lists : "failed");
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
    setOnly(""); // a new list is nobody's yet, so a filter could hide it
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

  async function chooseClient(l: SoftwareListRow, clientId: string | null) {
    setBusy(l.id);
    setMessage(null);
    const r = await call(`/${l.id}`, "PATCH", { clientId });
    setBusy(null);
    if (!r.ok || !r.body.list) return setMessage({ ok: false, text: r.body.error ?? "That couldn't be saved. Try again in a minute." });
    put(r.body.list);
    setMessage({ ok: true, text: clientId ? `${l.name} is now kept for ${clients?.find((c) => c.id === clientId)?.name ?? "that client"}.` : `${l.name} is no longer kept for a client.` });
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

  const shown = Array.isArray(lists) ? lists.filter((l) => !clients || !only || (only === NOBODY ? !l.client_id : l.client_id === only)) : [];

  return (
    <div className="space-y-6">
      {canAct && <Card className="p-5">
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
      </Card>}
      {Array.isArray(lists) && !canAct && <p className="text-sm text-cybermuted">Your team role can read these lists but not change them. A list kept for one of the account&apos;s clients isn&apos;t shown to you.</p>}

      {message && (
        <p role={message.ok ? "status" : "alert"} className={`text-sm ${message.ok ? "text-cybermuted" : "text-danger"}`}>
          {message.text}
        </p>
      )}

      {lists === null && <p className="text-sm text-cybermuted">Loading…</p>}
      {lists === "failed" && <p className="text-sm text-danger">The lists couldn&apos;t be loaded just now.</p>}
      {Array.isArray(lists) && lists.length === 0 && <p className="text-sm text-cybermuted">No lists yet.{canAct && " Ask a software supplier for their SBOM, or export one from your own build."}</p>}
      {Array.isArray(lists) && lists.length > 0 && <SoftwareSearch token={token} account={account} />}
      {clients && clients.length > 0 && Array.isArray(lists) && lists.length > 0 && (
        <div className="max-w-xs space-y-1">
          <Label htmlFor={`${id}-only`}>Show lists for</Label>
          <select id={`${id}-only`} value={only} onChange={(e) => setOnly(e.target.value)} className={SELECT}>
            <option value="">Everyone</option>
            <option value={NOBODY}>No client</option>
            {clients.map((c) => <option key={c.id} value={c.id}>{c.archived ? `${c.name} (archived)` : c.name}</option>)}
          </select>
        </div>
      )}
      {Array.isArray(lists) && lists.length > 0 && shown.length === 0 && <p className="text-sm text-cybermuted">No lists here. Upload one, or choose this client on a list you have.</p>}
      {shown.map((l) => {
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
                {canAct && <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" disabled={busy !== null} aria-label={`Check again: ${l.name}`} onClick={() => void check(l)}>
                    {busy === l.id ? "Working…" : "Check again"}
                  </Button>
                  {confirming === l.id ? (
                    <>
                      <Button size="sm" variant="danger" disabled={busy !== null} aria-label={`Delete for good: ${l.name}`} onClick={() => void remove(l)}>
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
                </div>}
              </div>
              {canAct && clients && (clients.length > 0 || l.client_id) && (
                <div className="max-w-xs space-y-1">
                  <Label htmlFor={`${id}-client-${l.id}`}>Client<span className="sr-only"> for {l.name}</span></Label>
                  <select id={`${id}-client-${l.id}`} value={l.client_id ?? ""} disabled={busy !== null} onChange={(e) => void chooseClient(l, e.target.value || null)} className={SELECT}>
                    <option value="">No client</option>
                    {clients.filter((c) => !c.archived || c.id === l.client_id).map((c) => <option key={c.id} value={c.id}>{c.archived ? `${c.name} (archived)` : c.name}</option>)}
                  </select>
                </div>
              )}
              {l.check_failed_at && l.checked_at && <p className="text-sm text-warning">The latest check, {when(l.check_failed_at)}, couldn&apos;t be completed. This is the result from {when(l.checked_at)}.</p>}
              <Result
                list={l}
                statements={statements}
                call={canAct ? async (method, body) => {
                  const r = await call(`/${l.id}/flaws`, method, body);
                  return { ok: r.ok, statement: r.body.statement, error: r.body.error };
                } : null}
                onSaid={(said) => setStatements((now) => [...now.filter((x) => x.id !== said.id), said])}
                onWithdrawn={(gone) => setStatements((now) => now.filter((x) => x.id !== gone))}
              />
              {skipped.length > 0 && <p className="text-xs text-cybermuted">Not checked: {skipped.map(([k, label]) => `${l.skipped[k].toLocaleString("en-GB")} ${label}`).join("; ")}.</p>}
            </Card>
          );
        })}
      <p className="text-xs text-cybermuted">Checked about once a day against OSV.dev and CISA&apos;s list of exploited flaws. A part with no known flaw today can have one tomorrow, and a listed flaw may not be reachable in how the software uses the part.</p>
    </div>
  );
}
