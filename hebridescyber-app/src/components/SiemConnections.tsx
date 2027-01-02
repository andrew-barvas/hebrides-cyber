"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";

type Format = "json" | "cef" | "leef";
type Connection = { id: string; name: string; endpoint: string; format: Format; event_types: string[]; enabled: boolean; last_sent: string | null; last_error: string | null; failing_since: string | null; activity_from: string | null; /** Null when it couldn't be read. */ waiting: number | null };

const THREATS = ["threat.exposure.opened", "threat.exposure.changed", "threat.exposure.resolved"];
const FORMATS: Array<{ id: Format; label: string }> = [
  { id: "json", label: "JSON" },
  { id: "cef", label: "CEF" },
  { id: "leef", label: "LEEF" },
];
const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

type Choice = { scans: boolean; threats: boolean; activity: boolean };
const chosen = (c: Connection): Choice => ({ scans: c.event_types.includes("scan.completed"), threats: THREATS.some((t) => c.event_types.includes(t)), activity: c.activity_from !== null });
const eventTypes = (c: Choice) => [...(c.scans ? ["scan.completed"] : []), ...(c.threats ? THREATS : [])];

function Choices({ value, disabled, onChange }: { value: Choice; disabled?: boolean; onChange: (next: Choice) => void }) {
  const box = (key: keyof Choice, label: React.ReactNode) => (
    <label className="flex items-start gap-2 text-sm text-cybertext">
      <input type="checkbox" className="mt-1 shrink-0" checked={value[key]} disabled={disabled} onChange={(e) => onChange({ ...value, [key]: e.target.checked })} />
      <span>{label}</span>
    </label>
  );
  return (
    <fieldset className="space-y-2">
      <legend className="mb-2 text-sm font-medium text-cybertext">What to send</legend>
      {box("scans", "Completed scans, with the score and number of findings")}
      {box("threats", "Threat Watch alerts, for the levels you send to SIEM")}
      {box("activity", "Your activity log, every 10 minutes or so")}
    </fieldset>
  );
}

/** Connections to the customer's own monitoring systems (/api/account/siem-integration). Agency and up. */
export default function SiemConnections({ token }: { token: string }) {
  const [connections, setConnections] = useState<Connection[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ name: "", endpoint: "", authHeader: "", format: "json" as Format });
  const [choice, setChoice] = useState<Choice>({ scans: true, threats: true, activity: false });
  const [busy, setBusy] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [changing, setChanging] = useState<{ id: string; endpoint: string; authHeader: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const call = useCallback(
    async (method: string, body?: object) => {
      const res = await fetch("/api/account/siem-integration", { method, headers: { Authorization: `Bearer ${token}`, ...(body && { "Content-Type": "application/json" }) }, ...(body && { body: JSON.stringify(body) }) });
      const answer = await res.json().catch(() => ({}));
      if (!res.ok) throw Object.assign(new Error(answer.error ?? "That didn't work. Try again."), { status: res.status });
      return answer;
    },
    [token]
  );
  const load = useCallback(async () => {
    try {
      setConnections((await call("GET")).integrations ?? []);
    } catch (err) {
      if ((err as { status?: number }).status === 503) setUnavailable(true);
      else setError("Your connections couldn't be loaded. Reload the page to try again.");
    }
  }, [call]);
  useEffect(() => {
    void load();
  }, [load]);

  async function run(id: string, done: string, change: () => Promise<unknown>): Promise<boolean> {
    setBusy(id);
    setError(null);
    setNote(null);
    try {
      await change();
      await load();
      setNote(done);
      return true;
    } catch (err) {
      const message = (err as Error).message;
      // A failed test changes what we know about the connection too.
      await load();
      setError(message);
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function add(e: React.FormEvent) {
    e.preventDefault();
    const ok = await run("new", `${form.name} is connected. A test event reached it.`, () =>
      call("POST", { type: "webhook", name: form.name, endpoint: form.endpoint, authHeader: form.authHeader || null, format: form.format, eventTypes: eventTypes(choice), activity: choice.activity })
    );
    if (!ok) return;
    setAdding(false);
    setForm({ name: "", endpoint: "", authHeader: "", format: "json" });
    setChoice({ scans: true, threats: true, activity: false });
  }

  if (unavailable) return null;
  const nothing = !choice.scans && !choice.threats && !choice.activity;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Monitoring system (SIEM)</CardTitle>
          <CardDescription className="mt-2">Send events to the system your security team already watches. It needs an HTTPS address that accepts posted events.</CardDescription>
        </div>
        {connections && !adding && (
          <Button size="sm" variant="secondary" onClick={() => setAdding(true)}>
            Add a connection
          </Button>
        )}
      </CardHeader>

      {error && <p role="alert" className="mb-3 text-sm text-danger">{error}</p>}
      {note && <p role="status" className="mb-3 text-sm text-neon">{note}</p>}

      {adding && (
        <form onSubmit={add} className="mb-4 space-y-4 rounded-lg border border-cyberborder p-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="siem-name">Name</Label>
              <Input id="siem-name" required maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="siem-format">Format</Label>
              <select id="siem-format" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value as Format })} className="h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext">
                {FORMATS.map((f) => (
                  <option key={f.id} value={f.id}>{f.label}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="siem-endpoint">Address</Label>
            <Input id="siem-endpoint" type="url" required placeholder="https://" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="siem-auth">Authorization header (optional)</Label>
            <Input id="siem-auth" type="password" autoComplete="off" value={form.authHeader} onChange={(e) => setForm({ ...form, authHeader: e.target.value })} aria-describedby="siem-auth-help" />
            <p id="siem-auth-help" className="text-xs text-cybermuted">The whole value, such as &quot;Bearer&quot; and your token. It is stored encrypted and never shown again.</p>
          </div>
          <Choices value={choice} onChange={setChoice} />
          <p className="text-xs text-cybermuted">
            The <Link href="/account/activity" className="text-neon underline">activity log</Link> includes the email addresses of people on your account. It starts from when you turn it on.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={busy !== null || nothing}>{busy === "new" ? "Testing…" : "Test and connect"}</Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setAdding(false)}>Cancel</Button>
          </div>
        </form>
      )}

      {connections === null ? (
        !error && <p className="text-sm text-cybermuted">Loading…</p>
      ) : connections.length === 0 ? (
        !adding && <p className="text-sm text-cybermuted">Nothing is connected yet.</p>
      ) : (
        <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {connections.map((c) => (
            <li key={c.id} className="space-y-3 p-4">
              <div>
                <p className="font-medium text-cybertext [overflow-wrap:anywhere]">{c.name}</p>
                <p className="text-xs text-cybermuted [overflow-wrap:anywhere]">{c.endpoint} ({FORMATS.find((f) => f.id === c.format)?.label})</p>
                <p className="mt-1 text-xs text-cybermuted">{!c.enabled ? "Paused. " : ""}{c.last_sent ? `Last sent ${when(c.last_sent)}.` : "Nothing sent yet."}</p>
                {c.last_error && (
                  <p className="mt-1 text-xs text-danger [overflow-wrap:anywhere]">
                    Last problem: {c.last_error}
                    {c.failing_since && `. Failing since ${when(c.failing_since)}. We try again every 10 minutes or so.`}
                    {c.failing_since && c.activity_from && " The activity log waits and nothing in it is lost."}
                  </p>
                )}
                {!!c.waiting && (
                  <p className="mt-1 text-xs text-cybermuted">
                    {c.waiting === 1 ? "1 scan or alert is" : `${c.waiting.toLocaleString("en-GB")} scans and alerts are`} waiting to be sent. We keep each for 7 days.
                  </p>
                )}
              </div>
              <Choices
                value={chosen(c)}
                disabled={busy !== null}
                onChange={(next) => {
                  const activity = next.activity !== chosen(c).activity;
                  void run(c.id, `Saved for ${c.name}.`, () => call("PATCH", { id: c.id, ...(activity ? { activity: next.activity } : { eventTypes: eventTypes(next) }) }));
                }}
              />
              {changing?.id === c.id && (
                <form
                  className="space-y-3 rounded-lg border border-cyberborder p-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(c.id, `${c.name} is changed. A test event reached it.`, () => call("PATCH", { id: c.id, endpoint: changing.endpoint, authHeader: changing.authHeader || null })).then((ok) => ok && setChanging(null));
                  }}
                >
                  <div className="space-y-1">
                    <Label htmlFor={`siem-endpoint-${c.id}`}>New address</Label>
                    <Input id={`siem-endpoint-${c.id}`} type="url" required value={changing.endpoint} onChange={(e) => setChanging({ ...changing, endpoint: e.target.value })} />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`siem-auth-${c.id}`}>New authorization header</Label>
                    <Input id={`siem-auth-${c.id}`} type="password" autoComplete="off" value={changing.authHeader} onChange={(e) => setChanging({ ...changing, authHeader: e.target.value })} aria-describedby={`siem-auth-help-${c.id}`} />
                    <p id={`siem-auth-help-${c.id}`} className="text-xs text-cybermuted">Enter it again even if it hasn&apos;t changed: we can&apos;t show you the saved one. Left empty, we send none.</p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" size="sm" disabled={busy !== null}>{busy === c.id ? "Testing…" : "Test and save"}</Button>
                    <Button type="button" size="sm" variant="ghost" onClick={() => setChanging(null)}>Cancel</Button>
                  </div>
                </form>
              )}
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run(c.id, `A test event reached ${c.name}.`, () => call("PATCH", { id: c.id, test: true }))}>
                  {busy === c.id && !changing ? "Working…" : "Send a test"}
                </Button>
                {changing?.id !== c.id && (
                  <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => setChanging({ id: c.id, endpoint: c.endpoint, authHeader: "" })}>Change address</Button>
                )}
                <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run(c.id, c.enabled ? `${c.name} is paused.` : `${c.name} is on again.`, () => call("PATCH", { id: c.id, enabled: !c.enabled }))}>
                  {c.enabled ? "Pause" : "Resume"}
                </Button>
                {removing === c.id ? (
                  <>
                    <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run(c.id, `Removed ${c.name}.`, () => call("DELETE", { id: c.id })).then(() => setRemoving(null))}>Yes, remove</Button>
                    <Button size="sm" variant="ghost" onClick={() => setRemoving(null)}>Keep</Button>
                  </>
                ) : (
                  <Button size="sm" variant="ghost" onClick={() => setRemoving(c.id)}>Remove</Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
