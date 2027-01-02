"use client";

// The conversation on an engagement, for the customer and admin screens
// (/api/engagements/<id>/messages, migration 114).
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { AlertRecord } from "@/lib/engagementAlerts";
import type { EngagementMessage } from "@/lib/engagementMessages";
import { formatWhen } from "@/lib/engagementStatus";

const SELECT = "mt-1 block h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";

/** `finding_id`: which finding it is about. `about_gone`: one that is no longer on the list. */
type Shown = EngagementMessage & { finding_id?: string | null; about_gone?: boolean };
type Data = { messages: Shown[]; findings?: Array<{ id: string; title: string; host: string }> | null; alerts: AlertRecord[]; chatAlerts: boolean; closed: boolean };
const EVENT_LABEL: Record<AlertRecord["event"], string> = {
  testing_started: "Testing started", stopped: "Testing stopped", paused: "Testing paused", restarted: "Testing restarted", critical_finding: "Critical finding confirmed", report_published: "Report ready",
  authorise_systems: "Reminder: your permission needed", starting_soon: "Reminder: testing starts soon", testing_ending: "Reminder: testing window closing", retest_planned: "Reminder: retest coming up", retest_ending: "Reminder: retest permission ending", retest_available: "Reminder: a retest can be asked for",
};
const CHANNEL: Record<string, string> = { email: "email", slack: "Slack", teams: "Teams" };

export function MessageThread({ engagementId, accessToken, asTeam = false }: { engagementId: string; accessToken: string; asTeam?: boolean }) {
  const [data, setData] = useState<Data | null>(null);
  const [failed, setFailed] = useState(false);
  const [text, setText] = useState("");
  const [about, setAbout] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const url = `/api/engagements/${engagementId}/messages`;

  const post = useCallback(
    async (body: object): Promise<string | null> => {
      const r = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
      if (r?.ok) return null;
      const answer = (await r?.json().catch(() => null)) as { error?: string } | null;
      return answer?.error ?? "That didn't go through. Try again.";
    },
    [url, accessToken],
  );
  const load = useCallback(async () => {
    const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setFailed(!r?.ok);
    if (!r?.ok) return;
    const got = (await r.json()) as Data;
    setData(got);
    // Whatever is on screen has been read. Anything that arrives after this load
    // stays unread, so the next one still sends an email.
    if (got.messages.some((m) => m.from_team !== asTeam && !m.read_at)) await post({ action: "read", upTo: got.messages.at(-1)!.created_at });
  }, [url, accessToken, asTeam, post]);
  useEffect(() => {
    void load();
  }, [load]);

  async function act(body: object) {
    setBusy(true);
    setError(null);
    const problem = await post(body);
    setError(problem);
    if (!problem) await load();
    setBusy(false);
    return !problem;
  }

  if (!data) return failed ? <p className="text-sm text-cybermuted">Messages couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const id = `message-${asTeam ? "team" : "customer"}`;
  const findings = data.findings ?? [];
  const aboutText = (m: Shown) => {
    const f = findings.find((x) => x.id === m.finding_id);
    return f ? `About: ${f.title} (${f.host})` : m.about_gone ? "About a finding that is no longer listed" : null;
  };
  return (
    <div className="space-y-4">
      {error && (
        <Alert variant="danger" role="alert">
          {error}
        </Alert>
      )}
      {data.messages.length > 0 && (
        <ol className="max-h-96 space-y-2 overflow-y-auto" tabIndex={0} aria-label="Messages">
          {data.messages.map((m) => {
            const own = m.from_team === asTeam;
            return (
              <li key={m.id} className={`rounded-md border border-cyberborder p-3 text-sm ${own ? "ml-6" : "mr-6"}`}>
                <p className="text-xs text-cybermuted">
                  {own ? "You" : asTeam ? "Customer" : "Testing team"} · {formatWhen(m.created_at)}
                  {own && m.read_at ? " · read" : ""}
                </p>
                {aboutText(m) && <p className="break-words text-xs font-medium">{aboutText(m)}</p>}
                <p className="whitespace-pre-wrap break-words">{m.body}</p>
              </li>
            );
          })}
        </ol>
      )}
      {data.closed && <p className="text-sm text-cybermuted">This conversation is closed. Messages are deleted with the evidence, some time after an engagement ends. {asTeam ? "Email the customer if you need them." : "Email us if you need anything."}</p>}
      {!data.closed && (
        <form
          className="space-y-2"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act({ action: "send", body: text, ...(about ? { findingId: about } : {}) })) setText("");
          }}
        >
          {findings.length > 0 && (
            <div>
              <Label htmlFor={`${id}-about`}>What is it about?</Label>
              <select id={`${id}-about`} className={SELECT} value={about} onChange={(e) => setAbout(e.target.value)}>
                <option value="">The test in general</option>
                {findings.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.title} ({f.host})
                  </option>
                ))}
              </select>
            </div>
          )}
          <Label htmlFor={id}>{asTeam ? "Message the customer" : "Message the testing team"}</Label>
          <Textarea id={id} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} />
          <Button type="submit" variant="secondary" disabled={busy || !text.trim()}>
            Send message
          </Button>
        </form>
      )}

      {data.alerts.length > 0 && (
        <div>
          <p className="text-sm font-medium">{asTeam ? "Alerts sent to the customer" : "Alerts we've sent you"}</p>
          <ul className="text-sm text-cybermuted">
            {data.alerts.map((a) => (
              <li key={`${a.event}-${a.created_at}`}>
                {EVENT_LABEL[a.event]}, {formatWhen(a.created_at)}
                {a.sent_to.length > 0 ? `, by ${a.sent_to.map((c) => CHANNEL[c] ?? c).join(" and ")}` : asTeam ? ", not delivered: tell them yourself" : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
      {asTeam ? (
        <p className="text-sm text-cybermuted">Slack and Teams alerts are {data.chatAlerts ? "on" : "off"} (the customer&apos;s choice).</p>
      ) : (
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={data.chatAlerts} disabled={busy} onChange={(e) => void act({ action: "chat_alerts", on: e.target.checked })} />
          <span>
            Also send alerts to the Slack or Teams channel you&apos;ve connected.
            <span className="block text-cybermuted">Everyone in that channel will see that testing is under way. Leave this off if you want to find out whether your team notices the test.</span>
          </span>
        </label>
      )}
    </div>
  );
}
