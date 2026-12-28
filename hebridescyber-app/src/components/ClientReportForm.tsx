"use client";

// When a client's report is emailed, and to whom (/api/clients/:id/report).

import { useState } from "react";
import type { ClientReport } from "@/lib/clientReports";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

type Props = {
  client: { id: string; name: string; report: ClientReport | null };
  /** Null when it worked; otherwise what to tell the person. */
  call: (method: "PUT" | "DELETE", path: string, body?: unknown) => Promise<string | null>;
  close: () => void;
};

export default function ClientReportForm({ client, call, close }: Props) {
  const { report } = client;
  const [frequency, setFrequency] = useState(report?.frequency ?? "monthly");
  const [people, setPeople] = useState(report?.recipients.join("\n") ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(method: "PUT" | "DELETE", body?: unknown) {
    setBusy(true);
    setError(null);
    const problem = await call(method, `/${client.id}/report`, body);
    setBusy(false);
    if (problem) setError(problem);
    else close();
  }

  return (
    <form
      aria-label={`Schedule report for ${client.name}`}
      className="mt-4 space-y-4 border-t border-cyberborder pt-4"
      onSubmit={(e) => {
        e.preventDefault();
        void run("PUT", { frequency, recipients: people.split(/[\s,;]+/).filter(Boolean) });
      }}
    >
      <fieldset>
        <legend className="text-sm font-medium text-cybertext">How often</legend>
        <div className="mt-1 flex flex-wrap gap-x-6">
          {([["weekly", "Every week"], ["monthly", "Every month"]] as const).map(([value, label]) => (
            <label key={value} className="flex min-h-11 items-center gap-2 text-sm text-cybertext">
              <input type="radio" name={`frequency-${client.id}`} className="size-4 accent-neon" checked={frequency === value} onChange={() => setFrequency(value)} />
              {label}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="max-w-md space-y-1">
        <Label htmlFor={`people-${client.id}`}>Who gets it</Label>
        <Textarea id={`people-${client.id}`} rows={3} value={people} onChange={(e) => setPeople(e.target.value)} aria-describedby={`people-help-${client.id}`} autoCapitalize="none" spellCheck={false} required />
        <p id={`people-help-${client.id}`} className="text-xs text-cybermuted">Up to 5 email addresses, one on each line. To check a report before your client sees it, list your own address and forward it.</p>
      </div>
      <p className="max-w-2xl text-sm text-cybermuted">
        {report ? "Changing who gets it doesn't send another report now. " : "The first report goes out within a few hours. "}
        It covers {client.name}&apos;s sites only and carries your branding. The email itself comes from Hebrides Cyber&apos;s address.
      </p>
      {error && <Alert variant="danger" role="alert">{error}</Alert>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={busy}>{report ? "Save" : "Start sending"}</Button>
        <Button variant="secondary" size="sm" onClick={close} disabled={busy}>Cancel</Button>
        {report && <Button variant="secondary" size="sm" onClick={() => void run("DELETE")} disabled={busy}>Stop sending</Button>}
      </div>
    </form>
  );
}
