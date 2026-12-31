"use client";

// When an agency stops looking after a client (/api/clients/:id/handover):
// their records to give them, then stopping the scans of their sites. The
// owner's only.

import { useState } from "react";
import type { HandoverFile } from "@/lib/clientHandover";
import { downloadFile } from "@/lib/downloadFile";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

const NOT_PREPARED = "We couldn't prepare that file. Try again in a few minutes.";

/** `client.hosts`: their sites that are still monitored. `finish` answers what went wrong, or null. */
export default function ClientHandover({ client, token, archived = false, finish, close }: { client: { id: string; name: string; hosts: string[] }; token: string | null; archived?: boolean; finish: (hosts: string[]) => Promise<string | null>; close: () => void }) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState<HandoverFile | "finish" | null>(null);
  const [error, setError] = useState<string | null>(null);
  // What the person is shown is what's sent, even if the list reloads underneath.
  const [hosts] = useState(client.hosts);
  const title = `handover-${client.id}`;
  const stopping = hosts.length > 0;

  async function run(what: HandoverFile | "finish", work: () => Promise<string | null>) {
    setBusy(what);
    setError(null);
    const problem = await work().catch(() => NOT_PREPARED);
    setBusy(null);
    setError(problem);
    return problem;
  }
  const download = (file: HandoverFile) =>
    run(file, async () => (token && (await downloadFile(`/api/clients/${client.id}/handover?file=${file}`, token, `${file}.csv`)) ? null : NOT_PREPARED));

  const label = archived ? "Stop monitoring" : stopping ? "Stop monitoring and archive" : "Archive";
  // A long name wouldn't fit a phone's width, so only a screen reader is told it again.
  const yes = archived ? "Yes, stop monitoring" : stopping ? "Yes, stop and archive" : "Yes, archive";

  return (
    <section aria-labelledby={title} className="mt-4 w-full space-y-5 border-t border-cyberborder pt-4 text-sm text-cybertext">
      <h4 id={title} className="break-words font-semibold">Hand over {client.name}</h4>
      <div className="space-y-2">
        <p>Give them their records: every finding on their sites, open and fixed, every finished scan, and the known flaws in software parts lists kept for them. All three open in Excel.</p>
        <p className="text-cybermuted">The findings and parts lists include the reasons your team gave for accepting or dismissing one. Comments and who worked on what are left out.</p>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" size="sm" onClick={() => void download("findings")} disabled={busy !== null || !token}>{busy === "findings" ? "Preparing…" : "Download findings"}</Button>
          <Button variant="secondary" size="sm" onClick={() => void download("scans")} disabled={busy !== null || !token}>{busy === "scans" ? "Preparing…" : "Download scans"}</Button>
          <Button variant="secondary" size="sm" onClick={() => void download("software")} disabled={busy !== null || !token}>{busy === "software" ? "Preparing…" : "Download parts lists"}</Button>
        </div>
      </div>
      {(stopping || !archived) && (
        <div className="space-y-2">
          <p>
            {stopping ? "When you stop looking after them, stop scanning their sites too. That frees their places on your plan." : "When you stop looking after them, archive them. They have no monitored sites to stop."}
          </p>
          {asking ? (
            <>
              {stopping && (
                <p className="break-words">
                  Scheduled scans stop for {hosts.join(", ")}. Any saved sign-ins for them are deleted. Past scans, findings and parts lists stay in your account, and the lists are still checked until you delete them. To start again, add the sites under Assets.
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                <Button variant="danger" size="sm" aria-label={`${yes}${archived ? " for" : ""} ${client.name}`} disabled={busy !== null} onClick={() => void run("finish", () => finish(hosts)).then((problem) => problem === null && close())}>{yes}</Button>
                <Button variant="secondary" size="sm" disabled={busy !== null} onClick={() => setAsking(false)}>Not now</Button>
              </div>
            </>
          ) : (
            <Button variant="secondary" size="sm" disabled={busy !== null} onClick={() => setAsking(true)}>{label}</Button>
          )}
        </div>
      )}
      {error && <Alert variant="danger" role="alert">{error}</Alert>}
      <Button variant="secondary" size="sm" onClick={close} disabled={busy !== null}>Close</Button>
    </section>
  );
}
