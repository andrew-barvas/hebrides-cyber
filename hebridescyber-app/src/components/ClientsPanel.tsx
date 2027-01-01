"use client";

// An agency's clients (/api/clients): who needs help first, which sites are
// theirs, and a report for each. A client is only a label on sites, so nothing
// here gives a client access or touches a scan.

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Building2 } from "lucide-react";
import type { ClientReport, ClientsPage } from "@/lib/clientReports";
import type { ClientSignals } from "@/lib/clientSignals";
import type { ClientSoftware } from "@/lib/softwareListClients";
import type { ClientSummary, SiteSummary } from "@/lib/clients";
import ClientHandover from "@/components/ClientHandover";
import ClientReportForm from "@/components/ClientReportForm";
import LogoPicker from "@/components/LogoPicker";
import { savePortfolioReport } from "@/components/PortfolioReportButton";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

const accountQuery = (account: string) => (account ? `?account=${encodeURIComponent(account)}` : "");
const FAILED = "Something went wrong. Try again.";
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const scoreTone = (score: number | null) => (score === null ? "text-cybermuted" : score >= 80 ? "text-neon" : score >= 50 ? "text-warning" : "text-danger");

type Client = ClientsPage["clients"][number];
type Call = (method: "POST" | "PUT" | "PATCH" | "DELETE", path: string, body?: unknown) => Promise<string | null>;

function urgent(counts: ClientSummary["counts"]): string | null {
  const parts = (["critical", "high"] as const).filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${s}`);
  return parts.length ? parts.join(", ") : null;
}

/** "Emailed every month to 2 people. Next: 4 Feb 2027". */
function reportLine(r: ClientReport, now: Date = new Date()): string {
  const when = !r.nextDue || Date.parse(r.nextDue) <= now.getTime() ? "Next: within a few hours" : `Next: ${day(r.nextDue)}`;
  return `Report emailed every ${r.frequency === "weekly" ? "week" : "month"} to ${plural(r.recipients.length, "person", "people")}. ${when}`;
}

/** "2 parts lists: 3 parts with known flaws, 1 being exploited". Never "no flaws" for a list with no check. */
export function softwareLine(s: ClientSoftware): string {
  const found = s.openParts > 0 ? `${plural(s.openParts, "part")} with known flaws${s.exploited > 0 ? `, ${plural(s.exploited, "flaw")} being exploited` : ""}` : s.notChecked < s.lists ? "no known flaws left to look at" : "";
  const waiting = s.notChecked > 0 ? `${s.notChecked} not checked yet` : "";
  return `${plural(s.lists, "software parts list")}: ${[found, waiting].filter(Boolean).join("; ")}`;
}

/** What is urgent today, in the order the list is sorted by. */
export function signalLines(s: ClientSignals | undefined): { text: string; danger: boolean }[] {
  if (!s) return [];
  const line = (n: number | null, one: string, many: string, danger = true) => (n ? [{ text: `${n} ${n === 1 ? one : many}`, danger }] : []);
  return [
    ...line(s.threats, "exposure to a tracked threat still to fix", "exposures to tracked threats still to fix"),
    ...line(s.certsExpired, "certificate has expired", "certificates have expired"),
    ...line(s.sitesDown, "site is down", "sites are down"),
    ...line(s.overdue, "finding is past its fix deadline", "findings are past their fix deadline"),
    ...line(s.certsExpiring, "certificate expires within 30 days", "certificates expire within 30 days", false),
  ];
}

function SiteLine({ site }: { site: SiteSummary }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 text-sm">
      {site.scanId ? (
        <Link href={`/dashboard/scans/${encodeURIComponent(site.scanId)}`} className="inline-flex min-h-11 min-w-0 items-center break-all text-cybertext underline underline-offset-2 hover:text-neon sm:min-h-0">
          {site.host}
        </Link>
      ) : (
        <span className="min-w-0 break-all text-cybertext">{site.host}</span>
      )}
      <span className="text-xs text-cybermuted">
        {site.completedAt ? `${site.score === null ? "No score" : `${site.score}/100`} · scanned ${day(site.completedAt)}${site.stale ? ", out of date" : ""}` : "Not scanned yet"}
      </span>
    </li>
  );
}

function ClientLogo({ client, token, query, call }: { client: ClientSummary; token: string | null; query: string; call: Call }) {
  const path = `/${client.id}/logo`;
  return (
    <LogoPicker
      url={`/api/clients${path}${query}`}
      logo={client.logo}
      token={token}
      name={`${client.name}'s logo`}
      hint="Goes on their reports, opposite your own."
      save={(dataUrl) => call("PUT", path, { dataUrl })}
      remove={() => call("DELETE", path)}
    />
  );
}

function EditClient({ client, choices, token, account, call, close }: { client: Client; choices: { host: string; now: string | null }[]; token: string | null; account: string; call: Call; close: () => void }) {
  const own = !account;
  const [name, setName] = useState(client.name);
  const [hosts, setHosts] = useState(() => new Set(client.sites.map((s) => s.host)));
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(method: "PATCH" | "DELETE", body?: unknown) {
    setBusy(true);
    setError(null);
    const problem = await call(method, `/${client.id}`, body);
    setBusy(false);
    if (problem) setError(problem);
    else close();
  }
  function toggle(host: string) {
    const next = new Set(hosts);
    if (!next.delete(host)) next.add(host);
    setHosts(next);
  }

  return (
    <form
      aria-label={`Edit ${client.name}`}
      className="mt-4 space-y-4 border-t border-cyberborder pt-4"
      onSubmit={(e) => {
        e.preventDefault();
        void run("PATCH", { name, hosts: [...hosts].sort() });
      }}
    >
      <div className="max-w-sm space-y-1">
        <Label htmlFor={`name-${client.id}`}>Name</Label>
        <Input id={`name-${client.id}`} value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required />
      </div>
      <ClientLogo client={client} token={token} query={accountQuery(account)} call={call} />
      <fieldset>
        <legend className="text-sm font-medium text-cybertext">Their sites</legend>
        {choices.length === 0 ? (
          <p className="mt-1 text-sm text-cybermuted">You have no monitored sites yet. Add them under Assets first.</p>
        ) : (
          <div className="mt-1 grid max-h-72 gap-x-4 overflow-y-auto sm:grid-cols-2">
            {choices.map(({ host, now }) => (
              <label key={host} className="flex min-h-11 items-center gap-2 py-1.5 text-sm text-cybertext">
                <input type="checkbox" className="size-4 shrink-0 accent-neon" checked={hosts.has(host)} onChange={() => toggle(host)} />
                <span className="min-w-0 break-all">
                  {now ? `${host} (now ${now})` : host}
                </span>
              </label>
            ))}
          </div>
        )}
      </fieldset>
      {error && <Alert variant="danger" role="alert">{error}</Alert>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={busy}>Save</Button>
        <Button variant="secondary" size="sm" onClick={close} disabled={busy}>Cancel</Button>
        <Button variant="secondary" size="sm" onClick={() => void run("PATCH", { archived: true })} disabled={busy}>Archive</Button>
        {own && !asking && <Button variant="danger" size="sm" onClick={() => setAsking(true)} disabled={busy}>Delete client</Button>}
      </div>
      {asking && (
        <div className="space-y-2 text-sm text-cybertext">
          <p>This removes {client.name} from your list. Their sites, scans and findings stay, without a client.{client.software && " So do their software parts lists, which everyone on the team can then see."}</p>
          <Button variant="danger" size="sm" aria-label={`Yes, delete ${client.name}`} onClick={() => void run("DELETE")} disabled={busy}>Yes, delete</Button>
        </div>
      )}
    </form>
  );
}

function ClientCard({ client, softwareKnown, choices, token, account, call }: { client: Client; softwareKnown: boolean; choices: { host: string; now: string | null }[]; token: string | null; account: string; call: Call }) {
  const [open, setOpen] = useState<"edit" | "schedule" | "handover" | null>(null);
  const own = !account;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const total = client.sites.length;
  const scanned = total - client.notScanned;
  const worst = urgent(client.counts);

  async function report() {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      await savePortfolioReport(token, client.id, account);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 flex-1 basis-60">
          <h3 className="break-words text-base font-semibold text-cybertext">{client.name}</h3>
          {total === 0 ? (
            <p className="mt-1 text-sm text-cybermuted">No sites yet. Edit this client to choose them.</p>
          ) : (
            <ul className="mt-1 space-y-0.5 text-sm">
              {client.exploited > 0 && <li className="font-medium text-danger">{plural(client.exploited, "finding")} known to be exploited by attackers</li>}
              {signalLines(client.signals).map((l) => <li key={l.text} className={l.danger ? "font-medium text-danger" : "text-warning"}>{l.text}</li>)}
              {worst ? <li className="text-cybertext">{worst}</li> : scanned > 0 && <li className="text-cybertext">No critical or high findings</li>}
              {client.notScanned > 0 && <li className="text-warning">{client.notScanned} of {plural(total, "site")} not scanned yet</li>}
              {client.outOfDate > 0 && <li className="text-warning">{plural(client.outOfDate, "site")} not scanned lately</li>}
            </ul>
          )}
        </div>
        {total > 0 && (
          <p className="sm:text-right">
            <span className={cn("text-3xl font-bold tabular-nums", scoreTone(client.score))}>{client.score ?? "—"}</span>
            <span className="block text-xs text-cybermuted">{client.score === null ? "no score yet" : scanned > 1 ? "average score" : "score"}</span>
          </p>
        )}
      </div>
      {total > 0 && (
        <ul className="mt-3 divide-y divide-cyberborder border-t border-cyberborder">
          {client.sites.map((s) => <SiteLine key={s.host} site={s} />)}
        </ul>
      )}
      {client.software && (
        <Link href={`/dashboard/threats/software?${account ? `account=${encodeURIComponent(account)}&` : ""}client=${client.id}`} className={cn("mt-3 inline-flex min-h-11 items-center text-sm underline underline-offset-2 hover:text-neon sm:min-h-0", client.software.exploited > 0 ? "text-danger" : "text-cybertext")}>
          {softwareLine(client.software)}
        </Link>
      )}
      {!softwareKnown && <p className="mt-3 text-sm text-warning">Their software parts lists couldn&apos;t be read just now.</p>}
      {/* Nothing is sent while there is nothing to say, so don't promise a date. */}
      {client.report && <p className="mt-3 text-sm text-cybermuted">{scanned > 0 ? reportLine(client.report) : "Scheduled report waiting: none of their sites has been scanned yet."}</p>}
      {error && <Alert variant="danger" role="alert" className="mt-3">{error}</Alert>}
      {!open && (
        <div className="mt-4 flex flex-wrap gap-2">
          {total > 0 && (
            <Button variant="secondary" size="sm" onClick={report} disabled={busy || !token} aria-label={`Download report for ${client.name}`}>
              {busy ? "Preparing…" : "↓ Report"}
            </Button>
          )}
          {own && (total > 0 || client.report) && (
            <Button variant="secondary" size="sm" onClick={() => setOpen("schedule")} aria-label={`${client.report ? "Change schedule" : "Schedule report"} for ${client.name}`}>
              {client.report ? "Change schedule" : "Schedule report"}
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={() => setOpen("edit")} aria-label={`Edit ${client.name}`}>Edit</Button>
          {own && <Button variant="secondary" size="sm" onClick={() => setOpen("handover")} aria-label={`Hand over ${client.name}`}>Hand over</Button>}
        </div>
      )}
      {open === "edit" && <EditClient client={client} choices={choices} token={token} account={account} call={call} close={() => setOpen(null)} />}
      {open === "schedule" && <ClientReportForm client={client} call={call} close={() => setOpen(null)} />}
      {open === "handover" && <ClientHandover client={{ id: client.id, name: client.name, hosts: client.sites.map((s) => s.host) }} token={token} finish={(hosts) => call("POST", `/${client.id}/handover`, { hosts })} close={() => setOpen(null)} />}
    </li>
  );
}

function ArchivedClient({ client, token, own, call, bringBack }: { client: ClientsPage["archived"][number]; token: string | null; own: boolean; call: Call; bringBack: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm text-cybertext">
      <div className="min-w-0 flex-1 basis-48 break-words">
        <p>{client.name}</p>
        {client.hosts.length > 0 && <p className="text-warning">Still monitored: {client.hosts.join(", ")}</p>}
      </div>
      <div className="flex flex-wrap gap-2">
        {own && !open && <Button variant="secondary" size="sm" aria-label={`Hand over ${client.name}`} onClick={() => setOpen(true)}>Hand over</Button>}
        <Button variant="secondary" size="sm" aria-label={`Bring back ${client.name}`} onClick={bringBack}>Bring back</Button>
      </div>
      {open && <ClientHandover client={client} token={token} archived finish={(hosts) => call("POST", `/${client.id}/handover`, { hosts })} close={() => setOpen(false)} />}
    </li>
  );
}

/** `account`: an agency whose team you're on. Deleting a client and emailing one are its owner's. */
export default function ClientsPanel({ token, account = "" }: { token: string | null; account?: string }) {
  const query = accountQuery(account);
  const [data, setData] = useState<ClientsPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [addError, setAddError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(`/api/clients${query}`, { headers: { Authorization: `Bearer ${token}` } });
      const body = (await res.json()) as ClientsPage & { error?: string };
      if (!res.ok) throw new Error(body.error);
      setData(body);
      setError(null);
    } catch (err) {
      setError((err as Error).message || FAILED);
    }
  }, [token, query]);
  useEffect(() => {
    void load();
  }, [load]);

  /** Null when it worked and the list is up to date; otherwise what to tell the person. */
  const call: Call = async (method, path, body) => {
    try {
      const res = await fetch(`/api/clients${path}${query}`, {
        method,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      if (!res.ok) return ((await res.json().catch(() => ({}))) as { error?: string }).error ?? FAILED;
    } catch {
      return FAILED;
    }
    await load();
    return null;
  };

  async function add() {
    setBusy(true);
    const problem = await call("POST", "", { name });
    setAddError(problem);
    if (!problem) setName("");
    setBusy(false);
  }

  if (!data) return error ? <Alert variant="danger" role="alert">{error}</Alert> : <Skeleton className="h-48 w-full rounded-xl" />;

  const unread = data.signalsUnread ?? [];
  const choicesFor = (client: ClientSummary) =>
    [
      ...data.clients.flatMap((c) => c.sites.map((s) => ({ host: s.host, now: c.id === client.id ? null : c.name }))),
      ...data.unassigned.map((s) => ({ host: s.host, now: null })),
    ].sort((a, b) => a.host.localeCompare(b.host));

  return (
    <div className="space-y-6">
      {error && <Alert variant="danger" role="alert">{error}</Alert>}
      <form
        className="rounded-xl border border-cyberborder bg-cyberpanel p-5"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <Label htmlFor="new-client">Client name</Label>
        <div className="mt-1 flex flex-wrap gap-2">
          <Input id="new-client" className="min-w-0 flex-1 basis-56" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required />
          <Button type="submit" disabled={busy}>Add client</Button>
        </div>
        <p className="mt-2 text-xs text-cybermuted">{account ? "The account owner and the team's admins and developers see this list." : "You and your team's admins and developers see this list."} The name also goes on their reports. Adding a client doesn&apos;t give them access or tell them.</p>
        {addError && <Alert variant="danger" role="alert" className="mt-3">{addError}</Alert>}
      </form>

      {data.clients.length === 0 ? (
        <EmptyState icon={<Building2 />} title="Add your first client" description="Then choose which of your monitored sites are theirs." />
      ) : (
        <section aria-labelledby="clients-list">
          <h2 id="clients-list" className="mb-3 text-lg font-semibold text-cybertext">Most in need of help first</h2>
          {unread.length > 0 && <p role="status" className="mb-3 text-sm text-warning">We couldn&apos;t check {unread.join(", ")} just now, so a client may need more help than this shows. Refresh to try again.</p>}
          {account && <p className="mb-3 text-sm text-cybermuted">Sites that are down are shown only to the account&apos;s owner.</p>}
          <ul className="space-y-4">
            {data.clients.map((c) => <ClientCard key={c.id} client={c} softwareKnown={data.softwareKnown !== false} choices={choicesFor(c)} token={token} account={account} call={call} />)}
          </ul>
        </section>
      )}

      {data.unassigned.length > 0 && data.clients.length > 0 && (
        <p className="break-words text-sm text-cybermuted">
          {data.unassigned.length === 1 ? "1 site has no client: " : `${data.unassigned.length} sites have no client: `}
          <span className="text-cybertext">{data.unassigned.map((s) => s.host).join(", ")}</span>
        </p>
      )}

      {data.archived.length > 0 && (
        <section aria-labelledby="clients-archived">
          <h2 id="clients-archived" className="mb-2 text-sm font-semibold text-cybertext">Archived</h2>
          <ul className="divide-y divide-cyberborder rounded-xl border border-cyberborder bg-cyberpanel px-4">
            {data.archived.map((c) => (
              <ArchivedClient key={c.id} client={c} token={token} own={!account} call={call} bringBack={() => void call("PATCH", `/${c.id}`, { archived: false }).then(setError)} />
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
