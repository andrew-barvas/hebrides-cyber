// Tells the owner when one of their own hosts disappears from DNS: a site or
// service taken down by mistake, a record lost in a move, a name let go. Run by
// the discovery sweep (easmPipeline.ts), once per account.
//
// Only hosts the customer accepted as theirs (hostReview.ts), and only public
// DNS lookups: nothing connects to the host. A host counts as gone when the DNS
// itself says there is no address, never because a lookup failed. It must have
// been seen by us before, and still be gone a day after we first noticed.
//
// Sent once each time a host goes. It is recorded as sent only after a channel
// took it, so a run that stops half-way repeats an alert rather than losing it.
// Two sweeps never overlap (the concurrency group in easm-discovery.yml).
import { Resolver } from "node:dns/promises";
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner, type OwnerNotice } from "./attackSurfaceMonitor";
import { isMissingSchemaError } from "./dbErrors";
import { escapeHtml } from "./email";
import { chunk, readAllRows } from "./pagedRead";

const GONE_FOR_MS = 24 * 60 * 60 * 1000;
const AT_ONCE = 20;
const MAX_LISTED = 10;
const COLUMNS = "id, hostname, review_state, dns_answered_at, missing_since, missing_notified_at";

type Row = { id: string; hostname: string; review_state: string; dns_answered_at: string | null; missing_since: string | null; missing_notified_at: string | null };
type Stamps = Partial<Pick<Row, "dns_answered_at" | "missing_since" | "missing_notified_at">>;
type AddressResolver = { resolve4: (host: string) => Promise<string[]>; resolve6: (host: string) => Promise<string[]> };
export type HostLookup = (host: string) => Promise<"yes" | "no" | "unknown">;
export type MissingHostsResult = { checked: number; reported: number; failed: boolean };

/** Is there an address for this name? "no" only when the DNS says so for both kinds. */
export async function inDns(host: string, resolver: AddressResolver = new Resolver({ timeout: 3_000, tries: 2 })): Promise<"yes" | "no" | "unknown"> {
  const ask = (query: Promise<string[]>) =>
    query.then(
      (found) => (found.length > 0 ? "yes" : "no"),
      (err: { code?: string }) => (err.code === "ENOTFOUND" || err.code === "ENODATA" ? "no" : "unknown")
    );
  const answers = await Promise.all([ask(resolver.resolve4(host)), ask(resolver.resolve6(host))]);
  if (answers.includes("yes")) return "yes";
  return answers.includes("unknown") ? "unknown" : "no";
}

export function missingHostsNotice(gone: Array<{ host: string; since: string }>, siteUrl: string): OwnerNotice {
  const title = gone.length === 1 ? `${gone[0].host} has disappeared` : `${gone.length} of your web addresses have disappeared`;
  const intro = `${gone.length === 1 ? "This name no longer leads" : "These names no longer lead"} anywhere in the internet's address book (DNS), so nobody can reach ${gone.length === 1 ? "it" : "them"}.`;
  const why = "If you took it down on purpose, there is one thing to check: if a DNS record still points to a service you have closed, remove it, or someone else may be able to claim the name. If you didn't, check your domain and DNS accounts: a record may have been deleted by mistake, or the domain or the service behind it may have lapsed.";
  const items = gone.slice(0, MAX_LISTED).map((g) => `${g.host}, gone since at least ${g.since.slice(0, 16).replace("T", " ")} UTC`);
  if (gone.length > MAX_LISTED) items.push(`and ${gone.length - MAX_LISTED} more`);
  const dashboardUrl = `${siteUrl}/dashboard/assets`;
  const p = (text: string) => `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;">${escapeHtml(text)}</p>`;
  const html = `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">${escapeHtml(title)}</h2>
      ${p(intro)}
      <ul style="margin:0 0 12px;padding-left:20px;font-size:14px;line-height:1.5;">${items.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>
      ${p(why)}
      <p style="margin:16px 0 0;font-size:13px;"><a href="${dashboardUrl}">See your assets</a></p>
    </div>
  `;
  return { kind: "hosts_gone", title, subject: title, html, lines: [intro, ...items, why], dashboardUrl };
}

/** Checks one account's hosts and sends the alert that is due. Throws when the list can't be read or a change can't be saved. */
export async function checkMissingHosts(supabase: SupabaseClient, ownerId: string, opts: { lookup?: HostLookup; now?: Date; siteUrl?: string } = {}): Promise<MissingHostsResult> {
  const now = opts.now ?? new Date();
  const lookup = opts.lookup ?? ((host) => inDns(host));
  const read = await readAllRows<Row>(() => supabase.from("asset_inventory").select(COLUMNS).eq("owner", ownerId).in("review_state", ["accepted", "rejected"]));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return { checked: 0, reported: 0, failed: false };
    throw new Error(`could not read the hosts: ${read.error.message}`);
  }

  // One host can be found through several of the account's sites, a row for each.
  const hosts = new Map<string, Row[]>();
  for (const row of read.rows) {
    const host = row.hostname.trim().toLowerCase().replace(/\.$/, "");
    if (host && !host.startsWith("*")) hosts.set(host, [...(hosts.get(host) ?? []), row]);
  }
  const mine = [...hosts].filter(([, rows]) => rows.every((r) => r.review_state === "accepted"));

  const stamp = async (rows: Row[], change: Stamps) => {
    for (const ids of chunk(rows.map((r) => r.id))) {
      const { error } = await supabase.from("asset_inventory").update(change).eq("owner", ownerId).in("id", ids);
      if (error) throw new Error(`could not record the check: ${error.message}`);
    }
  };

  const answering: Row[] = [];
  const newlyGone: Row[] = [];
  const due: Array<{ host: string; since: string; rows: Row[] }> = [];
  for (let i = 0; i < mine.length; i += AT_ONCE) {
    await Promise.all(
      mine.slice(i, i + AT_ONCE).map(async ([host, rows]) => {
        const found = await lookup(host);
        if (found === "yes") answering.push(...rows.filter((r) => !r.dns_answered_at || r.missing_since));
        if (found !== "no" || !rows.some((r) => r.dns_answered_at)) return;
        const since = rows.map((r) => r.missing_since).filter((t): t is string => t !== null).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
        newlyGone.push(...rows.filter((r) => !r.missing_since));
        if (since && now.getTime() - Date.parse(since) >= GONE_FOR_MS && !rows.some((r) => r.missing_notified_at)) due.push({ host, since, rows });
      })
    );
  }
  await stamp(answering, { dns_answered_at: now.toISOString(), missing_since: null, missing_notified_at: null });
  await stamp(newlyGone, { missing_since: now.toISOString() });
  if (due.length === 0) return { checked: mine.length, reported: 0, failed: false };

  due.sort((a, b) => a.host.localeCompare(b.host));
  const rows = due.flatMap((d) => d.rows);
  const { owner, email, wants } = await loadOwner(supabase, ownerId);
  const told = { missing_notified_at: now.toISOString() };
  if (!wants("hosts_gone")) {
    // Recorded all the same, so switching the alert on doesn't send old news.
    await stamp(rows, told);
    return { checked: mine.length, reported: 0, failed: false };
  }

  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const sent = await deliverNotice(supabase, owner, email, missingHostsNotice(due, siteUrl)).catch(() => ({ delivered: false }));
  if (!sent.delivered) return { checked: mine.length, reported: 0, failed: true };
  await stamp(rows, told);
  return { checked: mine.length, reported: due.length, failed: false };
}
