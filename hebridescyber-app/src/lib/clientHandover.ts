// When an agency stops looking after a client: their records, as three
// spreadsheets to give them, and stopping work on their sites. The records
// themselves stay in the agency's account. Server-only (service role): every
// read and write here names the account.
//
// The files go to someone outside the account, so they leave out what the
// team wrote for itself (comments, who a finding was given to), and a read
// that fails gives no file, never a short one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { syncMonitoredHosts } from "./assetRegister/store";
import { archiveClient, clientWithHosts, type ClientFailure } from "./clients";
import { csvCell } from "./csv";
import { hostOf } from "./findingLifecycle";
import { effectiveStatus, FINDING_STATUS_LABELS } from "./findingStatus";
import { buildTriageIndex, loadTriageForOwner } from "./findingTriage";
import { buildWorkStatusIndex, loadWorkStatuses } from "./findingWork";
import { CLIENT_LIST_HEADER, clientListRows } from "./softwareListClients";
import { chunk, readAllRows, type ReadError } from "./pagedRead";

export const HANDOVER_FILES = ["findings", "scans", "software"] as const;
export type HandoverFile = (typeof HANDOVER_FILES)[number];

export type ClientRecords = { ok: true; name: string; csv: string; rows: number };

const failed = (e: ReadError): ClientFailure => ({ ok: false, status: 500, error: e.message });
const day = (iso: string | null | undefined) => iso?.slice(0, 10) ?? "";
/** The byte order mark is for Excel, which garbles accents without it. */
const toCsv = (header: string[], rows: string[][]) => `\uFEFF${[header, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n")}\r\n`;

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

type TrackedFinding = { id: string; target_host: string; check_id: string; severity: string; title: string; first_seen_at: string; last_seen_at: string; resolved_at: string | null };

async function findingRows(db: SupabaseClient, ownerId: string, hosts: string[], now: Date): Promise<{ ok: true; rows: string[][] } | ClientFailure> {
  const [triage, work, ...parts] = await Promise.all([
    loadTriageForOwner(db, ownerId),
    loadWorkStatuses(db, ownerId),
    ...chunk(hosts).map((some) =>
      readAllRows<TrackedFinding>(() =>
        db.from("finding_lifecycle").select("id, target_host, check_id, severity, title, first_seen_at, last_seen_at, resolved_at").eq("owner", ownerId).in("target_host", some),
      ),
    ),
  ]);
  if (triage.error) return failed({ message: triage.error });
  if (work.error) return failed({ message: work.error });
  const decisions = buildTriageIndex(triage.rows, now);
  const statuses = buildWorkStatusIndex(work.rows);
  const findings: TrackedFinding[] = [];
  for (const part of parts) {
    if (!part.ok) return failed(part.error);
    findings.push(...part.rows);
  }
  const rank = (f: TrackedFinding) => (SEVERITY_ORDER.indexOf(f.severity) + 6) % 6;
  findings.sort((a, b) => a.target_host.localeCompare(b.target_host) || rank(a) - rank(b) || a.check_id.localeCompare(b.check_id));
  return {
    ok: true,
    rows: findings.map((f) => {
      const decision = decisions.get(f.target_host, f.check_id) ?? null;
      const { status } = effectiveStatus({ lifecycle: f, triage: decision, work: statuses.get(f.target_host, f.check_id) ?? null }, now);
      return [f.target_host, f.severity, f.title, status === "resolved" ? "Fixed" : FINDING_STATUS_LABELS[status], decision?.reason ?? "", day(f.first_seen_at), day(f.last_seen_at), day(f.resolved_at), f.check_id];
    }),
  };
}

async function scanRows(db: SupabaseClient, ownerId: string, hosts: string[]): Promise<{ ok: true; rows: string[][] } | ClientFailure> {
  const theirs = new Set<string | null>(hosts);
  const read = await readAllRows<{ id: string; target_url: string; created_at: string }>(() => db.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed"));
  if (!read.ok) return failed(read.error);
  const scans = read.rows.filter((s) => theirs.has(hostOf(s.target_url))).sort((a, b) => b.created_at.localeCompare(a.created_at));
  const scores = new Map<string, number | null>();
  for (const ids of chunk(scans.map((s) => s.id))) {
    const { data, error } = await db.from("scan_results").select("scan_id, score").in("scan_id", ids);
    if (error) return failed(error);
    for (const r of data as { scan_id: string; score: number | null }[]) scores.set(r.scan_id, r.score);
  }
  return { ok: true, rows: scans.map((s) => [hostOf(s.target_url) ?? "", s.target_url, day(s.created_at), String(scores.get(s.id) ?? "")]) };
}

const HEADERS: Record<HandoverFile, string[]> = {
  findings: ["Site", "Severity", "Finding", "Status", "Reason given", "First seen", "Last seen", "Fixed", "Check"],
  scans: ["Site", "Address", "Scanned", "Score out of 100"],
  software: CLIENT_LIST_HEADER,
};

/** Every finding tracked, or every scan finished, on the sites that are this client's, still monitored or not; or their software parts lists. */
export async function clientRecords(db: SupabaseClient, ownerId: string, clientId: string, file: HandoverFile, now: Date = new Date()): Promise<ClientRecords | ClientFailure> {
  const client = await clientWithHosts(db, ownerId, clientId);
  if (!client.ok) return client;
  const read = file === "findings" ? await findingRows(db, ownerId, client.hosts, now) : file === "scans" ? await scanRows(db, ownerId, client.hosts) : await clientListRows(db, ownerId, client.id, now);
  if (!read.ok) return read;
  return { ok: true, name: client.name, csv: toCsv(HEADERS[file], read.rows), rows: read.rows.length };
}

/**
 * Stops monitoring the client's sites, then archives them. In that order, so a
 * failure leaves them in the list to try again. `shown` is the sites the
 * person agreed to stop: one added since stops nothing.
 */
export async function finishClient(db: SupabaseClient, ownerId: string, clientId: string, shown: string[], now: Date = new Date()): Promise<{ ok: true; name: string; stopped: number } | ClientFailure> {
  const client = await clientWithHosts(db, ownerId, clientId);
  if (!client.ok) return client;
  const targets = await readAllRows<{ id: string; target_url: string }>(() => db.from("monitored_targets").select("id, target_url").eq("owner", ownerId));
  if (!targets.ok) return failed(targets.error);
  const theirs = new Set<string | null>(client.hosts);
  const agreed = new Set<string | null>(shown.map((h) => h.toLowerCase()));
  const stopping = targets.rows.filter((t) => theirs.has(hostOf(t.target_url)));
  if (stopping.some((t) => !agreed.has(hostOf(t.target_url)))) return { ok: false, status: 409, error: "This client's sites have changed. Reload the page and check them again." };

  for (const ids of chunk(stopping.map((t) => t.id))) {
    const { error } = await db.from("monitored_targets").delete().eq("owner", ownerId).in("id", ids);
    if (error) return failed(error);
  }
  const archived = await archiveClient(db, ownerId, client, now);
  if (!archived.ok) return archived;
  const hosts = [...new Set(stopping.map((t) => hostOf(t.target_url)))].filter((h): h is string => h !== null);
  // Best effort, as when one site is removed: the register's daily job catches up.
  if (hosts.length > 0) await syncMonitoredHosts(db, ownerId, hosts).catch(() => false);
  return { ok: true, name: client.name, stopped: hosts.length };
}
