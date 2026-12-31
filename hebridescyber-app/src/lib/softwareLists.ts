// Software parts lists (migration 179): checks each part's exact version
// against OSV.dev, and marks a flaw that is on CISA's exploited list. Server
// only. softwareListParse.ts reads the file.
//
// A check that fails is stored as failed and keeps the last good result. It is
// never "no known flaws". A flaw whose details couldn't be read is still
// listed, without a severity.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner, type OwnerNotice } from "./attackSurfaceMonitor";
import { logAuditEvent } from "./audit";
import { escapeHtml } from "./email";
import { planGate } from "./planAccess";
import { forPublicLog } from "./publicLog";
import { placeFlaws, type FlawStatement } from "./softwareFlawStatements";
import { cveIdsOf, fetchOsvVulnDetails, fixedVersionFromVulns, osvSeverity, queryOsvBatch, type OsvVulnDetail } from "./scanners/osv";
import { loadKev, type KevIndex } from "./scanners/threatIntel";
import type { ParsedSoftwareList, SkippedParts, SoftwareEcosystem, SoftwareListFormat, SoftwarePart } from "./softwareListParse";
import { THREAT_EXPOSURES_TIER } from "./threatWatch/config";

/** What an account can keep. An agency keeps some for each client. */
export const MAX_SOFTWARE_LISTS = 10;
export const MAX_AGENCY_SOFTWARE_LISTS = 50;
/** Uploads and "Check again" together, for one account. */
export const SOFTWARE_CHECK_POLICY = { max: 30, windowSeconds: 3600 };
export const SOFTWARE_LIST_SUMMARY_COLUMNS = "id, name, client_id, format, total_parts, skipped, result, checked_at, check_failed_at, created_at, updated_at";
/** Advisories whose details one check reads. The rest are listed without them. */
const MAX_DETAILS = 400;
const RECHECK_AFTER_HOURS = 20;
const RETRY_AFTER_HOURS = 3;
const MAX_LISTS_PER_RUN = 100;
const MAX_FAILURES_PER_RUN = 3;
/** Parts named in one alert. The rest are counted. */
const MAX_LISTED_PARTS = 10;
const SITE_URL = () => process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export type SoftwareFlaw = { id: string; cves: string[]; severity: "critical" | "high" | "medium" | "low" | null; exploited: boolean; summary: string };
export type AffectedPart = { e: SoftwareEcosystem; n: string; v: string; flaws: string[]; fixed: string | null };
export type SoftwareListResult = {
  checked: number;
  affected: AffectedPart[];
  flaws: Record<string, SoftwareFlaw>;
  /** False when CISA's list couldn't be read, so "exploited" is unknown. */
  exploitedKnown: boolean;
  /** Flaws listed without a severity because their details couldn't be read. */
  withoutDetails: number;
};
export type SoftwareListRow = {
  id: string;
  name: string;
  /** The agency client it is for (softwareListClients.ts), or null. */
  client_id: string | null;
  format: SoftwareListFormat;
  total_parts: number;
  skipped: SkippedParts;
  result: SoftwareListResult | null;
  checked_at: string | null;
  check_failed_at: string | null;
  created_at: string;
  updated_at: string;
};

export type CheckDeps = { queryBatch: typeof queryOsvBatch; fetchDetails: typeof fetchOsvVulnDetails; kev: () => Promise<KevIndex | null> };
const realDeps: CheckDeps = { queryBatch: queryOsvBatch, fetchDetails: fetchOsvVulnDetails, kev: () => loadKev() };

const RANK = { critical: 0, high: 1, medium: 2, low: 3 } as const;

export async function checkSoftwareParts(parts: readonly SoftwarePart[], deps: CheckDeps = realDeps): Promise<{ ok: true; result: SoftwareListResult } | { ok: false; error: string }> {
  const batch = await deps.queryBatch(parts.map((p) => ({ ecosystem: p.e, name: p.n, version: p.v })));
  if (!batch.ok) return { ok: false, error: batch.error };
  const kev = await deps.kev().catch(() => null);
  const ids = [...new Set(batch.vulnIds.flat())].sort();
  const { details } = await deps.fetchDetails(ids.slice(0, MAX_DETAILS));

  const flaws: Record<string, SoftwareFlaw> = {};
  const flawFor = (id: string): SoftwareFlaw => {
    const d = details.get(id);
    const cves = cveIdsOf(d ? [d] : [{ id }]);
    const s = d ? osvSeverity(d) : null;
    return { id, cves, severity: s && s in RANK ? (s as keyof typeof RANK) : null, exploited: cves.some((c) => kev?.has(c)), summary: d?.summary?.slice(0, 200) ?? "" };
  };
  const urgency = (id: string) => (flaws[id].exploited ? -1 : flaws[id].severity ? RANK[flaws[id].severity] : 4);

  const affected: AffectedPart[] = [];
  parts.forEach((p, i) => {
    // A withdrawn advisory no longer claims anything.
    const live = batch.vulnIds[i].filter((id) => !details.get(id)?.withdrawn);
    if (live.length === 0) return;
    for (const id of live) flaws[id] ??= flawFor(id);
    const known = live.map((id) => details.get(id));
    const fixed = known.every(Boolean) ? fixedVersionFromVulns(known as OsvVulnDetail[], p.e, p.n, p.v) : null;
    affected.push({ ...p, flaws: [...live].sort((a, b) => urgency(a) - urgency(b) || a.localeCompare(b)), fixed });
  });
  affected.sort((a, b) => urgency(a.flaws[0]) - urgency(b.flaws[0]) || a.n.localeCompare(b.n) || a.v.localeCompare(b.v));
  return { ok: true, result: { checked: parts.length, affected, flaws, exploitedKnown: kev !== null, withoutDetails: Object.keys(flaws).filter((id) => !details.has(id)).length } };
}

const exploitedIn = (result: SoftwareListResult) => Object.values(result.flaws).filter((f) => f.exploited).map((f) => f.id);

/**
 * Checks one stored list and saves the outcome. `seen`: someone is looking at
 * the page, so what it finds needs no alert.
 */
export async function checkAndSave(supabase: SupabaseClient, list: { id: string; owner: string; components: SoftwarePart[] }, now: Date, deps?: CheckDeps, seen = true): Promise<{ row: SoftwareListRow | null; failed: string | null; error: { message: string } | null }> {
  const checked = await checkSoftwareParts(list.components, deps);
  const at = now.toISOString();
  const { data, error } = await supabase
    .from("software_lists")
    .update(checked.ok ? { result: checked.result, checked_at: at, check_failed_at: null, ...(seen && checked.result.exploitedKnown && { told_flaws: exploitedIn(checked.result) }) } : { check_failed_at: at })
    .eq("id", list.id)
    .eq("owner", list.owner)
    .select(SOFTWARE_LIST_SUMMARY_COLUMNS)
    .maybeSingle();
  return { row: (data as unknown as SoftwareListRow | null) ?? null, failed: checked.ok ? null : checked.error, error };
}

/** The alert for exploited flaws the owner hasn't been told about. Pure. */
export function softwareFlawNotice(list: Pick<SoftwareListRow, "name">, result: SoftwareListResult, fresh: readonly string[], siteUrl: string): OwnerNotice {
  const parts = result.affected.filter((a) => a.flaws.some((id) => fresh.includes(id)));
  const lines = parts.slice(0, MAX_LISTED_PARTS).map((a) => {
    const names = a.flaws.filter((id) => fresh.includes(id)).map((id) => result.flaws[id].cves[0] ?? id);
    return `${a.n} ${a.v}: ${names.join(", ")}${a.fixed ? `. Fixed in ${a.fixed}` : ""}`;
  });
  if (parts.length > lines.length) lines.push(`…and ${parts.length - lines.length} more parts, listed on the page`);
  const title = `Now used in attacks: ${fresh.length === 1 ? "a flaw" : `${fresh.length} flaws`} in ${list.name}`;
  const dashboardUrl = `${siteUrl}/dashboard/threats/software`;
  const html =
    `<p>CISA lists ${fresh.length === 1 ? "this flaw" : "these flaws"} as used in real attacks, and the parts list you uploaded as ${escapeHtml(list.name)} has the affected version${parts.length === 1 ? "" : "s"}.</p>` +
    `<ul>${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>` +
    `<p>Having the version doesn't prove your software can be attacked through it. Update it, or ask whoever supplies the software when they will.</p>` +
    `<p><a href="${escapeHtml(dashboardUrl)}">See the list</a></p>` +
    `<p style="color:#666;font-size:12px">You can switch this off under Integrations, in your email settings. If you've updated the software since, upload its new parts list.</p>`;
  return { kind: "software_flaws", subject: title, html, title, lines, dashboardUrl };
}

/**
 * Tells the owner straight away about a check they weren't watching: a build's
 * or a teammate's. It can't wait for the daily recheck, as a list checked every
 * day by someone else never gets old enough for one. An alert that can't be
 * sent is left for the next check, and never fails the request.
 */
export async function tellOwnerNow(supabase: SupabaseClient, list: { id: string; owner: string }, row: SoftwareListRow, { deliver = deliverNotice, siteUrl = SITE_URL() }: { deliver?: typeof deliverNotice; siteUrl?: string } = {}): Promise<void> {
  try {
    // Read after the check, so what someone else has just told them counts.
    const told = await supabase.from("software_lists").select("told_flaws").eq("id", list.id).maybeSingle();
    if (told.error) throw new Error(told.error.message);
    const sent = await tellOwner(supabase, { ...list, told_flaws: (told.data as { told_flaws: string[] | null } | null)?.told_flaws ?? null }, row, { deliver, siteUrl });
    for (const e of sent.errors) console.warn(`[software lists] alert: ${forPublicLog(e)}`);
  } catch (err) {
    console.warn(`[software lists] alert: ${forPublicLog((err as Error).message)}`);
  }
}

/** Tells the owner about exploited flaws that are new to them. Kept for the next check if no channel takes it. */
async function tellOwner(supabase: SupabaseClient, list: { id: string; owner: string; told_flaws: string[] | null }, row: SoftwareListRow, opts: { deliver: typeof deliverNotice; siteUrl: string }): Promise<{ sent: boolean; errors: string[] }> {
  const told = list.told_flaws ?? [];
  const fresh = row.result ? exploitedIn(row.result).filter((id) => !told.includes(id)) : [];
  if (!row.result || fresh.length === 0) return { sent: false, errors: [] };
  const { owner, email, wants } = await loadOwner(supabase, list.owner);
  const on = wants("software_flaws");
  // Claimed before sending, so two runs can't both send it.
  const claim = await supabase.from("software_lists").update({ told_flaws: [...told, ...fresh] }).eq("id", list.id).eq("checked_at", row.checked_at).select("id");
  if (claim.error) return { sent: false, errors: [claim.error.message] };
  if (!claim.data?.length || !on) return { sent: false, errors: [] };
  const got = await opts.deliver(supabase, owner, email, softwareFlawNotice(row, row.result, fresh, opts.siteUrl)).catch((err: Error) => ({ delivered: false, errors: [err.message] }));
  if (got.delivered) return { sent: true, errors: got.errors };
  const undo = await supabase.from("software_lists").update({ told_flaws: told }).eq("id", list.id).eq("checked_at", row.checked_at);
  return { sent: false, errors: [...got.errors, ...(undo.error ? [`an alert that wasn't sent is marked as sent: ${undo.error.message}`] : [])] };
}

/** The account's lists, by name. As many as any plan allows: one that has left Agency still sees all it has. */
export async function loadSoftwareLists(supabase: SupabaseClient, owner: string): Promise<{ lists: SoftwareListRow[]; error: { message: string } | null }> {
  const { data, error } = await supabase.from("software_lists").select(SOFTWARE_LIST_SUMMARY_COLUMNS).eq("owner", owner).order("name", { ascending: true }).limit(MAX_AGENCY_SOFTWARE_LISTS);
  return { lists: (data ?? []) as unknown as SoftwareListRow[], error };
}

/** How many lists the account can keep, or null when its plan couldn't be read. */
export async function softwareListLimit(supabase: SupabaseClient, owner: string): Promise<number | null> {
  const agency = await planGate(supabase, owner, "agency");
  return agency === "error" ? null : agency === "ok" ? MAX_AGENCY_SOFTWARE_LISTS : MAX_SOFTWARE_LISTS;
}

export type SaveOutcome = { ok: true; row: SoftwareListRow } | { ok: false; reason: "limit"; error: string } | { ok: false; reason: "failed"; error: { message: string } };

/**
 * Saves a list, replacing the owner's one of the same name, and checks it
 * straight away. A check that fails is said to have failed on the row.
 *
 * The owner on the page is looking at the result, so it needs no alert, and a
 * replaced list starts again. When a build or a teammate (`actorId`) sent it,
 * an exploited flaw is alerted now, and what the owner has been told is kept,
 * so the next one doesn't tell them again.
 */
export async function saveSoftwareList(
  supabase: SupabaseClient,
  input: { owner: string; actorId?: string; name: string; via: "page" | "api"; list: ParsedSoftwareList },
  opts: { now?: Date; deps?: CheckDeps; deliver?: typeof deliverNotice; siteUrl?: string } = {}
): Promise<SaveOutcome> {
  const { owner, actorId = owner, name, via, list } = input;
  const seen = via === "page" && actorId === owner;
  const { now = new Date(), deliver = deliverNotice, siteUrl = SITE_URL() } = opts;
  const existing = await supabase.from("software_lists").select("id, name").eq("owner", owner);
  if (existing.error) return { ok: false, reason: "failed", error: existing.error };
  const names = ((existing.data ?? []) as Array<{ name: string }>).map((l) => l.name);
  const replaced = names.includes(name);
  if (!replaced && names.length >= MAX_SOFTWARE_LISTS) {
    const most = await softwareListLimit(supabase, owner);
    if (most === null) return { ok: false, reason: "failed", error: { message: "plan check failed" } };
    if (names.length >= most) return { ok: false, reason: "limit", error: `You can keep up to ${most} lists. Delete one you no longer need first.` };
  }

  // A replaced list's old result was about other parts, so it goes.
  const saved = await supabase
    .from("software_lists")
    .upsert(
      { owner, name, format: list.format, components: list.parts, total_parts: list.total, skipped: list.skipped, result: null, checked_at: null, check_failed_at: null, ...(seen && { told_flaws: [] }), updated_at: now.toISOString() },
      { onConflict: "owner,name" }
    )
    .select("id")
    .single();
  if (saved.error) return { ok: false, reason: "failed", error: saved.error };
  const id = (saved.data as { id: string }).id;
  await logAuditEvent(supabase, {
    actorId,
    ownerId: owner,
    action: replaced ? "software_list.replaced" : "software_list.created",
    resourceType: "software_list",
    resourceId: id,
    metadata: { name, parts: list.parts.length, ...(via === "api" && { via }) },
  });

  const checked = await checkAndSave(supabase, { id, owner, components: list.parts }, now, opts.deps, seen);
  if (checked.failed) console.warn(`[software lists] check failed: ${checked.failed}`);
  if (checked.error || !checked.row) return { ok: false, reason: "failed", error: checked.error ?? { message: "the list went missing" } };
  if (!seen && !checked.failed) await tellOwnerNow(supabase, { id, owner }, checked.row, { deliver, siteUrl });
  return { ok: true, row: checked.row };
}

/**
 * A list as /api/v1 answers it. Whatever isn't known is null, never 0 or an
 * empty list. The counts leave out flaws the account has said don't affect it,
 * which are counted in set_aside and still listed, with what was said.
 */
export function apiSoftwareList(row: SoftwareListRow, statements: readonly FlawStatement[], now: Date = new Date()) {
  const { result, skipped } = row;
  const placed = result && placeFlaws(row.id, result, statements, now);
  const reasons = { no_package_url: skipped.unidentified ?? 0, no_version: skipped.noVersion ?? 0, unsupported_source: skipped.unsupported ?? 0, over_limit: skipped.overLimit ?? 0 };
  const flaws = result && placed ? [...placed.counted].map((id) => result.flaws[id]) : [];
  const count = (severity: SoftwareFlaw["severity"]) => flaws.filter((f) => f.severity === severity).length;
  return {
    id: row.id,
    name: row.name,
    format: row.format,
    status: row.check_failed_at ? ("check_failed" as const) : result ? ("checked" as const) : ("not_checked" as const),
    checked_at: row.checked_at,
    check_failed_at: row.check_failed_at,
    updated_at: row.updated_at,
    parts: {
      total: row.total_parts,
      checked: result?.checked ?? 0,
      couldnt_check: result ? Object.values(reasons).reduce((a, b) => a + b, 0) : row.total_parts,
      couldnt_check_reasons: reasons,
    },
    flaws: result && {
      total: flaws.length,
      critical: count("critical"),
      high: count("high"),
      medium: count("medium"),
      low: count("low"),
      unknown_severity: count(null),
      exploited: result.exploitedKnown ? flaws.filter((f) => f.exploited).length : null,
      set_aside: placed?.setAside.length ?? 0,
    },
    affected:
      result &&
      result.affected.map((a) => ({
        ecosystem: a.e,
        name: a.n,
        version: a.v,
        fixed_version: a.fixed,
        flaws: a.flaws.map((id) => {
          const f = result.flaws[id];
          const said = placed?.place(a, id);
          return {
            id, cve_ids: f.cves, severity: f.severity, exploited: result.exploitedKnown ? f.exploited : null, summary: f.summary,
            not_affected: said?.statement ? { counts: said.state !== "set_aside", state: said.state, justification: said.statement.justification, detail: said.statement.detail, review_on: said.statement.review_on } : null,
          };
        }),
      })),
  };
}

/**
 * Checks every list again about once a day, from the Threat Watch run. An
 * account whose plan no longer covers it is left as it was. Stops after a few
 * failures, as OSV.dev is then likely to be down for all of them.
 */
export async function recheckSoftwareLists(supabase: SupabaseClient, opts: { now?: Date; deps?: CheckDeps; deliver?: typeof deliverNotice; siteUrl?: string } = {}): Promise<{ checked: number; failed: number; told: number; errors: string[] }> {
  const { now = new Date(), deliver = deliverNotice, siteUrl = SITE_URL() } = opts;
  const out = { checked: 0, failed: 0, told: 0, errors: [] as string[] };
  const before = (hours: number) => new Date(now.getTime() - hours * 3_600_000).toISOString();
  const due = await supabase
    .from("software_lists")
    .select("id, owner, checked_at, check_failed_at")
    .or(`checked_at.is.null,checked_at.lt.${before(RECHECK_AFTER_HOURS)}`)
    .order("checked_at", { ascending: true, nullsFirst: true })
    .limit(MAX_LISTS_PER_RUN);
  if (due.error) {
    out.errors.push(`could not read the software lists: ${due.error.message}`);
    return out;
  }
  const plans = new Map<string, boolean>();
  for (const l of (due.data ?? []) as Array<{ id: string; owner: string; check_failed_at: string | null }>) {
    if (l.check_failed_at && Date.parse(l.check_failed_at) > now.getTime() - RETRY_AFTER_HOURS * 3_600_000) continue;
    if (!plans.has(l.owner)) plans.set(l.owner, (await planGate(supabase, l.owner, THREAT_EXPOSURES_TIER)) === "ok");
    if (!plans.get(l.owner)) continue;
    const full = await supabase.from("software_lists").select("components, told_flaws").eq("id", l.id).maybeSingle();
    if (full.error) {
      out.errors.push(`could not read a software list: ${full.error.message}`);
      continue;
    }
    if (!full.data) continue; // deleted meanwhile
    const stored = full.data as { components: SoftwarePart[]; told_flaws: string[] | null };
    const saved = await checkAndSave(supabase, { ...l, components: stored.components }, now, opts.deps, false);
    if (saved.error) out.errors.push(`could not save a software list's check: ${saved.error.message}`);
    if (saved.failed) {
      out.failed++;
      if (out.failed >= MAX_FAILURES_PER_RUN) {
        out.errors.push(`stopped after ${out.failed} failed software list checks: ${saved.failed}`);
        break;
      }
      continue;
    }
    out.checked++;
    if (!saved.row) continue;
    try {
      const told = await tellOwner(supabase, { ...l, told_flaws: stored.told_flaws }, saved.row, { deliver, siteUrl });
      if (told.sent) out.told++;
      out.errors.push(...told.errors.map(forPublicLog));
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}
