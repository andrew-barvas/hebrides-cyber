// Kit Watch: the I/O half. Re-checks every Pro customer's declared kit
// against the whole KEV list (through the CPE → CVE index) and endoflife.date,
// records KEV matches in the emerging_threat_alerts ledger, and alerts the
// owner about anything new. Run every 6 hours after the emerging-threat check
// by src/scripts/check-emerging-threats.ts; the API route runs the same
// evaluation for one item when it is saved, so the customer sees the answer
// straight away.
//
// Rules this module keeps (as emergingThreatAlerts.ts does):
//   - A failed lookup is never "not affected". An item whose check couldn't run
//     keeps its alerts; only a completed check clears one (cleared_at), and a
//     cleared alert keeps the customer's patch evidence.
//   - An alert or end-of-life notice is marked notified only after a channel
//     delivered it. One the customer saw on screen when saving the item counts
//     as seen and is not sent again.
//   - Before migration 088 every read answers "missing table"; the job then
//     does nothing and says so.
import { sendTracked, type ChatChannel } from "../chatAlertHealth";
import { keepChatAlert } from "../chatWaiting";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createCveIndex, type CveIndexStore } from "../cveIndex";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml, sendEmail } from "../email";
import {
  KIT_WATCH_PATH,
  channelsFor,
  kitAlertHost,
  loadEligibleOwners,
  recordAndNotify,
  ledgerRow,
  type AlertItem,
  type OwnerContext,
} from "../emergingThreatAlerts";
import { sendTeamsNotice, teamsNoticeMessage } from "../msTeams";
import { planIncludes } from "../planAccess";
import { fetchEolProduct as realFetchEol, type EolEntry } from "../scanners/endOfLife";
import type { KevIndex } from "../scanners/threatIntel";
import { sendSlackNotice, slackNoticeMessage } from "../slack";
import { KIT_WATCH_TIER } from "./tier";
import { countingStore, evaluateKitItem, kitItemName, kitProductName, type KitEolState, type KitEvaluation, type KitItem } from "./evaluate";
import { recordNotice } from "../notices";

export { KIT_WATCH_TIER };
/** Items per account. */
export const MAX_KIT_ITEMS = 200;

export const KIT_ITEM_COLUMNS =
  "id, owner, catalogue_id, other_name, label, model, version, quantity, notes, created_at, updated_at, version_updated_at, check_status, check_note, checked_at, eol, eol_notified_at";

export type KitItemRow = KitItem & {
  quantity: number;
  notes: string | null;
  created_at: string;
  updated_at: string;
  version_updated_at: string | null;
  check_status: string;
  check_note: string | null;
  checked_at: string | null;
  eol: KitEolState | null;
  eol_notified_at: string | null;
};

export type KitDeps = {
  /** Null when the KEV feed couldn't be read: nothing is checked. */
  kev: KevIndex | null;
  /** Throws when the index store can't be opened; the items are then "error". */
  openIndexStore: () => Promise<CveIndexStore>;
  fetchEolProduct?: (product: string) => Promise<EolEntry[] | null>;
  now: Date;
};

/** Opens the index once per run (or per request); null when it can't be. */
export async function evaluatorFor(deps: KitDeps) {
  let index: { cveIndex: ReturnType<typeof createCveIndex>; criteriaCount: (v: string, p: string) => Promise<number> } | null = null;
  try {
    const counting = countingStore(await deps.openIndexStore());
    index = { cveIndex: createCveIndex(counting.store, { now: deps.now }), criteriaCount: counting.criteriaCount };
  } catch {
    index = null;
  }
  return (item: KitItem) =>
    evaluateKitItem(item, {
      cveIndex: index?.cveIndex ?? null,
      criteriaCount: index?.criteriaCount ?? null,
      kev: deps.kev!,
      fetchEolProduct: deps.fetchEolProduct ?? realFetchEol,
      now: deps.now,
    });
}

/** The ledger's view of an evaluation's KEV matches. */
export function kitAlertItems(item: KitItem, ev: KitEvaluation, now: Date): AlertItem[] {
  const product = kitProductName(item);
  const name = kitItemName(item);
  return ev.matches.map((m) => ({
    host: kitAlertHost(item.id),
    scanId: null,
    scannedAt: now.toISOString(),
    match: {
      cveId: m.cveId,
      tech: `kit:${item.id}`,
      product,
      detectedVersion: item.version,
      packagedBy: null,
      tier: m.tier,
      reason: m.reason,
    },
    kev: { cveId: m.cveId, vendorProject: null, product: null, vulnerabilityName: m.vulnerabilityName, dateAdded: m.dateAdded ?? now.toISOString().slice(0, 10), ransomware: m.ransomware },
    kit: { itemId: item.id, name, catalogueId: item.catalogue_id },
  }));
}

/** A notice covers the version it was sent about: moving to another that has also ended is news. */
export function eolNoticeDue(item: Pick<KitItemRow, "eol" | "eol_notified_at">, eol: KitEolState | null | undefined): boolean {
  if (eol?.state !== "unsupported") return false;
  return !item.eol_notified_at || (item.eol !== null && (item.eol.state !== "unsupported" || item.eol.cycle !== eol.cycle));
}

/** Writes an evaluation's outcome onto the item, and clears alerts a completed check no longer finds. */
export async function saveKitEvaluation(supabase: SupabaseClient, item: KitItemRow, ev: KitEvaluation, now: Date): Promise<string | null> {
  const update: Record<string, unknown> = { check_status: ev.status, check_note: ev.note, checked_at: now.toISOString() };
  if (ev.eol !== undefined) update.eol = ev.eol;
  if (item.eol_notified_at && ev.eol && (ev.eol.state !== "unsupported" || eolNoticeDue(item, ev.eol))) update.eol_notified_at = null;
  const { error } = await supabase.from("kit_items").update(update).eq("id", item.id).eq("owner", item.owner);
  if (error) return `item ${item.id}: could not save its check: ${error.message}`;

  // Only a completed check clears, and only an alert raised against an
  // earlier version: a brand-new KEV entry matched straight from NVD may not
  // be in the nightly index yet, and must not read as fixed meanwhile.
  if (ev.status !== "checked") return null;
  const stillMatched = new Set(ev.matches.map((m) => m.cveId));
  const { data: known, error: openError } = await supabase
    .from("emerging_threat_alerts")
    .select("id, cve_id, detected_version, patched_on, cleared_at")
    .eq("owner", item.owner)
    .eq("kit_item_id", item.id);
  if (openError) return `item ${item.id}: could not read its alerts: ${openError.message}`;
  const alerts = (known ?? []) as Array<{ id: string; cve_id: string; detected_version: string | null; patched_on: string | null; cleared_at: string | null }>;

  // "Updated on" is the customer's word, and it stands until they give a new
  // version that we can see still has the flaw.
  const affected = new Set(ev.matches.filter((m) => m.tier === "affected").map((m) => m.cveId));
  const disproved = item.version ? alerts.filter((r) => r.patched_on && affected.has(r.cve_id) && r.detected_version !== item.version).map((r) => r.id) : [];
  if (disproved.length > 0) {
    const { error: reopenError } = await supabase.from("emerging_threat_alerts").update({ patched_on: null, resolution_note: null, resolved_at: null, resolved_by: null }).in("id", disproved);
    if (reopenError) return `item ${item.id}: could not reopen alerts: ${reopenError.message}`;
  }

  const ids = alerts.filter((r) => !r.cleared_at && !stillMatched.has(r.cve_id) && r.detected_version !== item.version).map((r) => r.id);
  if (ids.length === 0) return null;
  const { error: clearError } = await supabase.from("emerging_threat_alerts").update({ cleared_at: now.toISOString() }).in("id", ids);
  return clearError ? `item ${item.id}: could not clear resolved alerts: ${clearError.message}` : null;
}

/**
 * For the API route: records the matches the customer is looking at, already
 * marked notified, so the job doesn't email what they just saw.
 */
export async function recordSeenKitAlerts(supabase: SupabaseClient, item: KitItemRow | KitItem, ev: KitEvaluation, now: Date): Promise<string | null> {
  const items = kitAlertItems(item, ev, now);
  if (items.length > 0) {
    const { error } = await supabase.from("emerging_threat_alerts").upsert(items.map((i) => ledgerRow(item.owner, i)), { onConflict: "owner,target_host,cve_id" });
    if (error) return `item ${item.id}: could not record alerts: ${error.message}`;
    const { error: stampError } = await supabase
      .from("emerging_threat_alerts")
      .update({ notified_at: now.toISOString() })
      .eq("owner", item.owner)
      .eq("kit_item_id", item.id)
      .is("notified_at", null);
    if (stampError) return `item ${item.id}: could not mark alerts seen: ${stampError.message}`;
  }
  if (ev.eol?.state === "unsupported") {
    await supabase.from("kit_items").update({ eol_notified_at: now.toISOString() }).eq("id", item.id).is("eol_notified_at", null);
  }
  return null;
}

// ---- End-of-life notices ---------------------------------------------------------------

export type EolNotice = { item: KitItemRow; eol: KitEolState };

const formatDate = (iso: string) => new Date(`${iso.slice(0, 10)}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export function eolNoticeLine(n: EolNotice): string {
  return `${kitItemName(n.item)} (${kitProductName(n.item)}, ${n.eol.cycle}) stopped getting security updates${n.eol.eolDate ? ` on ${formatDate(n.eol.eolDate)}` : ""}.`;
}

export const EOL_NOTICE_STEPS = [
  "Plan to replace or upgrade it: new flaws in it will never be fixed.",
  "Until then, keep it off the internet and away from your most sensitive data.",
  "Cyber Essentials does not allow unsupported software, so this needs doing before you apply.",
];

export function buildEolEmail(notices: EolNotice[], siteUrl: string): { subject: string; html: string } {
  const subject =
    notices.length === 1 ? `${kitItemName(notices[0].item)} no longer gets security updates` : `${notices.length} items of your office kit no longer get security updates`;
  const sections = notices
    .map((n) => {
      const steps = EOL_NOTICE_STEPS.map((s) => `<li style="margin:0 0 4px;">${escapeHtml(s)}</li>`)
        .join("");
      return `
      <div style="border:1px solid #e5e7eb;border-radius:8px;padding:16px;margin:0 0 16px;">
        <p style="margin:0 0 8px;font-size:14px;line-height:1.5;">${escapeHtml(eolNoticeLine(n))}</p>
        <ol style="margin:0;padding-left:20px;font-size:14px;line-height:1.5;">${steps}</ol>
      </div>`;
    })
    .join("");
  const html = `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">End of support: office kit</h2>
      <p style="margin:0 0 16px;color:#4b5563;font-size:14px;line-height:1.5;">
        We check the kit you listed in Kit Watch against the vendors' published support dates (from endoflife.date).
      </p>
      ${sections}
      <p style="margin:0;font-size:13px;"><a href="${siteUrl}${KIT_WATCH_PATH}">Open Kit Watch</a></p>
    </div>`;
  return { subject, html };
}

async function deliverEolNotices(supabase: SupabaseClient, owner: OwnerContext, notices: EolNotice[], siteUrl: string): Promise<{ delivered: boolean; errors: string[] }> {
  const errors: string[] = [];
  let delivered = false;
  const { data: user, error: userError } = await supabase.from("users").select("email").eq("id", owner.ownerId).maybeSingle();
  if (userError) {
    errors.push(`could not read the email address of owner ${owner.ownerId}: ${userError.message}`);
  } else if (user?.email) {
    const { subject, html } = buildEolEmail(notices, siteUrl);
    const sent = await sendEmail({ to: user.email as string, subject, html });
    if (sent.ok) delivered = true;
    else errors.push(`end-of-life email to owner ${owner.ownerId} failed: ${sent.error}`);
  } else {
    errors.push(`owner ${owner.ownerId} has no email address on file`);
  }
  const title = "Hebrides Cyber: office kit that no longer gets security updates";
  const lines = notices.map(eolNoticeLine);
  const channels = channelsFor(owner);
  const refused: Array<[ChatChannel, object]> = [];
  if (channels.slack) {
    try {
      await sendTracked(supabase, owner.ownerId, "slack", () => sendSlackNotice(owner.slackWebhookUrl!, title, lines, `${siteUrl}${KIT_WATCH_PATH}`), { triedAgain: true });
      delivered = true;
    } catch (err) {
      refused.push(["slack", slackNoticeMessage(title, lines, `${siteUrl}${KIT_WATCH_PATH}`)]);
      errors.push(`Slack end-of-life notice for owner ${owner.ownerId} failed: ${(err as Error).message}`);
    }
  }
  if (channels.teams) {
    try {
      await sendTracked(supabase, owner.ownerId, "teams", () => sendTeamsNotice(owner.teamsWebhookUrl!, title, lines, `${siteUrl}${KIT_WATCH_PATH}`), { triedAgain: true });
      delivered = true;
    } catch (err) {
      refused.push(["teams", teamsNoticeMessage(title, lines, `${siteUrl}${KIT_WATCH_PATH}`)]);
      errors.push(`Teams end-of-life notice for owner ${owner.ownerId} failed: ${(err as Error).message}`);
    }
  }
  if (delivered) {
    // One no channel took is sent again by the next run.
    for (const [channel, message] of refused) await keepChatAlert(supabase, owner.ownerId, channel, message);
    await recordNotice(supabase, { owner: owner.ownerId, kind: "kit-watch", title: buildEolEmail(notices, siteUrl).subject, path: KIT_WATCH_PATH });
  }
  return { delivered, errors };
}

// ---- The run ----------------------------------------------------------------------------

export type KitRunOptions = { dryRun?: boolean; siteUrl?: string; log?: (line: string) => void };

export type KitRunSummary = {
  ownersChecked: number;
  itemsChecked: number;
  byStatus: Record<string, number>;
  kevMatches: number;
  notified: number;
  eolNotified: number;
  migrationPending: boolean;
  errors: string[];
};

export function kitWatchAllowed(owner: OwnerContext): boolean {
  return owner.isAdmin || (owner.status === "active" && planIncludes(owner.plan, KIT_WATCH_TIER));
}

export async function runKitWatchCheck(supabase: SupabaseClient, deps: KitDeps, opts: KitRunOptions = {}): Promise<KitRunSummary> {
  const log = opts.log ?? (() => {});
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const now = deps.now;
  const summary: KitRunSummary = { ownersChecked: 0, itemsChecked: 0, byStatus: {}, kevMatches: 0, notified: 0, eolNotified: 0, migrationPending: false, errors: [] };
  if (!deps.kev) {
    summary.errors.push("CISA KEV feed could not be read — no kit was checked");
    return summary;
  }

  const owners = (await loadEligibleOwners(supabase)).filter(kitWatchAllowed);
  let evaluate: Awaited<ReturnType<typeof evaluatorFor>> | null = null;

  for (const owner of owners) {
    const { data, error } = await supabase.from("kit_items").select(KIT_ITEM_COLUMNS).eq("owner", owner.ownerId).limit(MAX_KIT_ITEMS);
    if (error) {
      if (isMissingSchemaError(error)) {
        summary.migrationPending = true;
        log("kit_items does not exist yet (migration 088 pending) — Kit Watch did nothing.");
        return summary;
      }
      summary.errors.push(`owner ${owner.ownerId}: could not load kit items: ${error.message}`);
      continue;
    }
    const items = (data ?? []) as KitItemRow[];
    if (items.length === 0) continue;
    summary.ownersChecked++;
    evaluate ??= await evaluatorFor(deps);

    const alerts: AlertItem[] = [];
    const eolNotices: EolNotice[] = [];
    for (const item of items) {
      summary.itemsChecked++;
      const ev = await evaluate(item);
      summary.byStatus[ev.status] = (summary.byStatus[ev.status] ?? 0) + 1;
      summary.kevMatches += ev.matches.length;
      alerts.push(...kitAlertItems(item, ev, now));
      const eol = ev.eol === undefined ? item.eol : ev.eol;
      if (eol && eolNoticeDue(item, eol)) eolNotices.push({ item, eol });
      if (opts.dryRun) {
        log(`  ${owner.ownerId} item ${item.id}: ${ev.status}, ${ev.matches.length} KEV match(es)${eol ? `, ${eol.state}` : ""}`);
        continue;
      }
      const saveError = await saveKitEvaluation(supabase, item, ev, now);
      if (saveError) summary.errors.push(saveError);
    }
    if (opts.dryRun) continue;

    if (alerts.length > 0) {
      const outcome = await recordAndNotify(supabase, owner, alerts, now, siteUrl);
      summary.errors.push(...outcome.errors);
      summary.notified += outcome.notified;
      if (outcome.migrationPending) {
        summary.migrationPending = true;
        return summary;
      }
    }
    if (eolNotices.length > 0) {
      const { delivered, errors } = await deliverEolNotices(supabase, owner, eolNotices, siteUrl);
      summary.errors.push(...errors);
      if (delivered) {
        const ids = eolNotices.map((n) => n.item.id);
        const { error: stampError } = await supabase.from("kit_items").update({ eol_notified_at: now.toISOString() }).in("id", ids);
        if (stampError) summary.errors.push(`owner ${owner.ownerId}: delivered end-of-life notice but could not mark it: ${stampError.message}`);
        else summary.eolNotified += ids.length;
      }
    }
  }
  return summary;
}
