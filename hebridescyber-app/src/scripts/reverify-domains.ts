// Daily: re-checks domain ownership before it lapses (migration 107, audit
// task SC-01). Run by .github/workflows/reverify-domains.yml.
//
// For each verified domain within 14 days of expiry (or up to 30 days past
// it), it looks for the same DNS TXT record or /.well-known file the owner set
// up, exactly as "Check now" does (ownership.ts verifyDomain: one DNS lookup
// and, only when that misses, one GET of that one file). Found: the
// verification is good for another 90 days. Not found: the owner is emailed 14
// and 3 days before, and on the day it lapses, when scans of it stop. Rows
// with no expiry yet (written before 107 reached the deploy) get one.
//
// Actions logs of this repo are public: log a row's id, never its domain, its
// owner's email, or an error message that could carry either.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/reverify-domains.ts [--dry-run]

import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../lib/audit";
import { escapeHtml, sendEmail } from "../lib/email";
import { verifyDomain } from "../lib/ownership";
import { createScriptSupabase } from "../lib/scriptSupabase";
import {
  daysUntil,
  decideReverification,
  isDueForRecheck,
  RECHECK_AFTER_EXPIRY_DAYS,
  RECHECK_FROM_DAYS,
  type NoticeStage,
  type ReverifyRow,
} from "../lib/verificationExpiry";
import { recordNotice } from "../lib/notices";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const DAY_MS = 24 * 60 * 60 * 1000;
const PAGE = 500;
/** A ceiling on live checks per run; the rest wait for tomorrow's. */
const MAX_CHECKS = 300;

type Row = ReverifyRow & { id: string; owner: string; domain: string; token: string };

async function loadCandidates(db: SupabaseClient, now: Date): Promise<Row[]> {
  const rows: Row[] = [];
  const from = new Date(now.getTime() - RECHECK_AFTER_EXPIRY_DAYS * DAY_MS).toISOString();
  const to = new Date(now.getTime() + RECHECK_FROM_DAYS * DAY_MS).toISOString();
  for (let offset = 0; ; offset += PAGE) {
    const { data, error } = await db
      .from("verifications")
      .select("id, owner, domain, token, verified_at, expires_at, last_checked_at, expiry_notice_stage")
      .not("verified_at", "is", null)
      .gte("expires_at", from)
      .lte("expires_at", to)
      .order("expires_at", { ascending: true })
      .range(offset, offset + PAGE - 1);
    if (error) throw new Error(`Couldn't read verifications: ${error.message}`);
    rows.push(...((data ?? []) as Row[]));
    if ((data ?? []).length < PAGE) return rows;
  }
}

function noticeEmail(domain: string, stage: NoticeStage, expiresAt: string, now: Date): { subject: string; html: string } {
  const assets = `${SITE_URL}/dashboard/assets`;
  const d = escapeHtml(domain);
  if (stage === "expired") {
    return {
      subject: `Scans of ${domain} have stopped: we couldn't re-confirm you own it`,
      html:
        `<p>We couldn't find the Hebrides Cyber DNS TXT record or verification file for <strong>${d}</strong>, so its ownership verification has lapsed and scans of it have stopped.</p>` +
        `<p>Put the record or file back and press "Check now" under <a href="${escapeHtml(assets)}">Assets</a>, and scans start again. We'll keep looking for it daily for ${RECHECK_AFTER_EXPIRY_DAYS} days as well.</p>`,
    };
  }
  const days = daysUntil(expiresAt, now);
  return {
    subject: `Action needed: ${domain} verification lapses in ${days} day${days === 1 ? "" : "s"}`,
    html:
      `<p>We re-check every few months that you still control the sites we scan. We couldn't find the Hebrides Cyber DNS TXT record or verification file for <strong>${d}</strong>.</p>` +
      `<p>If it isn't back within ${days} day${days === 1 ? "" : "s"}, scans of ${d} will stop. Put it back, then press "Check now" under <a href="${escapeHtml(assets)}">Assets</a>. If you no longer own ${d}, you needn't do anything.</p>`,
  };
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const db = createScriptSupabase();
  const now = new Date();

  // Rows verified before migration 107 reached the deploy have no expiry.
  if (!dryRun) {
    const { error } = await db
      .from("verifications")
      .update({ expires_at: new Date(now.getTime() + 30 * DAY_MS).toISOString() })
      .not("verified_at", "is", null)
      .is("expires_at", null);
    if (error) throw new Error(`Couldn't backfill expiries: ${error.message}`);
  }

  const due = (await loadCandidates(db, now)).filter((row) => isDueForRecheck(row, now)).slice(0, MAX_CHECKS);
  let renewed = 0;
  let notices = 0;
  let failures = 0;

  for (const row of due) {
    let passed = false;
    try {
      passed = (await verifyDomain(row.domain, row.token)).verified;
    } catch {
      console.warn(`[reverify] ${row.id}: check threw; counted as not found`);
    }
    const decision = decideReverification(row, passed, now);
    console.log(`[reverify] ${row.id}: ${passed ? "renewed" : `not found${decision.notice ? `, notice ${decision.notice}` : ""}`}`);
    if (dryRun) continue;

    const { error } = await db.from("verifications").update(decision.patch).eq("id", row.id);
    if (error) {
      failures++;
      console.error(`[reverify] ${row.id}: couldn't save (${error.message})`);
      continue;
    }
    if (decision.renewed) {
      renewed++;
      await logAuditEvent(db, { actorId: row.owner, ownerId: row.owner, action: "domain_verification.renewed", resourceType: "domain", resourceId: row.domain });
    }
    if (decision.notice === "expired") {
      await logAuditEvent(db, { actorId: row.owner, ownerId: row.owner, action: "domain_verification.lapsed", resourceType: "domain", resourceId: row.domain });
    }
    if (decision.notice && row.expires_at) {
      // Saved as told before the email goes, so put that back when it doesn't: tomorrow's run then tries again.
      const untold = async (why: string) => {
        failures++;
        console.error(`[reverify] ${row.id}: notice not sent (${why})`);
        const { error: undoError } = await db.from("verifications").update({ expiry_notice_stage: row.expiry_notice_stage }).eq("id", row.id);
        if (undoError) console.error(`[reverify] ${row.id}: and couldn't be set to try again`);
      };
      const { data: user, error: userError } = await db.from("users").select("email").eq("id", row.owner).maybeSingle();
      if (userError) {
        await untold("couldn't read the owner");
        continue;
      }
      const to = (user as { email?: string | null } | null)?.email;
      if (!to) {
        console.warn(`[reverify] ${row.id}: owner has no email on file; notice not sent`);
        continue;
      }
      const message = noticeEmail(row.domain, decision.notice, row.expires_at, now);
      const sent = await sendEmail({ to, ...message });
      if (sent.ok) {
        notices++;
        await recordNotice(db, { owner: row.owner, kind: "ownership", title: message.subject, path: "/dashboard/assets#domain-verification" });
      }
      else await untold("email refused");
    }
  }

  console.log(`[reverify] ${due.length} checked, ${renewed} renewed, ${notices} notice(s) sent, ${failures} failure(s)${dryRun ? " (dry run: nothing written)" : ""}`);
  if (failures > 0) process.exit(1);
}

main().catch((err) => {
  console.error("reverify-domains failed:", err);
  process.exit(1);
});
