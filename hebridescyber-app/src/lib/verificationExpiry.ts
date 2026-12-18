// When a domain ownership verification stops counting, and what the daily
// re-check does about it (migration 106, audit task SC-01). Pure, so
// the rules are tested without Supabase; src/scripts/reverify-domains.ts does
// the reads, the live DNS/file check and the emails.

const DAY_MS = 24 * 60 * 60 * 1000;

/** A successful check is good for this long. */
export const VERIFICATION_VALID_DAYS = 90;
/** The daily job starts re-checking this many days before expiry. */
export const RECHECK_FROM_DAYS = 14;
/** And keeps trying this long after, so a record put back restores itself. */
export const RECHECK_AFTER_EXPIRY_DAYS = 30;
/** One live re-check per row per this long, however often the job runs. */
export const RECHECK_INTERVAL_MS = 20 * 60 * 60 * 1000;

export type NoticeStage = "t14" | "t3" | "expired";
const STAGE_RANK: Record<NoticeStage, number> = { t14: 1, t3: 2, expired: 3 };

export type VerificationTimes = { verified_at: string | null; expires_at?: string | null };

/**
 * Does this verification count now? It needs verified_at, and expires_at in
 * the future. A row with no expires_at was written before migration 106 and
 * not yet backfilled; it still counts, and the daily job gives it an expiry.
 */
export function isVerificationCurrent(row: VerificationTimes | null | undefined, now: Date = new Date()): boolean {
  if (!row?.verified_at) return false;
  if (!row.expires_at) return true;
  return Date.parse(row.expires_at) > now.getTime();
}

/** The expiry a successful check sets. */
export function freshExpiry(now: Date): string {
  return new Date(now.getTime() + VERIFICATION_VALID_DAYS * DAY_MS).toISOString();
}

export type ReverifyRow = {
  verified_at: string | null;
  expires_at: string | null;
  last_checked_at: string | null;
  expiry_notice_stage: NoticeStage | null;
};

/** Should the daily job re-check this row live now? */
export function isDueForRecheck(row: ReverifyRow, now: Date): boolean {
  if (!row.verified_at || !row.expires_at) return false;
  const msLeft = Date.parse(row.expires_at) - now.getTime();
  if (msLeft > RECHECK_FROM_DAYS * DAY_MS) return false;
  if (msLeft < -RECHECK_AFTER_EXPIRY_DAYS * DAY_MS) return false;
  if (row.last_checked_at && now.getTime() - Date.parse(row.last_checked_at) < RECHECK_INTERVAL_MS) return false;
  return true;
}

export type ReverifyDecision = {
  patch: { expires_at?: string; last_checked_at: string; expiry_notice_stage: NoticeStage | null };
  /** The notice to email now, or null. Each stage is sent once. */
  notice: NoticeStage | null;
  renewed: boolean;
};

/** What a live re-check's result means for the row. */
export function decideReverification(row: ReverifyRow, recheckPassed: boolean, now: Date): ReverifyDecision {
  const checkedAt = now.toISOString();
  if (recheckPassed) {
    return { patch: { expires_at: freshExpiry(now), last_checked_at: checkedAt, expiry_notice_stage: null }, notice: null, renewed: true };
  }
  const msLeft = row.expires_at ? Date.parse(row.expires_at) - now.getTime() : Infinity;
  const stage: NoticeStage | null = msLeft <= 0 ? "expired" : msLeft <= 3 * DAY_MS ? "t3" : msLeft <= RECHECK_FROM_DAYS * DAY_MS ? "t14" : null;
  const already = row.expiry_notice_stage ? STAGE_RANK[row.expiry_notice_stage] : 0;
  const notice = stage && STAGE_RANK[stage] > already ? stage : null;
  return { patch: { last_checked_at: checkedAt, expiry_notice_stage: notice ?? row.expiry_notice_stage }, notice, renewed: false };
}

/** Whole days until expiry, for the email (0 once lapsed). */
export function daysUntil(expiresAt: string, now: Date): number {
  return Math.max(0, Math.ceil((Date.parse(expiresAt) - now.getTime()) / DAY_MS));
}
