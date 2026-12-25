// What the devices page says about a device's token, or null when there's
// nothing to do.
const DAY_MS = 24 * 60 * 60 * 1000;
/** How long a token used after it was replaced stays on the page. */
export const REUSE_NOTICE_DAYS = 30;
/** A renewing agent gets a new token with every report, so an older one means it can't. */
export const TOKEN_OLD_DAYS = 30;

export type TokenNotice = "expired" | "reused" | "not_renewing";
type TokenRow = { revoked_at: string | null; last_seen_at: string | null; token_expires_at: string; token_issued_at: string; token_reused_at: string | null };

export function tokenNotice(row: TokenRow, now: Date): TokenNotice | null {
  if (row.revoked_at) return null;
  const age = (iso: string) => now.getTime() - Date.parse(iso);
  if (row.token_reused_at && age(row.token_reused_at) < REUSE_NOTICE_DAYS * DAY_MS) return "reused";
  if (Date.parse(row.token_expires_at) <= now.getTime()) return "expired";
  return row.last_seen_at && age(row.token_issued_at) > TOKEN_OLD_DAYS * DAY_MS ? "not_renewing" : null;
}
