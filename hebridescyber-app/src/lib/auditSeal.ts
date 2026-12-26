// The activity log's nightly seal and check (migration 151). Run by
// src/scripts/cleanup-retention.ts, whose log is public: only days, kinds of
// problem, seals and how many entries were erased go into the lines here.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";

/** The newest seal, kept outside the database so that seals rewritten in it show. */
export type SealCopy = { day: string; seal: string };
type Kind = "entry" | "day" | "chain" | "copy";
type CheckAnswer = { sealed_through: string | null; seal: string | null; problems: Array<{ kind: Kind; day: string }>; explained: number; redacted: number };

const WORDS: Record<Kind, string> = {
  entry: "an entry no longer matches its fingerprint",
  day: "the day's entries no longer match its seal",
  chain: "the day's seal doesn't follow from the one before",
  copy: "the day's seal isn't the one we kept outside the database",
};
/** 31 days a call: more than the 12 months the log goes back. */
const MOST_CALLS = 20;

/** The copy as it was saved, or null when it isn't one: an unreadable copy can't be compared. */
export function readSealCopy(text: string): SealCopy | null {
  try {
    const { day, seal } = JSON.parse(text) as Partial<SealCopy>;
    return /^\d{4}-\d{2}-\d{2}$/.test(String(day)) && /^[0-9a-f]{64}$/.test(String(seal)) ? { day: String(day), seal: String(seal) } : null;
  } catch {
    return null;
  }
}

/**
 * Seals the finished days, then checks every entry and seal, and the copy kept
 * outside if there is one. `ok: false` needs a person to look. `keep` is the
 * copy to hold for next time, given only when everything matched.
 */
export async function sealAndCheckAuditLog(db: SupabaseClient, copy: SealCopy | null = null): Promise<{ ok: boolean; lines: string[]; keep: SealCopy | null }> {
  const failed = (line: string) => ({ ok: false, lines: [`activity log: ${line}`], keep: null });
  for (let call = 0; ; call++) {
    const sealed = await db.rpc("seal_audit_log");
    // PGRST202: no such function, which is how a migration not yet applied looks to rpc().
    if (sealed.error && (isMissingSchemaError(sealed.error) || sealed.error.code === "PGRST202")) return { ok: true, lines: ["activity log: not sealed, migration 151 isn't applied"], keep: null };
    if (sealed.error) return failed(`sealing failed: ${sealed.error.message}`);
    if (sealed.data === 0) break;
    if (call >= MOST_CALLS) return failed("sealing didn't finish");
  }
  const { data, error } = await db.rpc("check_audit_log", { p_day: copy?.day ?? null, p_seal: copy?.seal ?? null });
  if (error) return failed(`the check failed: ${error.message}`);
  const answer = data as CheckAnswer | null;
  if (!answer || !Array.isArray(answer.problems)) return failed("the check gave no answer");
  if (answer.problems.length > 0) {
    const shown = answer.problems.slice(0, 20).map((p) => `activity log: ${p.day}: ${WORDS[p.kind] ?? "a problem we have no words for"}`);
    return { ok: false, lines: [...shown, ...(answer.problems.length > 20 ? [`activity log: and ${answer.problems.length - 20} more`] : [])], keep: null };
  }
  return {
    ok: true,
    lines: [
      answer.explained > 0 ? `activity log: everything else matched. Days with a problem already looked into: ${answer.explained}` : "activity log: everything matched",
      `activity log: entries with an erased person's details removed: ${answer.redacted}`,
      copy ? `activity log: compared with the seal kept for ${copy.day}` : "activity log: there was no seal kept outside the database to compare with",
      answer.sealed_through ? `activity log: sealed to ${answer.sealed_through}, seal ${answer.seal}` : "activity log: no finished day to seal yet",
    ],
    keep: answer.sealed_through && answer.seal ? { day: answer.sealed_through, seal: answer.seal } : null,
  };
}

/** The last nightly check, for the activity log page. */
export type AuditCheck = { checked_at: string; ok: boolean; explained: number };

/** The last check; null before the first one; "unknown" when it couldn't be read. */
export async function lastAuditCheck(db: SupabaseClient): Promise<AuditCheck | null | "unknown"> {
  const { data, error } = await db.from("audit_log_check").select("checked_at, ok, explained").maybeSingle();
  if (error) {
    console.error("[activity] could not read the last log check:", error.message);
    return "unknown";
  }
  return data as AuditCheck | null;
}
