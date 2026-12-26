// The activity log's nightly seal and check (migration 150). Run by
// src/scripts/cleanup-retention.ts, whose log is public: only days, kinds of
// problem and seals go into the lines here, never an entry or a count.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";

type CheckAnswer = { sealed_through: string | null; seal: string | null; problems: Array<{ kind: "entry" | "day" | "chain"; day: string }> };

const WORDS: Record<CheckAnswer["problems"][number]["kind"], string> = {
  entry: "an entry no longer matches its fingerprint",
  day: "the day's entries no longer match its seal",
  chain: "the day's seal doesn't follow from the one before",
};

/** Seals the finished days, then checks every entry and seal. `ok: false` needs a person to look. */
export async function sealAndCheckAuditLog(db: SupabaseClient): Promise<{ ok: boolean; lines: string[] }> {
  const sealed = await db.rpc("seal_audit_log");
  // PGRST202: no such function, which is how a migration not yet applied looks to rpc().
  if (sealed.error) return isMissingSchemaError(sealed.error) || sealed.error.code === "PGRST202" ? { ok: true, lines: ["activity log: not sealed, migration 150 isn't applied"] } : { ok: false, lines: [`activity log: sealing failed: ${sealed.error.message}`] };
  const { data, error } = await db.rpc("check_audit_log");
  if (error) return { ok: false, lines: [`activity log: the check failed: ${error.message}`] };
  const answer = data as CheckAnswer | null;
  if (!answer || !Array.isArray(answer.problems)) return { ok: false, lines: ["activity log: the check gave no answer"] };
  if (answer.problems.length > 0) {
    const shown = answer.problems.slice(0, 20).map((p) => `activity log: ${p.day}: ${WORDS[p.kind] ?? "a problem we have no words for"}`);
    return { ok: false, lines: [...shown, ...(answer.problems.length > 20 ? [`activity log: and ${answer.problems.length - 20} more`] : [])] };
  }
  // This line is the copy kept outside the database: a seal rewritten later won't match it.
  return { ok: true, lines: [answer.sealed_through ? `activity log: nothing changed. Sealed to ${answer.sealed_through}, seal ${answer.seal}` : "activity log: nothing changed. No finished day to seal yet"] };
}

/** The last nightly check, for the activity log page. */
export type AuditCheck = { checked_at: string; ok: boolean };

/** The last check; null before the first one; "unknown" when it couldn't be read. */
export async function lastAuditCheck(db: SupabaseClient): Promise<AuditCheck | null | "unknown"> {
  const { data, error } = await db.from("audit_log_check").select("checked_at, ok").maybeSingle();
  if (error) {
    console.error("[activity] could not read the last log check:", error.message);
    return "unknown";
  }
  return data as AuditCheck | null;
}
