/**
 * "There is no such record" is an answer. A timeout, SERVFAIL or refusal is
 * not: it says nothing about the record, so it must never read as absent
 * (CLAUDE.md rule 7).
 */
export function noSuchRecord(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  return code === "ENODATA" || code === "ENOTFOUND";
}
