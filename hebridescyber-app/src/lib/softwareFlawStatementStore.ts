// Reads and writes "doesn't affect us" statements (migration 185). Server
// only. softwareFlawStatements.ts says when one holds.
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk, readAllRows, type ReadAll, type ReadError } from "./pagedRead";
import { MAX_STATEMENTS_PER_LIST, type FlawStatement } from "./softwareFlawStatements";
import type { SoftwarePart } from "./softwareListParse";
import type { SoftwareListResult } from "./softwareLists";
import type { NotAffectedJustification } from "./threatWatch/vexJustifications";

const COLUMNS = "id, list_id, ecosystem, part, version, flaw_id, justification, detail, review_on, exploited_when_set, updated_at";

/** Everything the account has said, on one list or all of them. A failed read is an error: the counts would be wrong without it. */
export function loadFlawStatements(supabase: SupabaseClient, owner: string, listId?: string): Promise<ReadAll<FlawStatement>> {
  return readAllRows<FlawStatement>(() => {
    const q = supabase.from("software_flaw_statements").select(COLUMNS).eq("owner", owner);
    return listId ? q.eq("list_id", listId) : q;
  });
}

export type StatementInput = { e: string; n: string; v: string; flaw: string; justification: NotAffectedJustification; detail: string; reviewOn: string };
export type StatementOutcome = { ok: true; statement: FlawStatement } | { ok: false; reason: "not_listed" | "limit"; error: string } | { ok: false; reason: "failed"; error: ReadError };

/** Says a flaw doesn't affect the account, or changes what was said. Only for a flaw the latest result lists on that part. */
export async function saveFlawStatement(supabase: SupabaseClient, list: { id: string; owner: string; components: SoftwarePart[]; result: SoftwareListResult | null }, input: StatementInput, now: Date): Promise<StatementOutcome> {
  const part = list.result?.affected.find((a) => a.e === input.e && a.n === input.n && a.v === input.v && a.flaws.includes(input.flaw));
  if (!part || !list.result) return { ok: false, reason: "not_listed", error: "That flaw is no longer listed for that part. Reload the page." };

  const existing = await loadFlawStatements(supabase, list.owner, list.id);
  if (!existing.ok) return { ok: false, reason: "failed", error: existing.error };
  const replaces = existing.rows.some((s) => s.ecosystem === input.e && s.part === input.n && s.version === input.v && s.flaw_id === input.flaw);
  if (!replaces && existing.rows.length >= MAX_STATEMENTS_PER_LIST) {
    // Room is made from parts the list no longer has, which nobody can see to withdraw.
    const listed = new Set(list.components.map((c) => JSON.stringify([c.e, c.n, c.v])));
    const stale = existing.rows.filter((s) => !listed.has(JSON.stringify([s.ecosystem, s.part, s.version]))).map((s) => s.id);
    if (stale.length === 0) return { ok: false, reason: "limit", error: `You can set aside up to ${MAX_STATEMENTS_PER_LIST} flaws in one list.` };
    for (const ids of chunk(stale)) {
      const gone = await supabase.from("software_flaw_statements").delete().eq("owner", list.owner).in("id", ids);
      if (gone.error) return { ok: false, reason: "failed", error: gone.error };
    }
  }

  const { data, error } = await supabase
    .from("software_flaw_statements")
    .upsert(
      {
        owner: list.owner, list_id: list.id, ecosystem: input.e, part: input.n, version: input.v, flaw_id: input.flaw,
        justification: input.justification, detail: input.detail, review_on: input.reviewOn,
        exploited_when_set: list.result.flaws[input.flaw]?.exploited === true, updated_at: now.toISOString(),
      },
      { onConflict: "list_id,ecosystem,part,version,flaw_id" }
    )
    .select(COLUMNS)
    .single();
  if (error) return { ok: false, reason: "failed", error };
  return { ok: true, statement: data as unknown as FlawStatement };
}
