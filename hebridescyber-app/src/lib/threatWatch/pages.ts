// Reading every row of a list that can be longer than one answer. Supabase
// caps the rows in a response (1,000 by default) whatever .limit() asks for,
// and says nothing, so a plain read of a large account is quietly cut short.
// This pages on the id until a page comes back empty.

type Page = PromiseLike<{ data: unknown; error: { message: string; code?: string } | null }>;

export async function readAllById<T extends { id: string }>(page: (after: string | null) => Page): Promise<{ ok: true; rows: T[] } | { ok: false; error: { message: string; code?: string } }> {
  const rows: T[] = [];
  let after: string | null = null;
  for (;;) {
    const { data, error } = await page(after);
    if (error) return { ok: false, error };
    const batch = (data ?? []) as T[];
    if (batch.length === 0) return { ok: true, rows };
    rows.push(...batch);
    after = batch[batch.length - 1].id;
  }
}

/** Asked for per page; the server may send fewer. */
export const PAGE_ROWS = 1000;
