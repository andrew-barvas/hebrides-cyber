// Reading every row of a list that can be longer than one answer. Supabase
// caps the rows in a response (1,000 by default) whatever .limit() asks for,
// and says nothing, so a plain read of a large account is quietly cut short.
//
// These page on the primary key, which is unique, so no row is repeated or
// missed between pages (an offset shifts when a row is deleted meanwhile), and
// stop only at an empty page: a short one may just mean a lower server cap. A
// failed page fails the whole read. The caller never sees part of a list as if
// it were all of it.
//
// unpagedReads.test.ts fails on a script or scheduled job that reads a large
// table without one of these.

export type ReadError = { message: string; code?: string };
export type ReadAll<T> = { ok: true; rows: T[] } | { ok: false; error: ReadError };

type Page = PromiseLike<{ data: unknown; error: ReadError | null }>;

/** Asked for per page; the server may send fewer. */
export const PAGE_ROWS = 1000;

/** Every row, from a function that returns the page after a given id, in id order. */
export async function readAllById<T extends { id: string }>(page: (after: string | null) => Page): Promise<ReadAll<T>> {
  const rows: T[] = [];
  let after: string | null = null;
  for (;;) {
    const { data, error } = await page(after);
    if (error) return { ok: false, error };
    const batch = (data ?? []) as T[];
    if (batch.length === 0) return { ok: true, rows };
    const last: string | undefined = batch[batch.length - 1].id;
    // Without this, a query that leaves out the id or ignores `after` would loop for ever.
    if (!last || last === after) return { ok: false, error: { message: "Paged read did not advance: the query must select id and start after the last one" } };
    for (const row of batch) rows.push(row);
    after = last;
  }
}

/** The part of a Supabase select that paging needs. */
interface PageableQuery {
  gt(column: "id", value: string): PageableQuery;
  order(column: "id", options: { ascending: boolean }): { limit(count: number): Page };
}

/**
 * Every row a query matches. `query` builds it afresh for each page, with its
 * filters but no order or limit, and must select `id`.
 */
export function readAllRows<T extends { id: string }>(query: () => PageableQuery): Promise<ReadAll<T>> {
  return readAllById<T>((after) => {
    const q = query();
    return (after ? q.gt("id", after) : q).order("id", { ascending: true }).limit(PAGE_ROWS);
  });
}

/** Ids per .in() filter: they go in the URL, which has a length limit. */
export const IN_CHUNK = 100;

/** A list in parts, for an .in() filter over more values than one URL can carry. */
export function chunk<T>(items: readonly T[], size: number = IN_CHUNK): T[][] {
  const parts: T[][] = [];
  for (let i = 0; i < items.length; i += size) parts.push(items.slice(i, i + size));
  return parts;
}
