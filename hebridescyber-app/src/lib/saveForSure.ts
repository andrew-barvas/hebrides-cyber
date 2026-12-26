// A write that has to land, such as "this scan finished". Supabase reports a
// failed write in its result instead of throwing, so an ignored one leaves a
// finished scan showing as running until it is thought lost and run again.
type Written = { error: { message: string } | null };
type Read = { data: unknown; error: { message: string } | null };

const PAUSES_MS = [500, 2_000];
const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Tries three times. Throws what the database said when none of them worked. */
export async function saveForSure(what: string, write: () => PromiseLike<Written>, sleep = pause): Promise<void> {
  for (let i = 0; ; i++) {
    const { error } = await write();
    if (!error) return;
    if (i === PAUSES_MS.length) throw new Error(`could not save ${what}: ${error.message}`);
    await sleep(PAUSES_MS[i]);
  }
}

/**
 * The same for a read that decides something once, such as who gets an alert:
 * tries three times, then throws, so a failed read never passes for "none".
 */
export async function readForSure<R extends Read>(what: string, read: () => PromiseLike<R>, sleep = pause): Promise<R["data"]> {
  for (let i = 0; ; i++) {
    const { data, error } = await read();
    if (!error) return data;
    if (i === PAUSES_MS.length) throw new Error(`could not read ${what}: ${error.message}`);
    await sleep(PAUSES_MS[i]);
  }
}
