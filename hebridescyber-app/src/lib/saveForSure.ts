// A write that has to land, such as "this scan finished". Supabase reports a
// failed write in its result instead of throwing, so an ignored one leaves a
// finished scan showing as running until it is thought lost and run again.
type Written = { error: { message: string } | null };

const PAUSES_MS = [500, 2_000];

/** Tries three times. Throws what the database said when none of them worked. */
export async function saveForSure(what: string, write: () => PromiseLike<Written>, sleep: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms))): Promise<void> {
  for (let i = 0; ; i++) {
    const { error } = await write();
    if (!error) return;
    if (i === PAUSES_MS.length) throw new Error(`could not save ${what}: ${error.message}`);
    await sleep(PAUSES_MS[i]);
  }
}
