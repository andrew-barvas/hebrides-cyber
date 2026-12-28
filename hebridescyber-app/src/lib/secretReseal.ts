// Changing CREDENTIALS_ENC_KEY without breaking anything customers saved
// (docs/RUNBOOK.md 7.4). With both keys set, every saved secret can still be
// read, and this moves each one from the second key to the main one, so the
// old key can then be removed. A secret saved before encryption existed is
// sealed too.
//
// Safe to stop and run again: a value already under the main key is left alone.
// Each write goes through only if the value is still the one that was read, so
// it can't put back a secret the customer replaced, or that was erased when an
// engagement ended, while it was running. Values are never logged.
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptCredentials, decryptSecret, encryptCredentials, encryptSecret, isCredentialEncryptionConfigured, isEncryptedBlob, isEncryptedSecret, keyCheckCodes, sealedWith, secondKeyState } from "./credentialEncryption";
import { isMissingSchemaError } from "./dbErrors";
import { readAllRows } from "./pagedRead";
import { STRING_SECRET_TARGETS } from "./secretMigration";

const CLOUD = { table: "cloud_credentials", field: "credentials_encrypted" };

/** Counts of saved values, not rows. */
export type ResealCount = {
  table: string;
  /** Already sealed with the main key. */
  onMain: number;
  /** Sealed with the second key, or not sealed at all. Only on a dry run. */
  toMove: number;
  moved: number;
  /** Neither key opens it. Left as it is. */
  unreadable: number;
  /** Replaced or erased between reading and writing. Run again to count it. */
  changedMeanwhile: number;
  failed: number;
  /** The table's migration isn't applied. */
  missing?: true;
};

const empty = (table: string): ResealCount => ({ table, onMain: 0, toMove: 0, moved: 0, unreadable: 0, changedMeanwhile: 0, failed: 0 });

export function totals(counts: readonly ResealCount[]): Omit<ResealCount, "table" | "missing"> {
  const sum = (k: "onMain" | "toMove" | "moved" | "unreadable" | "changedMeanwhile" | "failed") => counts.reduce((n, c) => n + c[k], 0);
  return { onMain: sum("onMain"), toMove: sum("toMove"), moved: sum("moved"), unreadable: sum("unreadable"), changedMeanwhile: sum("changedMeanwhile"), failed: sum("failed") };
}

/** A count, in words. Finished means nothing is left that needs any key but the main one. Counts only, never a value. */
export function resealReport(counts: readonly ResealCount[]): { finished: boolean; lines: string[] } {
  const lines = counts.map((c) => {
    if (c.missing) return `${c.table}: not there yet, skipped`;
    const parts = [
      `${c.onMain} on the main key`,
      c.moved > 0 && `${c.moved} moved`,
      c.toMove > 0 && `${c.toMove} to move`,
      c.changedMeanwhile > 0 && `${c.changedMeanwhile} changed by someone while this ran, left alone`,
      c.unreadable > 0 && `${c.unreadable} CAN'T BE OPENED`,
      c.failed > 0 && `${c.failed} FAILED to save`,
    ];
    return `${c.table}: ${parts.filter(Boolean).join(", ")}`;
  });
  const t = totals(counts);
  if (t.toMove > 0) lines.push(`${t.toMove} still to move. Keep both keys in place.`);
  if (t.unreadable > 0) lines.push(`${t.unreadable} can't be opened with the keys given here. Keep every key you have, and find out why before removing one.`);
  const finished = t.toMove + t.unreadable + t.failed === 0;
  if (finished) lines.push(`Every saved secret is on the main key, ${keyCheckCodes().main}.`);
  return { finished, lines };
}

const SECOND_KEY_PROBLEM = {
  unset: "CREDENTIALS_ENC_KEY_SECOND is not set. It must hold the key being replaced.",
  invalid: "CREDENTIALS_ENC_KEY_SECOND is not a 32-byte key (base64 or hex).",
  same: "CREDENTIALS_ENC_KEY_SECOND is the same key as CREDENTIALS_ENC_KEY, so there is nothing to move.",
} as const;

/**
 * "Main key" only means whatever this place calls main. If the swap was never
 * made here, that is the old key, and a move would undo the change while saying
 * it had finished. So whoever runs it names the new key by its check code.
 */
function assertMainKeyIs(newKeyCode: string): void {
  const wanted = newKeyCode.trim().toLowerCase();
  const { main, second } = keyCheckCodes();
  if (!wanted) throw new Error("Give the new key's check code (docs/RUNBOOK.md 7.4, step 1). Nothing was moved.");
  if (wanted === main) return;
  if (wanted === second) throw new Error("The keys haven't been swapped here: CREDENTIALS_ENC_KEY is still the old key and CREDENTIALS_ENC_KEY_SECOND the new one. Do step 3 of docs/RUNBOOK.md 7.4. Nothing was moved.");
  throw new Error(`The check code given doesn't match either key here (main ${main}, second ${second}). Nothing was moved.`);
}

type Row = { id: string } & Record<string, unknown>;
type Write = PromiseLike<{ data: unknown; error: { message: string } | null }>;

/**
 * Moves every saved secret to the main key, or with `dryRun` counts what would
 * move. Throws if a table can't be read: a partial count must not look like a
 * finished one. A move needs the new key's check code, and refuses if that isn't
 * the main key here.
 */
export async function resealSecrets(db: SupabaseClient, opts: { dryRun: true } | { dryRun: false; newKeyCode: string }): Promise<ResealCount[]> {
  if (!isCredentialEncryptionConfigured()) throw new Error("CREDENTIALS_ENC_KEY is not set (or is not a 32-byte key).");
  const second = secondKeyState();
  if (!opts.dryRun) {
    if (second !== "ready") throw new Error(SECOND_KEY_PROBLEM[second]);
    assertMainKeyIs(opts.newKeyCode);
  }

  const strings = STRING_SECRET_TARGETS.map((t) => ({ ...t, write: writeString }));
  const results: ResealCount[] = [];
  for (const { table, fields, write } of [...strings, { table: CLOUD.table, fields: [CLOUD.field], write: writeBlob }]) {
    const count = empty(table);
    results.push(count);
    const read = await readAllRows<Row>(() => db.from(table).select(["id", ...fields].join(", ")) as never);
    if (!read.ok) {
      if (!isMissingSchemaError(read.error)) throw new Error(`${table}: ${read.error.message}`);
      count.missing = true;
      continue;
    }
    for (const row of read.rows) {
      for (const field of fields) {
        const value = row[field];
        if (value === null || value === undefined || value === "") continue;
        const sealed = isEncryptedSecret(value) || isEncryptedBlob(value);
        const by = sealed ? sealedWith(value) : null;
        if (by === "main") count.onMain++;
        else if (sealed && by === null) count.unreadable++;
        else if (opts.dryRun) count.toMove++;
        else {
          const { data, error } = await write(db, table, row.id, field, value);
          if (error) count.failed++;
          else if ((data as unknown[] | null)?.length) count.moved++;
          else count.changedMeanwhile++;
        }
      }
    }
  }
  return results;
}

// The iv is random for every seal, so it names the exact value that was read
// without putting the whole of it in the request's address.
function writeString(db: SupabaseClient, table: string, id: string, field: string, value: unknown): Write {
  const stored = value as string;
  const update = db.from(table).update({ [field]: encryptSecret(decryptSecret(stored)) }).eq("id", id);
  const same = isEncryptedSecret(stored) ? update.like(field, `${stored.split(":").slice(0, 3).join(":")}:%`) : update.not(field, "like", "enc:v1:%");
  return same.select("id");
}

function writeBlob(db: SupabaseClient, table: string, id: string, field: string, value: unknown): Write {
  const update = db.from(table).update({ [field]: encryptCredentials(decryptCredentials(value)) }).eq("id", id);
  return (isEncryptedBlob(value) ? update.eq(`${field}->>iv`, value.iv) : update.is(`${field}->>iv`, null)).select("id");
}
