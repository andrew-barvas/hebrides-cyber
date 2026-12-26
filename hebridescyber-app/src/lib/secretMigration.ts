// Seals the secrets that aren't sealed with today's key: ones still on the second
// key while the key is being changed (docs/RUNBOOK.md 7.4), and ones saved before
// they were stored encrypted. New saves are encrypted by the API routes
// (credentialEncryption.ts); legacy rows stay readable as plaintext until they are re-saved, which a
// customer who never touches their integration never does. This rewrites them.
//
// Idempotent and safe to re-run: a value that is already encrypted is left
// alone, and a row is only written when something in it actually changes. Run by
// `npm run secrets:encrypt-existing` (dry run unless --confirm) and by the
// "Encrypt stored secrets" workflow.
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptCredentials, decryptSecret, encryptCredentials, encryptSecret, isCredentialEncryptionConfigured, isEncryptedBlob, isEncryptedSecret, sealedWith } from "./credentialEncryption";
import { isMissingSchemaError } from "./dbErrors";

/** Tables whose live secrets sit in plain `text` columns. */
export const STRING_SECRET_TARGETS: ReadonlyArray<{ table: string; fields: readonly string[] }> = [
  {
    table: "ticket_integrations",
    fields: ["jira_api_token", "linear_api_key", "servicenow_password", "github_token", "pagerduty_routing_key", "opsgenie_api_key"],
  },
  { table: "target_auth_credentials", fields: ["cookie_value", "basic_password", "totp_secret"] },
  { table: "uptime_integrations", fields: ["api_key"] },
  { table: "workspace_connections", fields: ["refresh_token"] },
  { table: "engagement_secrets", fields: ["username_sealed", "secret_sealed"] },
];

const PAGE_SIZE = 500;
/** What every sealed string starts with, for a filter. */
const SEALED = "enc:v1:%";

export type TableOutcome = {
  table: string;
  /** Rows read. */
  scanned: number;
  /** Rows with a secret that was plaintext or on the second key (written unless dryRun). */
  rewritten: number;
  /** Of those, rows with one on the second key. */
  resealed?: number;
  /** Rows with a value neither key opens. Left as they are. */
  unreadable?: number;
  /** Rows saved again while this ran. Left alone: run it once more. */
  changed?: number;
  /** Rows with nothing left to encrypt. */
  alreadySecure: number;
  /** Rows that could not be updated. */
  failed: number;
  /** The table doesn't exist yet (its migration isn't applied). */
  missing?: boolean;
};

type Row = Record<string, unknown> & { id: string };

// Pages on the id, not an offset, which skips a row when an earlier one is
// deleted meanwhile, and ends only at an empty page: a short one may just mean
// the server sends fewer (see pagedRead.ts).
async function forEachRow(
  db: SupabaseClient,
  table: string,
  visit: (row: Row) => Promise<void>
): Promise<{ missing: boolean }> {
  for (let after: string | null = null; ; ) {
    let q = db.from(table).select("*");
    if (after) q = q.gt("id", after);
    const { data, error } = await q.order("id", { ascending: true }).limit(PAGE_SIZE);
    if (error) {
      if (isMissingSchemaError(error)) return { missing: true };
      throw new Error(`${table}: ${error.message}`);
    }
    const rows = (data ?? []) as Row[];
    if (rows.length === 0) return { missing: false };
    for (const row of rows) await visit(row);
    after = rows[rows.length - 1].id;
  }
}

/** What to do with one sealed value. Without a key nothing can be told apart, so it counts as fine. */
const stateOf = (v: Parameters<typeof sealedWith>[0]) => (isCredentialEncryptionConfigured() ? sealedWith(v) : "current");

async function rewriteStringSecrets(db: SupabaseClient, table: string, fields: readonly string[], dryRun: boolean): Promise<TableOutcome> {
  const out: TableOutcome = { table, scanned: 0, rewritten: 0, alreadySecure: 0, failed: 0 };
  const { missing } = await forEachRow(db, table, async (row) => {
    out.scanned++;
    const patch: Record<string, string> = {};
    let resealed = false;
    let unreadable = false;
    for (const f of fields) {
      const v = row[f];
      if (typeof v !== "string" || v === "") continue;
      if (!isEncryptedSecret(v)) {
        patch[f] = dryRun ? v : encryptSecret(v);
        continue;
      }
      const state = stateOf(v);
      if (state === "neither") unreadable = true;
      if (state !== "second") continue;
      resealed = true;
      patch[f] = dryRun ? v : encryptSecret(decryptSecret(v));
    }
    if (unreadable) out.unreadable = (out.unreadable ?? 0) + 1;
    if (Object.keys(patch).length === 0) {
      if (!unreadable) out.alreadySecure++;
      return;
    }
    if (!dryRun) {
      // Only over the values just read: someone may have saved a new one since.
      // A sealed one is matched by its start, which holds the random IV, as a
      // whole recorded sign-in is too long for a web address. Every save seals,
      // so one read as plaintext is unchanged only if it still isn't sealed.
      let q = db.from(table).update(patch).eq("id", row.id);
      for (const f of Object.keys(patch)) {
        const v = row[f];
        q = isEncryptedSecret(v) ? q.like(f, `${v.split(":").slice(0, 3).join(":")}:%`) : q.not(f, "like", SEALED);
      }
      const { data, error } = await q.select("id");
      if (error) return void out.failed++;
      if ((data ?? []).length === 0) return void (out.changed = (out.changed ?? 0) + 1);
    }
    out.rewritten++;
    if (resealed) out.resealed = (out.resealed ?? 0) + 1;
  });
  if (missing) out.missing = true;
  return out;
}

async function rewriteCloudCredentials(db: SupabaseClient, dryRun: boolean): Promise<TableOutcome> {
  const out: TableOutcome = { table: "cloud_credentials", scanned: 0, rewritten: 0, alreadySecure: 0, failed: 0 };
  const { missing } = await forEachRow(db, "cloud_credentials", async (row) => {
    out.scanned++;
    const value = row.credentials_encrypted;
    const state = isEncryptedBlob(value) ? stateOf(value) : value === null || typeof value !== "object" ? "current" : "plain";
    if (state === "neither") return void (out.unreadable = (out.unreadable ?? 0) + 1);
    if (state === "current") return void out.alreadySecure++;
    if (!dryRun) {
      const q = db
        .from("cloud_credentials")
        .update({ credentials_encrypted: encryptCredentials(decryptCredentials(value)) })
        .eq("id", row.id);
      const { data, error } = await (isEncryptedBlob(value) ? q.eq("credentials_encrypted->>iv", value.iv) : q.is("credentials_encrypted->>iv", null)).select("id");
      if (error) return void out.failed++;
      if ((data ?? []).length === 0) return void (out.changed = (out.changed ?? 0) + 1);
    }
    out.rewritten++;
    if (state === "second") out.resealed = (out.resealed ?? 0) + 1;
  });
  if (missing) out.missing = true;
  return out;
}

/** Whether a dry run found every stored value on the current key, with every table read. */
export function allOnCurrentKey(results: TableOutcome[]): boolean {
  return results.every((r) => !r.missing && r.rewritten + r.failed + (r.unreadable ?? 0) + (r.changed ?? 0) === 0);
}

/** Encrypts every legacy plaintext secret, and seals again whatever is on the second key. With `dryRun`, only reports what it would change. */
export async function encryptExistingSecrets(db: SupabaseClient, opts: { dryRun: boolean }): Promise<TableOutcome[]> {
  const results: TableOutcome[] = [];
  for (const target of STRING_SECRET_TARGETS) {
    results.push(await rewriteStringSecrets(db, target.table, target.fields, opts.dryRun));
  }
  results.push(await rewriteCloudCredentials(db, opts.dryRun));
  return results;
}
