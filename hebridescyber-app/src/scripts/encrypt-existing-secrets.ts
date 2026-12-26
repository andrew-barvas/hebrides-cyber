// Encrypts customer secrets that were saved as plaintext before encryption at
// rest existed (ticket-tracker and on-call tokens, authenticated-scan cookies
// and passwords, cloud credentials). The logic is src/lib/secretMigration.ts.
//
// While the key is being changed (docs/RUNBOOK.md 7.4) it also seals again, with
// CREDENTIALS_ENC_KEY, what only CREDENTIALS_ENC_KEY_SECOND opens.
//
// Dry run by default: it reports what it would rewrite and changes nothing.
// Pass --confirm to write. Idempotent: re-running skips what is already
// encrypted. Exits 1 if any row could not be
// rewritten or opened, or was saved again meanwhile.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... CREDENTIALS_ENC_KEY=... npm run secrets:encrypt-existing [-- --confirm]
// or from GitHub: Actions -> "Encrypt stored secrets" -> Run workflow.

import { createScriptSupabase } from "../lib/scriptSupabase";
import { isCredentialEncryptionConfigured, keyCodes, secondKeyState } from "../lib/credentialEncryption";
import { allOnCurrentKey, encryptExistingSecrets } from "../lib/secretMigration";

async function main() {
  const dryRun = !process.argv.includes("--confirm");
  if (!dryRun && !isCredentialEncryptionConfigured()) {
    console.error("CREDENTIALS_ENC_KEY is not set (or is not a 32-byte key) — refusing to write. Set it and re-run.");
    process.exit(1);
  }

  const second = secondKeyState();
  if (second === "invalid") {
    console.error("CREDENTIALS_ENC_KEY_SECOND isn't a 32-byte key, or is the same as CREDENTIALS_ENC_KEY. Nothing was read.");
    process.exit(1);
  }
  const codes = keyCodes();
  console.log(`Current key: ${codes.current ?? "not set"}. Second key: ${codes.second ?? "not set"}. The admin Overview shows the same codes for the website's keys.`);

  const db = createScriptSupabase();
  console.log(dryRun ? "DRY RUN — nothing will be changed. Pass --confirm to encrypt." : "Encrypting legacy plaintext secrets…");

  const results = await encryptExistingSecrets(db, { dryRun });
  let failed = 0;
  for (const r of results) {
    if (r.missing) {
      console.log(`${r.table}: table doesn't exist yet — skipped`);
      continue;
    }
    failed += r.failed + (r.unreadable ?? 0) + (r.changed ?? 0);
    const verb = dryRun ? "would rewrite" : "rewrote";
    console.log(`${r.table}: ${r.scanned} rows, ${verb} ${r.rewritten}, already secure ${r.alreadySecure}${r.resealed ? `, of which ${r.resealed} on the second key` : ""}${r.unreadable ? `, OPENED BY NEITHER KEY ${r.unreadable}` : ""}${r.changed ? `, saved again meanwhile ${r.changed}` : ""}${r.failed ? `, FAILED ${r.failed}` : ""}`);
  }
  if (dryRun) console.log(allOnCurrentKey(results) ? `Every stored value is on key ${codes.current}.` : "Not every stored value is on the current key, or a table couldn't be read.");
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
