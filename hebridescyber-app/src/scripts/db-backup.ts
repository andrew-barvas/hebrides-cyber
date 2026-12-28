// Database backups by hand (docs/BACKUP-RESTORE.md).
//
//   npm run backup:create -- <folder>    take an encrypted backup of DATABASE_URL
//   npm run backup:check -- <file>       restore it into a throwaway local copy, compare every table, delete the copy
//   npm run backup:restore -- <file>     put the data into TARGET_DATABASE_URL, a new project with the migrations applied
//
// All three need BACKUP_PASSPHRASE, and Docker. Without the passphrase a backup can't be opened.
import { randomBytes } from "node:crypto";
import { statSync } from "node:fs";
import { Client } from "pg";
import { checkPassphrase, openBackup } from "../lib/backupFile";
import { execTool } from "../lib/execTool";
import { createBackup, postgresImage, restoreCopy, restoreInto, type RestoreResult } from "./databaseBackup";

const total = (rows: Record<string, number>) => Object.values(rows).reduce((a, b) => a + b, 0).toLocaleString("en-GB");
const seconds = (since: number) => `${Math.round((Date.now() - since) / 1000)} seconds`;

function report(result: RestoreResult, since: number): number {
  if (result.differences.length > 0) {
    console.error("NOT the same as the backup:");
    for (const line of result.differences) console.error(`  ${line}`);
    return 1;
  }
  console.log(`Every table matches: ${Object.keys(result.rows).length} tables, ${total(result.rows)} rows, in ${seconds(since)}.`);
  return 0;
}

/** A Postgres that exists for this one check, reachable from this computer only. */
async function withThrowawayDatabase<T>(major: number, work: (url: string) => Promise<T>): Promise<T> {
  const password = randomBytes(18).toString("hex");
  const started = await execTool("docker", ["run", "-d", "--rm", "-e", "POSTGRES_PASSWORD", "-p", "127.0.0.1::5432", postgresImage(major)], {
    env: { ...process.env, POSTGRES_PASSWORD: password },
  });
  const id = started.stdout.trim();
  try {
    const port = (await execTool("docker", ["port", id, "5432/tcp"])).stdout.trim().split(":").pop();
    const url = `postgres://postgres:${password}@127.0.0.1:${port}/postgres`;
    for (let attempt = 1; ; attempt++) {
      const db = new Client({ connectionString: url });
      try {
        await db.connect();
        await db.end();
        break;
      } catch (err) {
        if (attempt === 60) throw err;
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    return await work(url);
  } finally {
    // -v too: the copy holds real customer data, and must not outlive the check.
    await execTool("docker", ["rm", "-f", "-v", id]);
  }
}

async function main([command, where]: string[]): Promise<number> {
  if (!["create", "check", "restore"].includes(command ?? "") || !where) {
    console.error("usage: db-backup <create FOLDER | check FILE | restore FILE>");
    return 2;
  }
  const passphrase = process.env.BACKUP_PASSPHRASE;
  checkPassphrase(passphrase);
  const since = Date.now();

  if (command === "create") {
    if (!process.env.DATABASE_URL) throw new Error("Set DATABASE_URL to the database to back up.");
    if (!statSync(where, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`${where} isn't a folder.`);
    const { file, manifest } = await createBackup(process.env.DATABASE_URL, where, passphrase);
    console.log(`Saved ${file}: ${Object.keys(manifest.rows).length} tables, ${total(manifest.rows)} rows, in ${seconds(since)}.`);
    console.log("Now check it restores: npm run backup:check -- <that file>");
    return 0;
  }
  if (command === "check") {
    const { manifest } = await openBackup(where, passphrase);
    console.log(`Backup from ${manifest.takenAt}. Restoring it into a throwaway copy.`);
    return report(await withThrowawayDatabase(manifest.serverMajor, (url) => restoreCopy(where, passphrase, url)), since);
  }
  if (!process.env.TARGET_DATABASE_URL) throw new Error("Set TARGET_DATABASE_URL to the new project's database. DATABASE_URL is not used, so the live site can't be picked by mistake.");
  return report(await restoreInto(where, passphrase, process.env.TARGET_DATABASE_URL), since);
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error((err as Error).message);
    process.exit(1);
  },
);
