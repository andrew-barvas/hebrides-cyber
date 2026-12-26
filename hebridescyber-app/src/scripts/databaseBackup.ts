// Takes an encrypted copy of the database and puts it back
// (docs/BACKUP-RESTORE.md). db-backup.ts is the command; this is the work.
//
// Both restores refuse a database that already holds data, so a mistyped
// address can't overwrite the live site.
import { spawn, type ChildProcess } from "node:child_process";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { Client } from "pg";
import { checkPassphrase, openBackup, writeBackup, type BackupManifest } from "../lib/backupFile";

/** Ours, and Supabase's sign-in records: without those, no restored customer could sign in. */
const SCHEMAS = ["public", "auth"];
/** Supabase's own record of its auth migrations. Every project has its own. */
const NOT_OURS = "auth.schema_migrations";
export const postgresImage = (major: number) => `public.ecr.aws/docker/library/postgres:${major}`;

const isLocal = (host: string) => ["localhost", "127.0.0.1", "[::1]"].includes(host);

async function connect(url: string): Promise<Client> {
  const db = new Client({ connectionString: url, ssl: isLocal(new URL(url).hostname) ? undefined : { rejectUnauthorized: false } });
  await db.connect();
  return db;
}

async function serverMajor(db: Client): Promise<number> {
  const { rows } = await db.query("select current_setting('server_version_num')::int / 10000 as major");
  return rows[0].major as number;
}

/** Runs once, to choose between the installed Postgres tools and Docker's. */
function installedMajor(tool: string): Promise<number> {
  return new Promise((resolve) => {
    let out = "";
    const child = spawn(tool, ["--version"], { stdio: ["ignore", "pipe", "ignore"] });
    child.stdout.on("data", (d) => (out += d));
    child.on("error", () => resolve(0));
    child.on("close", () => resolve(Number(/(\d+)/.exec(out)?.[1] ?? 0)));
  });
}

/**
 * Starts pg_dump or pg_restore against `url`. The address and password go in
 * the environment, never the arguments, which other programs can read. Not
 * execTool: that collects output in memory, and this has to stream.
 */
async function startTool(tool: "pg_dump" | "pg_restore", args: string[], url: string, major: number, env: Record<string, string> = {}): Promise<ChildProcess> {
  const u = new URL(url);
  const local = isLocal(u.hostname);
  const settings: Record<string, string> = {
    PGHOST: u.hostname,
    PGPORT: u.port || "5432",
    PGUSER: decodeURIComponent(u.username),
    PGPASSWORD: decodeURIComponent(u.password),
    PGDATABASE: decodeURIComponent(u.pathname.slice(1)),
    PGSSLMODE: local ? "prefer" : "require",
    ...env,
  };
  const stdio: ["ignore" | "pipe", "pipe", "pipe"] = [tool === "pg_restore" ? "pipe" : "ignore", "pipe", "pipe"];
  // The same version exactly: a newer pg_restore sends settings an older server refuses.
  if ((await installedMajor(tool)) === major) return spawn(tool, args, { env: { ...process.env, ...settings }, stdio });

  // On Linux the container shares the machine's network; Docker Desktop has a name for the machine instead.
  const linux = process.platform === "linux";
  if (local && !linux) settings.PGHOST = "host.docker.internal";
  const docker = ["run", "--rm", "-i", ...(linux ? ["--network", "host"] : []), ...Object.keys(settings).flatMap((k) => ["-e", k]), postgresImage(major), tool, ...args];
  return spawn("docker", docker, { env: { ...process.env, ...settings }, stdio });
}

/** Settles when the tool ends. Its last words are the only useful part of a failure. */
function finished(child: ChildProcess, tool: string): Promise<void> {
  let said = "";
  child.stderr?.on("data", (d) => (said = (said + d).slice(-2000)));
  return new Promise((resolve, reject) => {
    child.on("error", (err) => reject(new Error(`Couldn't start ${tool} (${err.message}). Is Docker running?`)));
    child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`${tool} failed: ${said.trim() || `exit ${code}`}`))));
  });
}

async function countRows(db: Client): Promise<Record<string, number>> {
  const { rows } = await db.query(
    `select format('%I.%I', n.nspname, c.relname) as name from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = any($1) and c.relkind = 'r' and format('%I.%I', n.nspname, c.relname) <> $2 order by 1`,
    [SCHEMAS, NOT_OURS],
  );
  const counts: Record<string, number> = {};
  for (const { name } of rows as { name: string }[]) counts[name] = Number((await db.query(`select count(*) as n from ${name}`)).rows[0].n);
  return counts;
}

/** Takes a backup into `folder`. Reads only: nothing in the database changes. */
export async function createBackup(url: string, folder: string, passphrase: string, now: Date = new Date()): Promise<{ file: string; manifest: BackupManifest }> {
  checkPassphrase(passphrase);
  const db = await connect(url);
  try {
    const major = await serverMajor(db);
    // The counts and the dump read the same instant, or a scan that finished in between would look like a loss.
    await db.query("begin transaction isolation level repeatable read read only");
    const snapshot = (await db.query("select pg_export_snapshot() as id")).rows[0].id as string;
    const roles = (await db.query("select rolname from pg_roles where rolname !~ '^pg_' order by 1")).rows.map((r) => r.rolname as string);
    const manifest: BackupManifest = { takenAt: now.toISOString(), serverMajor: major, roles, rows: await countRows(db) };

    const args = ["--format=custom", "--no-owner", `--snapshot=${snapshot}`, ...SCHEMAS.map((s) => `--schema=${s}`), `--exclude-table=${NOT_OURS}`];
    const child = await startTool("pg_dump", args, url, major);
    const done = finished(child, "pg_dump");
    const file = path.join(folder, `hebrides-cyber-${now.toISOString().slice(0, 16).replace(/[:T]/g, "-")}.hcbackup`);
    // The file is only finished once pg_dump says it was: output that merely stops is half a backup.
    async function* wholeDump() {
      yield* child.stdout as Readable;
      await done;
    }
    done.catch(() => undefined);
    try {
      await writeBackup(file, passphrase, manifest, Readable.from(wholeDump()));
    } finally {
      child.kill();
    }
    return { file, manifest };
  } finally {
    await db.end();
  }
}

export type RestoreResult = { rows: Record<string, number>; /** Tables whose row count isn't the backup's. Empty means all of it came back. */ differences: string[] };

async function compare(db: Client, manifest: BackupManifest): Promise<RestoreResult> {
  const rows = await countRows(db);
  const differences = Object.entries(manifest.rows)
    .filter(([table, n]) => rows[table] !== n)
    .map(([table, n]) => `${table}: ${n} in the backup, ${rows[table] ?? "no table"} restored`);
  return { rows, differences };
}

async function runRestore(args: string[], url: string, major: number, dump: Readable, env?: Record<string, string>): Promise<void> {
  const child = await startTool("pg_restore", args, url, major, env);
  child.stdout?.resume();
  // The tool's own failure says more than the broken pipe it causes, so it is the one reported.
  const [ran, sent] = await Promise.allSettled([finished(child, "pg_restore"), pipeline(dump, child.stdin!)]);
  if (ran.status === "rejected") throw ran.reason;
  if (sent.status === "rejected") throw sent.reason;
}

/** Restores everything, tables and access rules included, into an empty database. For practising, and for looking at old data. */
export async function restoreCopy(file: string, passphrase: string, url: string, beforeCompare?: (db: Client) => Promise<void>): Promise<RestoreResult> {
  const { manifest, dump } = await openBackup(file, passphrase);
  const db = await connect(url);
  try {
    if (Object.keys(await countRows(db)).length > 0) throw new Error("That database isn't empty, so nothing was restored.");
    for (const role of manifest.roles) {
      const name = `"${role.replaceAll('"', '""')}"`;
      if ((await db.query("select 1 from pg_roles where rolname = $1", [role])).rowCount === 0) await db.query(`create role ${name} nologin`);
    }
    await db.query("create schema if not exists extensions");
    await runRestore(["--no-owner", "--exit-on-error", "--clean", "--if-exists", `--dbname=${decodeURIComponent(new URL(url).pathname.slice(1))}`], url, await serverMajor(db), dump());
    await beforeCompare?.(db);
    return await compare(db, manifest);
  } finally {
    await db.end();
  }
}

/** Puts the data into a new project whose migrations have been applied. For recovering the service. */
export async function restoreInto(file: string, passphrase: string, url: string): Promise<RestoreResult> {
  const { manifest, dump } = await openBackup(file, passphrase);
  const db = await connect(url);
  try {
    const accounts = Number((await db.query("select count(*) as n from auth.users")).rows[0].n);
    if (accounts > 0) throw new Error(`That database already has ${accounts} accounts, so nothing was restored.`);
    // Migrations put a few rows in; the backup has its own copy of them.
    const ours = Object.keys(await countRows(db)).filter((t) => t.startsWith("public."));
    if (ours.length > 0) await db.query(`truncate ${ours.join(", ")} cascade`);
    // "replica" stops triggers and foreign keys firing on rows as they arrive.
    await runRestore(["--data-only", "--no-owner", "--exit-on-error", "--single-transaction", `--dbname=${decodeURIComponent(new URL(url).pathname.slice(1))}`], url, await serverMajor(db), dump(), {
      PGOPTIONS: "-c session_replication_role=replica",
    });
    return await compare(db, manifest);
  } finally {
    await db.end();
  }
}
