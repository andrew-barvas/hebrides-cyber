// An encrypted database backup file (docs/BACKUP-RESTORE.md). It holds every
// customer's data and sign-in records, so it is never written unencrypted.
//
//   "HCBACKUP1" | salt (16) | iv (12) | AES-256-GCM( manifest length (4) | manifest | dump ) | tag (16)
//
// The tag proves the whole file is intact, but only once all of it has been
// read. openBackup() therefore reads it through once before handing out any
// data, so a restore never starts from a damaged file.
import { createCipheriv, createDecipheriv, randomBytes, scrypt } from "node:crypto";
import { createReadStream } from "node:fs";
import { open, rename, rm, stat } from "node:fs/promises";
import { Readable, Transform, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { promisify } from "node:util";

const MAGIC = Buffer.from("HCBACKUP1");
const SALT = 16;
const IV = 12;
const TAG = 16;
const HEADER = MAGIC.length + SALT + IV;
const MIN_PASSPHRASE = 16;

export type BackupManifest = {
  takenAt: string;
  /** Major version of the server it came from. */
  serverMajor: number;
  /** Roles the access rules name, which must exist before a restore. */
  roles: string[];
  /** Rows in each table when it was taken, "schema.table" to count. */
  rows: Record<string, number>;
};

const scryptAsync = promisify(scrypt) as (password: string, salt: Buffer, length: number, options: { N: number; maxmem: number }) => Promise<Buffer>;

function keyFrom(passphrase: string, salt: Buffer): Promise<Buffer> {
  return scryptAsync(passphrase.normalize("NFKC"), salt, 32, { N: 2 ** 17, maxmem: 256 * 1024 * 1024 });
}

export function checkPassphrase(passphrase: string | undefined): asserts passphrase is string {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE) throw new Error(`BACKUP_PASSPHRASE needs at least ${MIN_PASSPHRASE} characters.`);
}

/** Writes the backup, or nothing: a failure part-way leaves no file behind, and an existing file is never replaced. */
export async function writeBackup(file: string, passphrase: string, manifest: BackupManifest, dump: Readable): Promise<void> {
  checkPassphrase(passphrase);
  if (await stat(file).catch(() => null)) throw new Error(`${file} already exists.`);
  const salt = randomBytes(SALT);
  const iv = randomBytes(IV);
  const cipher = createCipheriv("aes-256-gcm", await keyFrom(passphrase, salt), iv);
  const details = Buffer.from(JSON.stringify(manifest));
  const length = Buffer.alloc(4);
  length.writeUInt32BE(details.length);

  const partial = `${file}.partial`;
  const out = await open(partial, "wx", 0o600);
  try {
    await out.writeFile(Buffer.concat([MAGIC, salt, iv]));
    const sink = new Writable({
      write(chunk: Buffer, _encoding, done) {
        out.writeFile(chunk).then(() => done(), done);
      },
    });
    await pipeline(
      async function* () {
        yield length;
        yield details;
        yield* dump;
      },
      cipher,
      sink,
    );
    await out.writeFile(cipher.getAuthTag());
    await out.sync();
    await out.close();
    await rename(partial, file);
  } finally {
    await out.close().catch(() => undefined);
    await rm(partial, { force: true });
  }
}

export type OpenedBackup = { manifest: BackupManifest; /** The dump. Each call reads it again from the start. */ dump(): Readable };

/** Checks the whole file against the passphrase, then opens it. Throws if anything is wrong with it. */
export async function openBackup(file: string, passphrase: string): Promise<OpenedBackup> {
  const handle = await open(file, "r");
  let header: Buffer;
  let tag: Buffer;
  let size: number;
  try {
    size = (await handle.stat()).size;
    if (size < HEADER + TAG) throw new Error("The backup file is damaged: it is too short.");
    header = (await handle.read(Buffer.alloc(HEADER), 0, HEADER, 0)).buffer;
    tag = (await handle.read(Buffer.alloc(TAG), 0, TAG, size - TAG)).buffer;
  } finally {
    await handle.close();
  }
  if (!header.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("This is not a Hebrides Cyber backup file.");
  const key = await keyFrom(passphrase, header.subarray(MAGIC.length, MAGIC.length + SALT));

  const decrypted = (): Readable => {
    const decipher = createDecipheriv("aes-256-gcm", key, header.subarray(MAGIC.length + SALT)).setAuthTag(tag);
    const source = createReadStream(file, { start: HEADER, end: size - TAG - 1 });
    source.on("error", (err) => decipher.destroy(err));
    return source.pipe(decipher);
  };

  let start = Buffer.alloc(0);
  let wanted = 4;
  try {
    for await (const chunk of decrypted()) {
      if (start.length >= wanted) continue;
      start = Buffer.concat([start, chunk as Buffer]);
      if (start.length >= 4) wanted = 4 + start.readUInt32BE(0);
    }
  } catch {
    throw new Error("Couldn't open the backup: wrong passphrase, or the file is damaged.");
  }
  const manifest = JSON.parse(start.subarray(4, wanted).toString("utf8")) as BackupManifest;

  return {
    manifest,
    dump() {
      let skip = wanted;
      const body = new Transform({
        transform(chunk: Buffer, _encoding, done) {
          const cut = Math.min(skip, chunk.length);
          skip -= cut;
          done(null, chunk.subarray(cut));
        },
      });
      const source = decrypted();
      source.on("error", (err) => body.destroy(err));
      return source.pipe(body);
    },
  };
}
