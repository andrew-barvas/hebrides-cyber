// Files attached to a finding (migration 191, docs/FINDING-WORKFLOW.md). Keyed
// like a comment: (owner, site, checkId), so they hold across scans.
//
// Stored like the pictures on a penetration test (engagementScreenshots.ts):
// each is a file in a private bucket, sealed with a random key of its own, and
// that key is kept in the database, sealed with CREDENTIALS_ENC_KEY.
//
// What a file is goes by what is in it, not its name or what the browser said.
// Only pictures, PDFs and plain text: nothing that can run. Every one is served
// as a download.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptSecret, encryptSecret } from "./credentialEncryption";
import { isMissingSchemaError } from "./dbErrors";
import { openFile, readJpeg, sealFile } from "./engagementScreenshots";
import { endingOf, MAX_ACCOUNT_BYTES, MAX_FILE_BYTES, MAX_FILE_NAME, MAX_FILES_PER_FINDING, PICTURE_ENDINGS, TEXT_ENDINGS } from "./findingFileRules";
import { supabaseObjectStore } from "./objectStore";
import { readAllRows } from "./pagedRead";

type Failure = { ok: false; error: { code?: string; message: string } };
type Result<T> = { ok: true; data: T } | Failure;

export type ReadFile = { name: string; type: string; bytes: Buffer };
export type FindingFileRow = { id: string; name: string; size_bytes: number; added_by: string | null; created_at: string };

const BUCKET = "finding-files";
const TABLE = "finding_files";
const LIST_COLUMNS = "id, name, size_bytes, added_by, created_at";
const KINDS = "Attach a picture, a PDF or a text file (.txt, .log, .csv, .json or .md).";

/** The last part of a path, without characters that hide or reorder what a name says. */
function plainName(name: string): string {
  return (name.split(/[\\/]/).pop() ?? "").replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]/gu, "").replace(/["<>:|?*]/g, "_").trim();
}

/** Pure. A file we will keep, named by what it is, or why not. */
export function readFindingFile(name: string, bytes: Buffer): { ok: true; file: ReadFile } | { ok: false; error: string } {
  const refuse = (error: string) => ({ ok: false as const, error });
  const plain = plainName(name);
  const given = endingOf(plain);
  if (!given) return refuse(KINDS);
  if (bytes.length === 0) return refuse("That file is empty.");
  if (bytes.length > MAX_FILE_BYTES) return refuse("A file can be 2 MB at most.");

  let ending = given;
  let type = "text/plain; charset=utf-8";
  if (PICTURE_ENDINGS.includes(given)) {
    // The browser redraws a picture as a JPEG, which drops where it was taken (screenshotPrep.ts).
    const read = readJpeg(bytes);
    if (!read.ok) return refuse(read.error);
    ending = "jpg";
    type = "image/jpeg";
  } else if (given === "pdf") {
    if (bytes.toString("latin1", 0, 5) !== "%PDF-") return refuse("That isn't a PDF, whatever its name says.");
    type = "application/pdf";
  } else if (!TEXT_ENDINGS.includes(given)) return refuse(KINDS);
  else if (!isPlainText(bytes)) return refuse("That isn't plain text. Save it as UTF-8 and try again.");

  const stem = Array.from(plain.slice(0, -(given.length + 1)).trim() || "file").slice(0, MAX_FILE_NAME - ending.length - 1).join("");
  return { ok: true, file: { name: `${stem}.${ending}`, type, bytes } };
}

function isPlainText(bytes: Buffer): boolean {
  if (bytes.includes(0)) return false;
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return true;
  } catch {
    return false;
  }
}

const failed = (what: string, err: unknown): Failure => ({ ok: false, error: { message: `${what}: ${(err as Error).message}` } });

async function removeObjects(admin: SupabaseClient, keys: string[]): Promise<void> {
  for (let i = 0; i < keys.length; i += 100) {
    const { error } = await admin.storage.from(BUCKET).remove(keys.slice(i, i + 100));
    if (error) throw new Error(error.message);
  }
}

/** One finding's files, oldest first. */
export async function listFindingFiles(admin: SupabaseClient, f: { owner: string; host: string; checkId: string }): Promise<Result<FindingFileRow[]>> {
  const { data, error } = await admin.from(TABLE).select(LIST_COLUMNS).eq("owner", f.owner).eq("target_host", f.host).eq("check_id", f.checkId).order("created_at", { ascending: true }).limit(MAX_FILES_PER_FINDING * 2);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as FindingFileRow[] };
}

/** Stores one. `full` says which limit is in the way, and then nothing was stored. */
export async function addFindingFile(
  admin: SupabaseClient,
  f: { owner: string; host: string; checkId: string; addedBy: string; file: ReadFile },
): Promise<Result<{ row: FindingFileRow; full: null } | { full: string }>> {
  const have = await readAllRows<{ id: string; target_host: string; check_id: string; size_bytes: number }>(() => admin.from(TABLE).select("id, target_host, check_id, size_bytes").eq("owner", f.owner));
  if (!have.ok) return { ok: false, error: have.error };
  const full = (text: string) => ({ ok: true as const, data: { full: text } });
  if (have.rows.filter((r) => r.target_host === f.host && r.check_id === f.checkId).length >= MAX_FILES_PER_FINDING) return full(`A finding can have ${MAX_FILES_PER_FINDING} files at most. Delete one first.`);
  if (have.rows.reduce((n, r) => n + r.size_bytes, f.file.bytes.length) > MAX_ACCOUNT_BYTES) return full("An account's files can come to 50 MB at most. Delete some first.");

  const key = randomBytes(32);
  const objectKey = `${f.owner}/${randomUUID()}`;
  try {
    const sealedKey = encryptSecret(key.toString("base64"));
    await supabaseObjectStore(admin, BUCKET).put(objectKey, sealFile(f.file.bytes, key));
    const { data, error } = await admin
      .from(TABLE)
      .insert({
        owner: f.owner,
        target_host: f.host,
        check_id: f.checkId,
        added_by: f.addedBy,
        name: f.file.name,
        content_type: f.file.type,
        size_bytes: f.file.bytes.length,
        sha256: createHash("sha256").update(f.file.bytes).digest("hex"),
        object_key: objectKey,
        key_sealed: sealedKey,
      })
      .select(LIST_COLUMNS)
      .single();
    if (error) {
      // Without its row the file can never be opened; this only tidies up.
      await removeObjects(admin, [objectKey]).catch(() => null);
      return { ok: false, error };
    }
    return { ok: true, data: { row: data as FindingFileRow, full: null } };
  } catch (err) {
    return failed("the file could not be stored", err);
  }
}

/** One file, whole. Null when the account has no such file. */
export async function openFindingFile(admin: SupabaseClient, owner: string, id: string): Promise<Result<ReadFile | null>> {
  const { data, error } = await admin.from(TABLE).select("name, content_type, object_key, key_sealed, sha256").eq("id", id).eq("owner", owner).maybeSingle();
  if (error) return { ok: false, error };
  const row = data as { name: string; content_type: string; object_key: string; key_sealed: string; sha256: string } | null;
  if (!row) return { ok: true, data: null };
  let sealed: Buffer | null;
  try {
    sealed = await supabaseObjectStore(admin, BUCKET).get(row.object_key);
  } catch (err) {
    return failed("the file could not be read", err);
  }
  if (!sealed) return { ok: false, error: { message: "the stored file is missing" } };
  try {
    const bytes = openFile(sealed, Buffer.from(decryptSecret(row.key_sealed), "base64"));
    if (createHash("sha256").update(bytes).digest("hex") !== row.sha256) return { ok: false, error: { message: "a stored file doesn't match its fingerprint" } };
    return { ok: true, data: { name: row.name, type: row.content_type, bytes } };
  } catch {
    // The reason could describe the stored value, so it isn't passed on.
    return { ok: false, error: { message: "a stored file could not be opened (is CREDENTIALS_ENC_KEY the key it was sealed with?)" } };
  }
}

/** False when the account has no such file. The file goes first: if storage refuses, the record stays and it can be tried again. */
export async function deleteFindingFile(admin: SupabaseClient, owner: string, id: string): Promise<Result<boolean>> {
  const { data, error } = await admin.from(TABLE).select("object_key").eq("id", id).eq("owner", owner).maybeSingle();
  if (error) return { ok: false, error };
  if (!data) return { ok: true, data: false };
  try {
    await removeObjects(admin, [(data as { object_key: string }).object_key]);
  } catch (err) {
    return failed("the file could not be deleted", err);
  }
  const gone = await admin.from(TABLE).delete().eq("id", id).eq("owner", owner);
  return gone.error ? { ok: false, error: gone.error } : { ok: true, data: true };
}

/** Account erasure: every file of the owner's. Throws on an error so the erasure stops and can be retried. */
export async function deleteOwnerFindingFiles(admin: SupabaseClient, owner: string): Promise<number> {
  const read = await readAllRows<{ id: string; object_key: string }>(() => admin.from(TABLE).select("id, object_key").eq("owner", owner));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return 0;
    throw new Error(`could not list the files on findings: ${read.error.message}`);
  }
  await removeObjects(admin, read.rows.map((r) => r.object_key));
  return read.rows.length;
}
