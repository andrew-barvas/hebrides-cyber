// Screenshots as evidence on an engagement's findings (migration 164).
//
// Each picture is a file in a private bucket, sealed with a random key of its
// own; that key is kept in the database, sealed with CREDENTIALS_ENC_KEY. So the
// storage account alone can't show one, and erasing the key makes every copy of
// the file unreadable. The browser redraws each picture before sending it
// (screenshotPrep.ts); readJpeg checks that here and trusts nothing else.
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import type { NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptSecret, encryptSecret } from "./credentialEncryption";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import { supabaseObjectStore } from "./objectStore";
import { MAX_ENGAGEMENT_BYTES, MAX_PER_ENGAGEMENT, MAX_PER_FINDING, MAX_SCREENSHOT_BYTES, MAX_SCREENSHOT_SIDE, type Screenshot } from "./screenshotRules";

export type { Screenshot };

export const SCREENSHOT_BUCKET = "engagement-screenshots";
const TABLE = "engagement_screenshots";
const LIST_COLUMNS = "id, finding_id, caption, sha256, width, height, created_at, deleted_at";

export type Picture = { bytes: Buffer; width: number; height: number; sha256: string };

const NOT_A_JPEG = "That isn't a picture this page prepared. Choose it again.";
const HIDDEN = "That picture still carries hidden data, such as where it was taken. Choose it again on this page, which removes it.";

/** The extra parts a redrawn picture has, by what they hold: JFIF without a thumbnail, a colour profile and Adobe's colour note. Any other can hold a location, a name or a second picture. */
function isPlainPart(type: number, body: Buffer): boolean {
  const starts = (name: string) => body.toString("latin1", 0, name.length) === name;
  if (type === 0xe0) return starts("JFIF\0") && body.length === 14 && body[12] === 0 && body[13] === 0;
  if (type === 0xe2) return starts("ICC_PROFILE\0");
  return type === 0xee && starts("Adobe") && body.length === 12;
}

/** True when nothing but picture data runs from `at` to the end marker: no comment, no further part, no second file. */
function onlyPicture(bytes: Buffer, at: number): boolean {
  for (let i = bytes.indexOf(0xff, at); i !== -1 && i < bytes.length - 2; i = bytes.indexOf(0xff, i + 2)) {
    const next = bytes[i + 1];
    if (next !== 0 && (next < 0xd0 || next > 0xd7)) return false;
  }
  return true;
}

/** Pure. A plain JPEG within the limits, or why it was refused. */
export function readJpeg(bytes: Buffer): { ok: true; picture: Picture } | { ok: false; error: string } {
  const refuse = (error = NOT_A_JPEG) => ({ ok: false as const, error });
  if (bytes.length > MAX_SCREENSHOT_BYTES) return refuse("That picture is over 1 MB. Crop it to the part that matters.");
  if (bytes.length < 4 || bytes.readUInt16BE(0) !== 0xffd8 || bytes.readUInt16BE(bytes.length - 2) !== 0xffd9) return refuse();
  let size: { width: number; height: number } | null = null;
  for (let at = 2; at + 4 <= bytes.length; ) {
    const type = bytes[at + 1];
    const length = bytes.readUInt16BE(at + 2);
    if (bytes[at] !== 0xff || length < 2) return refuse();
    if (type === 0xda) {
      // The picture itself starts here, and nothing else may follow.
      if (!size || !onlyPicture(bytes, at + 2 + length)) return refuse();
      if (size.width < 1 || size.height < 1 || size.width > MAX_SCREENSHOT_SIDE || size.height > MAX_SCREENSHOT_SIDE) return refuse(`A screenshot can be ${MAX_SCREENSHOT_SIDE} pixels on a side at most.`);
      return { ok: true, picture: { bytes, ...size, sha256: createHash("sha256").update(bytes).digest("hex") } };
    }
    if (type === 0xfe || (type >= 0xe0 && type <= 0xef && !isPlainPart(type, bytes.subarray(at + 4, at + 2 + length)))) return refuse(HIDDEN);
    // Baseline, which is what a browser draws. A progressive one is drawn in several passes, and other parts can sit between them.
    if (type === 0xc0) {
      if (length < 7 || at + 9 > bytes.length) return refuse();
      size = { height: bytes.readUInt16BE(at + 5), width: bytes.readUInt16BE(at + 7) };
    }
    at += 2 + length;
  }
  return refuse();
}

const ALGO = "aes-256-gcm";

/** Nonce, tag, then the picture. */
export function sealFile(bytes: Buffer, key: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGO, key, iv);
  const data = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);
}

export function openFile(file: Buffer, key: Buffer): Buffer {
  const decipher = createDecipheriv(ALGO, key, file.subarray(0, 12), { authTagLength: 16 });
  decipher.setAuthTag(file.subarray(12, 28));
  return Buffer.concat([decipher.update(file.subarray(28)), decipher.final()]);
}

const failed = (what: string, err: unknown) => ({ ok: false as const, error: { message: `${what}: ${(err as Error).message}` } });
const removeFiles = async (admin: SupabaseClient, keys: string[]): Promise<string | null> => {
  for (let i = 0; i < keys.length; i += 100) {
    const { error } = await admin.storage.from(SCREENSHOT_BUCKET).remove(keys.slice(i, i + 100));
    if (error) return error.message;
  }
  return null;
};

/** Every finding's screenshots, oldest first, by finding. Empty before the migration. */
export async function loadScreenshots(admin: SupabaseClient, engagementId: string): Promise<Loaded<Map<string, Screenshot[]>>> {
  const { data, error } = await admin.from(TABLE).select(LIST_COLUMNS).eq("engagement_id", engagementId).order("created_at", { ascending: true });
  if (error) return isMissingSchemaError(error) ? { ok: true, data: new Map() } : { ok: false, error };
  const by = new Map<string, Screenshot[]>();
  for (const { finding_id, ...s } of (data ?? []) as Array<Screenshot & { finding_id: string }>) by.set(finding_id, [...(by.get(finding_id) ?? []), s]);
  return { ok: true, data: by };
}

/** The screenshots for a report's findings: a report item is a confirmed finding with the same system and check. */
export async function reportScreenshots(admin: SupabaseClient, engagementId: string): Promise<Loaded<(host: string, checkId: string) => Screenshot[]>> {
  const shots = await loadScreenshots(admin, engagementId);
  if (!shots.ok) return shots;
  if (shots.data.size === 0) return { ok: true, data: () => [] };
  const { data, error } = await admin.from("engagement_findings").select("id, host, check_id").eq("engagement_id", engagementId).eq("status", "confirmed").in("id", [...shots.data.keys()]);
  if (error) return { ok: false, error };
  const by = new Map(((data ?? []) as Array<{ id: string; host: string; check_id: string }>).map((f) => [`${f.host} ${f.check_id}`, shots.data.get(f.id) ?? []]));
  return { ok: true, data: (host, checkId) => by.get(`${host} ${checkId}`) ?? [] };
}

/** Stores one. `full` says which limit is in the way, and then nothing was stored. */
export async function addScreenshot(
  admin: SupabaseClient,
  s: { engagementId: string; findingId: string; owner: string; callerId: string; caption: string; picture: Picture },
): Promise<Loaded<{ id: string; full: null } | { full: string }>> {
  const have = await admin.from(TABLE).select("finding_id, size_bytes").eq("engagement_id", s.engagementId).is("deleted_at", null);
  if (have.error) return { ok: false, error: have.error };
  const live = (have.data ?? []) as Array<{ finding_id: string; size_bytes: number }>;
  const full = (text: string) => ({ ok: true as const, data: { full: text } });
  if (live.filter((l) => l.finding_id === s.findingId).length >= MAX_PER_FINDING) return full(`A finding can have ${MAX_PER_FINDING} screenshots at most. Remove one first.`);
  if (live.length >= MAX_PER_ENGAGEMENT) return full(`An engagement can have ${MAX_PER_ENGAGEMENT} screenshots at most. Remove one first.`);
  if (live.reduce((n, l) => n + l.size_bytes, s.picture.bytes.length) > MAX_ENGAGEMENT_BYTES) return full("An engagement's screenshots can come to 20 MB at most. Remove one first.");

  const key = randomBytes(32);
  const objectKey = `${s.owner}/${s.engagementId}/${randomUUID()}`;
  try {
    const sealedKey = encryptSecret(key.toString("base64"));
    await supabaseObjectStore(admin, SCREENSHOT_BUCKET).put(objectKey, sealFile(s.picture.bytes, key));
    const { data, error } = await admin
      .from(TABLE)
      .insert({ engagement_id: s.engagementId, finding_id: s.findingId, owner: s.owner, created_by: s.callerId, caption: s.caption, object_key: objectKey, key_sealed: sealedKey, sha256: s.picture.sha256, size_bytes: s.picture.bytes.length, width: s.picture.width, height: s.picture.height })
      .select("id")
      .single();
    if (error) {
      // Without its row the file can never be opened; this only tidies up.
      await removeFiles(admin, [objectKey]).catch(() => null);
      return { ok: false, error };
    }
    return { ok: true, data: { id: (data as { id: string }).id, full: null } };
  } catch (err) {
    return failed("the screenshot could not be stored", err);
  }
}

/** One picture. Null when there is no such live one, or it isn't on a finding the customer can see. */
export async function openScreenshot(admin: SupabaseClient, engagementId: string, id: string, audience: "analyst" | "customer"): Promise<Loaded<Buffer | null>> {
  const { data, error } = await admin.from(TABLE).select("finding_id, object_key, key_sealed, sha256").eq("id", id).eq("engagement_id", engagementId).is("deleted_at", null).maybeSingle();
  if (error) return { ok: false, error };
  const row = data as { finding_id: string; object_key: string; key_sealed: string; sha256: string } | null;
  if (!row) return { ok: true, data: null };
  if (audience === "customer") {
    const finding = await admin.from("engagement_findings").select("id").eq("id", row.finding_id).eq("status", "confirmed").maybeSingle();
    if (finding.error) return { ok: false, error: finding.error };
    if (!finding.data) return { ok: true, data: null };
  }
  let file: Buffer | null;
  try {
    file = await supabaseObjectStore(admin, SCREENSHOT_BUCKET).get(row.object_key);
  } catch (err) {
    return failed("the screenshot could not be read", err);
  }
  if (!file) return { ok: false, error: { message: "the screenshot's file is missing" } };
  try {
    const picture = openFile(file, Buffer.from(decryptSecret(row.key_sealed), "base64"));
    // The report names this fingerprint, so what is shown has to have it.
    if (createHash("sha256").update(picture).digest("hex") !== row.sha256) return { ok: false, error: { message: "a stored screenshot doesn't match its fingerprint" } };
    return { ok: true, data: picture };
  } catch {
    // The reason could describe the stored value, so it isn't passed on.
    return { ok: false, error: { message: "a stored screenshot could not be opened (is CREDENTIALS_ENC_KEY the key it was sealed with?)" } };
  }
}

/** Answers with the picture. Private, and never treated as anything but a JPEG. */
export function sendScreenshot(res: NextApiResponse, picture: Buffer): void {
  res.setHeader("Content-Type", "image/jpeg");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Disposition", 'inline; filename="screenshot.jpg"');
  res.setHeader("Cache-Control", "private, no-store");
  res.status(200).send(picture);
}

/**
 * Deletes one, or every one of the engagement's: the file,
 * then its key and caption. The number deleted. If the storage refuses, no
 * record changes, so the daily job tries again.
 */
export async function deleteScreenshots(admin: SupabaseClient, engagementId: string, { id, now = new Date() }: { id?: string; now?: Date } = {}): Promise<Loaded<number>> {
  let q = admin.from(TABLE).select("id, object_key").eq("engagement_id", engagementId).is("deleted_at", null);
  if (id) q = q.eq("id", id);
  const { data, error } = await q;
  if (error) return isMissingSchemaError(error) ? { ok: true, data: 0 } : { ok: false, error };
  const rows = (data ?? []) as Array<{ id: string; object_key: string }>;
  if (rows.length === 0) return { ok: true, data: 0 };
  const refused = await removeFiles(admin, rows.map((r) => r.object_key)).catch((err: Error) => err.message);
  if (refused) return { ok: false, error: { message: `screenshot files could not be deleted: ${refused}` } };
  const done = await admin.from(TABLE).update({ key_sealed: null, caption: "", deleted_at: now.toISOString() }).in("id", rows.map((r) => r.id)).is("deleted_at", null).select("id");
  return done.error ? { ok: false, error: done.error } : { ok: true, data: (done.data ?? []).length };
}

/** Account erasure: every screenshot file of the owner's. Throws on a storage error so the erasure stops and can be retried. */
export async function deleteOwnerScreenshotFiles(admin: SupabaseClient, owner: string): Promise<number> {
  const { data, error } = await admin.from(TABLE).select("object_key").eq("owner", owner).is("deleted_at", null);
  if (error) {
    if (isMissingSchemaError(error)) return 0;
    throw new Error(`could not list screenshots: ${error.message}`);
  }
  const keys = ((data ?? []) as Array<{ object_key: string }>).map((r) => r.object_key);
  const refused = await removeFiles(admin, keys);
  if (refused) throw new Error(`could not delete screenshots: ${refused}`);
  return keys.length;
}
