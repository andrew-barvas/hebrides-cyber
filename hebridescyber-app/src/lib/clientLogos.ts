// A client's logo for their reports (clients.logo_url, migration 173).
//
// The file sits in the public container under branding/<owner>/, like the
// agency's own logo, because a report email shows it from there. Erasing an
// account deletes everything under that folder (erase-user-data.ts).
//
// Only what a report can draw is taken: a PNG or JPEG that really opens
// (htmlPdf.ts leaves anything else out without a word).
import { randomUUID } from "node:crypto";
import { BlobServiceClient } from "@azure/storage-blob";
import { PDFDocument } from "pdf-lib";

export const MAX_LOGO_BYTES = 1024 * 1024;
const MAX_LOGO_SIDE = 4000;

export type Logo = { data: Buffer; ext: "png" | "jpg"; type: "image/png" | "image/jpeg" };
type Read = { ok: true; logo: Logo } | { ok: false; error: string };
const no = (error: string): Read => ({ ok: false, error });
const TOO_WIDE = `The logo can be at most ${MAX_LOGO_SIDE} pixels on each side.`;

export async function readLogo(dataUrl: string): Promise<Read> {
  const match = /^data:image\/(?:png|jpeg);base64,([a-z0-9+/]+={0,2})$/i.exec(dataUrl);
  if (!match) return no("The logo must be a PNG or JPG file.");
  const data = Buffer.from(match[1], "base64");
  if (data.length > MAX_LOGO_BYTES) return no("The logo must be 1 MB or smaller.");
  // By what the file is, not what it's called.
  const png = data.length > 24 && data.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  // A small PNG can unpack to gigabytes, so its stated size is read before it's opened.
  if (png && Math.max(data.readUInt32BE(16), data.readUInt32BE(20)) > MAX_LOGO_SIDE) return no(TOO_WIDE);
  if (!png && !(data[0] === 0xff && data[1] === 0xd8)) return no("The logo must be a PNG or JPG file.");
  try {
    const doc = await PDFDocument.create();
    // A copy: pdf-lib reads a JPEG from the start of the buffer's memory, which small Buffers share.
    const bytes = Uint8Array.from(data);
    const { width, height } = png ? await doc.embedPng(bytes) : await doc.embedJpg(bytes);
    if (!(width > 0 && height > 0)) return no("That file couldn't be opened as a picture. Try saving it again.");
    if (Math.max(width, height) > MAX_LOGO_SIDE) return no(TOO_WIDE);
  } catch {
    return no("That file couldn't be opened as a picture. Try saving it again.");
  }
  return { ok: true, logo: png ? { data, ext: "png", type: "image/png" } : { data, ext: "jpg", type: "image/jpeg" } };
}

/** Null when file storage isn't set up. */
function container() {
  const connection = process.env.AZURE_STORAGE_CONNECTION_STRING;
  return connection ? BlobServiceClient.fromConnectionString(connection).getContainerClient(process.env.AZURE_STORAGE_CONTAINER ?? "public") : null;
}
export const logosAvailable = () => Boolean(process.env.AZURE_STORAGE_CONNECTION_STRING);

export async function storeLogo(ownerId: string, logo: Logo): Promise<string> {
  const files = container();
  if (!files) throw new Error("file storage isn't set up");
  await files.createIfNotExists({ access: "blob" });
  const file = files.getBlockBlobClient(`branding/${ownerId}/clients/${randomUUID()}.${logo.ext}`);
  await file.uploadData(logo.data, { blobHTTPHeaders: { blobContentType: logo.type } });
  return file.url;
}

/** The file behind one of this account's client logos. Never one outside its own folder. */
function fileFor(ownerId: string, url: string) {
  const files = container();
  const name = files && url.startsWith(`${files.url}/`) ? decodeURIComponent(url.slice(files.url.length + 1)) : "";
  return files && name.startsWith(`branding/${ownerId}/clients/`) ? files.getBlockBlobClient(name) : null;
}

export async function fetchLogo(ownerId: string, url: string): Promise<{ data: Buffer; type: Logo["type"] } | null> {
  const file = fileFor(ownerId, url);
  return file ? { data: await file.downloadToBuffer(), type: url.endsWith(".png") ? "image/png" : "image/jpeg" } : null;
}

/** Clears up a file nothing points to any more. A failure is logged, not thrown: the change itself is already saved. */
export async function dropLogo(ownerId: string, url: string | null | undefined): Promise<void> {
  if (!url) return;
  try {
    await fileFor(ownerId, url)?.deleteIfExists();
  } catch (err) {
    console.error("[clients] old logo not deleted:", (err as Error).message);
  }
}
