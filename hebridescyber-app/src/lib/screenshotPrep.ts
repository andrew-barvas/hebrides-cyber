// Runs in the browser. Redraws a chosen or pasted picture as a JPEG small enough
// to keep. Redrawing drops everything that isn't the picture: where it was
// taken, on what, and any thumbnail from before it was cropped.
import { MAX_SCREENSHOT_BYTES, MAX_SCREENSHOT_SIDE } from "./screenshotRules";

/** Pure. The size to draw at: never larger than it was. */
export function fitWithin(width: number, height: number, side = MAX_SCREENSHOT_SIDE): { width: number; height: number } {
  const scale = Math.min(1, side / Math.max(width, height));
  return { width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)) };
}

const QUALITIES = [0.9, 0.8, 0.65, 0.5];

export type Prepared = { ok: true; dataUrl: string } | { ok: false; error: string };

export async function prepareScreenshot(file: Blob): Promise<Prepared> {
  let picture: ImageBitmap;
  try {
    picture = await createImageBitmap(file);
  } catch {
    return { ok: false, error: "That file couldn't be read as a picture. Use a PNG or JPEG." };
  }
  const { width, height } = fitWithin(picture.width, picture.height);
  const canvas = Object.assign(document.createElement("canvas"), { width, height });
  const draw = canvas.getContext("2d");
  if (!draw) return { ok: false, error: "This browser couldn't prepare the picture." };
  // A JPEG has no see-through parts; they would come out black.
  draw.fillStyle = "#fff";
  draw.fillRect(0, 0, width, height);
  draw.drawImage(picture, 0, 0, width, height);
  picture.close();
  for (const quality of QUALITIES) {
    const dataUrl = canvas.toDataURL("image/jpeg", quality);
    if (!dataUrl.startsWith("data:image/jpeg")) break;
    if (((dataUrl.length - dataUrl.indexOf(",") - 1) * 3) / 4 <= MAX_SCREENSHOT_BYTES) return { ok: true, dataUrl };
  }
  return { ok: false, error: "That picture is still over 1 MB. Crop it to the part that matters." };
}

/** The first picture among pasted things, or null. */
export const pastedPicture = (items: Iterable<Pick<File, "type">> | null | undefined): File | null => ([...(items ?? [])].find((f) => f.type.startsWith("image/")) as File | undefined) ?? null;
