// The optional reason sent with a stop. Nothing about it may refuse the stop: it
// is trimmed, cleaned or left out, whatever arrives.
import type { NextApiRequest } from "next";
import { hideSecrets } from "./secretText";

export const STOP_REASON_MAX = 500;
/** Only this much is looked at, so an enormous one can't slow the stop down. */
const READ_MAX = 5_000;
const BODY_MAX_BYTES = 64 * 1024;
const BODY_WAIT_MS = 3_000;

/** The reason, safe to store: anything like a password hidden, then cut to fit. Null when there isn't a usable one. */
export function cleanStopReason(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  // Postgres refuses a null character or half of an emoji, and either would fail the stop.
  const storable = (s: string) => s.replace(/(?![\n\t])\p{Cc}|\p{Cs}/gu, "");
  return storable(hideSecrets(storable(raw.slice(0, READ_MAX))).trim().slice(0, STOP_REASON_MAX)).trim() || null;
}

/**
 * The reason in the request's body. The route turns Next's own body reading off,
 * because that answers 400 or 413 to a body it can't read before the stop has run.
 */
export async function readStopReason(req: NextApiRequest): Promise<string | null> {
  try {
    const body: unknown = req.body !== undefined ? req.body : JSON.parse(await readText(req));
    return cleanStopReason((body as { reason?: unknown } | null)?.reason);
  } catch {
    return null;
  }
}

/** The start of the body, as text. Ends early on an error, a body over the limit, or one that never finishes. */
function readText(req: NextApiRequest): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const timer = setTimeout(finish, BODY_WAIT_MS);
    function finish() {
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("utf8"));
    }
    req.on("data", (chunk: Buffer | string) => {
      if (size > BODY_MAX_BYTES) return;
      const part = Buffer.from(chunk as string);
      size += part.length;
      chunks.push(part);
      if (size > BODY_MAX_BYTES) finish();
    });
    for (const event of ["end", "error", "close"]) req.on(event, finish);
  });
}
