// Signed links for phishing awareness (design §6.3).
//
// Every link in a simulation email is replaced with the recipient's own
// tracked link to our lesson page. The token is HMAC-SHA256 signed, so a
// guessed or edited link is refused, and only its SHA-256 hash is stored.
//
//   r.<recipient id>.<sig>          a campaign recipient's lesson link
//   t.<template id>.<expiry>.<sig>  a test send's link: shows the lesson,
//                                   records nothing, expires
//   a.<assignment id>.<sig>         a training assignment's course link
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export type TokenKind = "r" | "t" | "a";
export type VerifiedToken =
  | { kind: "r"; id: string }
  | { kind: "a"; id: string }
  | { kind: "t"; id: string; expiresAt: Date };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SIG_RE = /^[A-Za-z0-9_-]{43}$/;
/** How long a test send's link works. */
export const TEST_LINK_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function sign(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(`hc-phishing:v1:${payload}`).digest("base64url");
}

function makeToken(secret: string, parts: string[]): string {
  const payload = parts.join(".");
  return `${payload}.${sign(secret, payload)}`;
}

export function signRecipientToken(secret: string, recipientId: string): string {
  if (!UUID_RE.test(recipientId)) throw new Error("recipient id must be a uuid");
  return makeToken(secret, ["r", recipientId]);
}

export function signAssignmentToken(secret: string, assignmentId: string): string {
  if (!UUID_RE.test(assignmentId)) throw new Error("assignment id must be a uuid");
  return makeToken(secret, ["a", assignmentId]);
}

export function signTestToken(secret: string, templateId: string, now: Date = new Date()): string {
  if (!UUID_RE.test(templateId)) throw new Error("template id must be a uuid");
  const exp = Math.floor((now.getTime() + TEST_LINK_TTL_MS) / 1000);
  return makeToken(secret, ["t", templateId, String(exp)]);
}

/** The token's kind and id when its signature is good (and, for a test link, it hasn't expired); otherwise null. */
export function verifyToken(secret: string | null, token: unknown, now: Date = new Date()): VerifiedToken | null {
  if (!secret || typeof token !== "string" || token.length > 200) return null;
  const parts = token.split(".");
  const sig = parts.pop();
  if (!sig || !SIG_RE.test(sig)) return null;
  const expected = Buffer.from(sign(secret, parts.join(".")));
  const given = Buffer.from(sig);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;

  const [kind, id, exp] = parts;
  if (!id || !UUID_RE.test(id)) return null;
  if ((kind === "r" || kind === "a") && parts.length === 2) return { kind, id };
  if (kind === "t" && parts.length === 3 && /^\d{1,12}$/.test(exp ?? "")) {
    const expiresAt = new Date(Number(exp) * 1000);
    return expiresAt.getTime() > now.getTime() ? { kind, id, expiresAt } : null;
  }
  return null;
}

/** What the database stores instead of the token. */
export function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function lessonUrl(baseUrl: string, token: string): string {
  return `${baseUrl.replace(/\/+$/, "")}/lesson/${encodeURIComponent(token)}`;
}

export function trainingUrl(baseUrl: string, token: string): string {
  return `${baseUrl.replace(/\/+$/, "")}/training/${encodeURIComponent(token)}`;
}
