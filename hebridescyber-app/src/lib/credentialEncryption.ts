// Application-layer envelope encryption for stored third-party secrets: the
// cloud-provider credentials in `cloud_credentials` (AWS/Azure/GCP keys into a
// customer's own accounts) and, in string form below, every other stored token,
// password and session cookie. Migration 030 named the column
// `credentials_encrypted` and claimed "pgcrypto column-level encryption", but
// nothing ever encrypted it — the values were plaintext JSONB
// (review finding S-1). This provides the real thing: AES-256-GCM with a
// server-only key, authenticated so tampering is detected.
//
// Key: CREDENTIALS_ENC_KEY (server env only — never NEXT_PUBLIC_*). 32 bytes,
// supplied as base64 (recommended) or hex. Generate one with:
//   node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
//
// Changing it (docs/RUNBOOK.md 7.4): CREDENTIALS_ENC_KEY_SECOND is a second key
// that is only ever read with. The stored form names no key: the GCM tag says
// whether a key is the right one, so a value can be tried with both, and an app
// or worker a release behind still reads everything.
//
// Fail-closed: if the key is unset, writes refuse (the API returns 503) rather
// than silently storing plaintext again. Legacy plaintext rows written before
// this remain readable (decrypt passes them through) until they are re-saved.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

const ALGO = "aes-256-gcm";

export type EncryptedBlob = { v: 1; iv: string; tag: string; data: string };

function parseKey(raw: string | undefined): Buffer | null {
  if (!raw) return null;
  const key = /^[0-9a-fA-F]{64}$/.test(raw) ? Buffer.from(raw, "hex") : Buffer.from(raw, "base64");
  return key.length === 32 ? key : null;
}

/** The key everything is sealed with. */
const getKey = () => parseKey(process.env.CREDENTIALS_ENC_KEY);
/** While the key is being changed: the other one, to read with. */
const getSecondKey = () => parseKey(process.env.CREDENTIALS_ENC_KEY_SECOND);

/** "invalid" when CREDENTIALS_ENC_KEY_SECOND is set but isn't a 32-byte key, or is the same key again. */
export function secondKeyState(): "none" | "ready" | "invalid" {
  if (!process.env.CREDENTIALS_ENC_KEY_SECOND) return "none";
  const second = getSecondKey();
  return second && !getKey()?.equals(second) ? "ready" : "invalid";
}

/**
 * A short code for each key, to check that two places hold the same one. The
 * keys are random, so the code says nothing about them.
 */
export function keyCodes(): { current: string | null; second: string | null } {
  const code = (key: Buffer | null) => key && createHash("sha256").update("hc-key-code:").update(key).digest("hex").slice(0, 8);
  return { current: code(getKey()), second: code(getSecondKey()) };
}

/** Whether a valid 32-byte CREDENTIALS_ENC_KEY is configured. */
export function isCredentialEncryptionConfigured(): boolean {
  return getKey() !== null;
}

/** True when `value` is a blob produced by {@link encryptCredentials}. */
export function isEncryptedBlob(value: unknown): value is EncryptedBlob {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return v.v === 1 && typeof v.iv === "string" && typeof v.tag === "string" && typeof v.data === "string";
}

/** Encrypts a credentials object. Throws if no key is configured. */
export function encryptCredentials(plain: Record<string, unknown>): EncryptedBlob {
  const key = getKey();
  if (!key) throw new Error("CREDENTIALS_ENC_KEY is not set or is not a 32-byte key");
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGO, key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(plain), "utf8"), cipher.final()]);
  return {
    v: 1,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: data.toString("base64"),
  };
}

/**
 * Decrypts a stored credentials value. A legacy plaintext object (pre-S-1-fix)
 * is returned unchanged so existing credentials keep working. An encrypted blob
 * requires the key — throws if it is missing or if the ciphertext fails its
 * authentication tag (tampering / wrong key).
 */
export function decryptCredentials(stored: unknown): Record<string, string> {
  if (!isEncryptedBlob(stored)) {
    return (stored ?? {}) as Record<string, string>;
  }
  const key = getKey();
  if (!key) throw new Error("CREDENTIALS_ENC_KEY is not set — cannot decrypt stored credentials");
  try {
    return openBlob(stored, key);
  } catch (err) {
    const second = getSecondKey();
    if (!second) throw err;
    return openBlob(stored, second);
  }
}

function openBlob(stored: EncryptedBlob, key: Buffer): Record<string, string> {
  const decipher = createDecipheriv(ALGO, key, Buffer.from(stored.iv, "base64"));
  decipher.setAuthTag(Buffer.from(stored.tag, "base64"));
  const out = Buffer.concat([decipher.update(Buffer.from(stored.data, "base64")), decipher.final()]);
  return JSON.parse(out.toString("utf8")) as Record<string, string>;
}

/** Which key opens a sealed value, so a key change can find what is left on the old one. */
export function sealedWith(stored: EncryptedBlob | string): "current" | "second" | "neither" {
  let blob: EncryptedBlob;
  if (typeof stored === "string") {
    const [iv, tag, data] = stored.slice(SECRET_PREFIX.length).split(":");
    if (!iv || !tag || !data) return "neither";
    blob = { v: 1, iv, tag, data };
  } else blob = stored;
  for (const [name, key] of [["current", getKey()], ["second", getSecondKey()]] as const) {
    if (!key) continue;
    try {
      openBlob(blob, key);
      return name;
    } catch {
      // Not this key, or the value is damaged.
    }
  }
  return "neither";
}

// ---- Single-string secrets (API tokens, passwords, session cookies) ---------
//
// The object API above fits cloud_credentials' JSONB column. Everything else
// that stores a live secret (ticket-tracker and on-call tokens, authenticated-
// scan cookies and Basic Auth passwords) keeps it in a plain `text` column, so
// the same AES-256-GCM envelope is stored as one string:
//   enc:v1:<iv>:<tag>:<data>   (each part base64, which never contains ':')
// A value without the prefix is a legacy plaintext secret written before this
// existed: it still decrypts (unchanged) until the row is re-saved or the
// one-off `npm run secrets:encrypt-existing` rewrites it.

const SECRET_PREFIX = "enc:v1:";

/** Shown to the customer when a write is refused because no key is configured. */
export const ENCRYPTION_NOT_CONFIGURED_MESSAGE =
  "Secure credential storage isn't configured on this deployment yet, so this credential can't be saved. Please try again shortly.";

/** True when `value` was produced by {@link encryptSecret}. */
export function isEncryptedSecret(value: unknown): value is string {
  return typeof value === "string" && value.startsWith(SECRET_PREFIX);
}

/** Encrypts one secret string. Throws if no key is configured. */
export function encryptSecret(plain: string): string {
  const blob = encryptCredentials({ s: plain });
  return `${SECRET_PREFIX}${blob.iv}:${blob.tag}:${blob.data}`;
}

/**
 * Decrypts a stored secret. Legacy plaintext is returned unchanged. Throws if
 * an encrypted value can't be decrypted (key missing or rotated, or the
 * ciphertext was tampered with).
 */
export function decryptSecret(stored: string): string {
  if (!isEncryptedSecret(stored)) return stored;
  const [iv, tag, data] = stored.slice(SECRET_PREFIX.length).split(":");
  if (!iv || !tag || !data) throw new Error("Malformed encrypted secret");
  return decryptCredentials({ v: 1, iv, tag, data }).s;
}

/**
 * A copy of `row` with the named string fields encrypted (null/empty fields are
 * left alone). Throws if no key is configured — callers check
 * {@link isCredentialEncryptionConfigured} first and answer 503.
 */
export function sealSecrets<T extends Record<string, unknown>>(row: T, fields: readonly (keyof T & string)[]): T {
  const out: Record<string, unknown> = { ...row };
  for (const f of fields) {
    const v = out[f];
    if (typeof v === "string" && v !== "") out[f] = encryptSecret(v);
  }
  return out as T;
}

/**
 * A copy of `row` with the named fields decrypted, or null if any of them can't
 * be (key missing or rotated, tampered value). Callers treat null as "this
 * credential is unusable right now" and skip it — never as plaintext.
 */
export function revealSecrets<T extends Record<string, unknown>>(row: T, fields: readonly (keyof T & string)[]): T | null {
  const out: Record<string, unknown> = { ...row };
  try {
    for (const f of fields) {
      const v = out[f];
      if (typeof v === "string" && v !== "") out[f] = decryptSecret(v);
    }
  } catch {
    return null;
  }
  return out as T;
}
