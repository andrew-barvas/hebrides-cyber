// Web push: RFC 8291 (sealing a message so only the browser can read it) and
// RFC 8292 (signing it, so the push service knows who sent it).
// Off until PUSH_PUBLIC_KEY and PUSH_PRIVATE_KEY are set (.env.example).
import { createCipheriv, createECDH, createPrivateKey, hkdfSync, randomBytes, sign } from "node:crypto";
import { forPublicLog } from "./publicLog";

export type PushTarget = { endpoint: string; p256dh: string; auth: string };
/** Where to look, on our own site. Never what is wrong, or with which site. */
export type PushMessage = { url: `/${string}` };
export type PushOutcome = "sent" | "gone" | "failed";

const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");
// The browser makers' own services: Chrome and Edge, Firefox, Safari, Edge on Windows.
// The address comes from the customer's browser, so nothing else is ever contacted.
const PUSH_HOSTS = ["fcm.googleapis.com", "updates.push.services.mozilla.com"];
const PUSH_DOMAINS = [".push.apple.com", ".notify.windows.com"];
const TTL_SECONDS = 24 * 60 * 60;
const TIMEOUT_MS = 10_000;

const b64 = (data: Buffer | string) => Buffer.from(data).toString("base64url");
const raw = (text: string) => Buffer.from(text, "base64url");

export function isPushAddress(address: string): boolean {
  const url = URL.parse(address);
  if (!url || url.protocol !== "https:" || url.port || url.username || url.password) return false;
  return PUSH_HOSTS.includes(url.hostname) || PUSH_DOMAINS.some((d) => url.hostname.endsWith(d));
}

/** Our key pair, or null while push is switched off. It needs public/sw.js, which OFFLINE_PAGE_OFF removes. */
export function pushKeys(): { publicKey: string; privateKey: string } | null {
  const publicKey = process.env.PUSH_PUBLIC_KEY;
  const privateKey = process.env.PUSH_PRIVATE_KEY;
  return publicKey && privateKey && process.env.OFFLINE_PAGE_OFF !== "true" ? { publicKey, privateKey } : null;
}

/** `fixed` is only for checking against the standard's example. */
export function encryptPush(device: Pick<PushTarget, "p256dh" | "auth">, text: string, fixed?: { privateKey: Buffer; salt: Buffer }): Buffer {
  const theirs = raw(device.p256dh);
  const ours = createECDH("prime256v1");
  if (fixed) ours.setPrivateKey(fixed.privateKey);
  else ours.generateKeys();
  const salt = fixed?.salt ?? randomBytes(16);
  const derive = (secret: Buffer, from: Buffer, info: Buffer | string, length: number) => Buffer.from(hkdfSync("sha256", secret, from, info, length));

  const shared = derive(ours.computeSecret(theirs), raw(device.auth), Buffer.concat([Buffer.from("WebPush: info\0"), theirs, ours.getPublicKey()]), 32);
  const cipher = createCipheriv("aes-128-gcm", derive(shared, salt, "Content-Encoding: aes128gcm\0", 16), derive(shared, salt, "Content-Encoding: nonce\0", 12));
  const sealed = Buffer.concat([cipher.update(text, "utf8"), cipher.update(Buffer.from([2])), cipher.final(), cipher.getAuthTag()]); // 2 marks the last record
  const recordSize = Buffer.alloc(4);
  recordSize.writeUInt32BE(4096);
  return Buffer.concat([salt, recordSize, Buffer.from([65]), ours.getPublicKey(), sealed]);
}

function authorization(endpoint: string, keys: { publicKey: string; privateKey: string }): string {
  const point = raw(keys.publicKey);
  const key = createPrivateKey({ key: { kty: "EC", crv: "P-256", x: b64(point.subarray(1, 33)), y: b64(point.subarray(33)), d: keys.privateKey }, format: "jwk" });
  const claims = { aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60, sub: SITE_URL };
  const unsigned = `${b64(JSON.stringify({ typ: "JWT", alg: "ES256" }))}.${b64(JSON.stringify(claims))}`;
  return `vapid t=${unsigned}.${b64(sign("sha256", Buffer.from(unsigned), { key, dsaEncoding: "ieee-p1363" }))}, k=${keys.publicKey}`;
}

/** Never throws. "gone" means the browser has dropped it and it should be forgotten. */
export async function sendPush(device: PushTarget, message: PushMessage): Promise<PushOutcome> {
  const keys = pushKeys();
  if (!keys || !isPushAddress(device.endpoint)) return "failed";
  try {
    const res = await fetch(device.endpoint, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Authorization: authorization(device.endpoint, keys), TTL: String(TTL_SECONDS), Urgency: "high", "Content-Type": "application/octet-stream", "Content-Encoding": "aes128gcm" },
      body: new Uint8Array(encryptPush(device, JSON.stringify(message))),
    });
    await res.body?.cancel();
    if (res.ok) return "sent";
    if (res.status === 404 || res.status === 410) return "gone";
    console.error(`[webPush] the push service answered ${res.status}`);
  } catch (err) {
    // The address lets someone reach the device, so it stays out of the log.
    console.error("[webPush] not sent:", forPublicLog((err as Error).message.replaceAll(device.endpoint, "(address)")));
  }
  return "failed";
}
